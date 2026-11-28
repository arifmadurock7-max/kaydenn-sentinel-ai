import os
import re
import uuid
import joblib
from pathlib import Path
from flask import Flask, request, jsonify, render_template_string

# ============================================================
# KAYDENN SENTINEL AI
# Local browser drag-and-drop scanner.
# ============================================================

BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = BASE_DIR / "model"
MODEL_PATH = MODEL_DIR / "sentinel_model.pkl"
VECTORIZER_PATH = MODEL_DIR / "tfidf_vectorizer.pkl"

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 3 * 1024 * 1024

MAX_FILE_SIZE = 2 * 1024 * 1024
MAX_FILES = 200_000
MAX_FINDINGS_PER_FILE = 100
MAX_TOTAL_FINDINGS = 10_000

ALLOWED_EXTENSIONS = {
    ".php", ".phtml", ".js", ".jsx", ".mjs", ".cjs",
    ".ts", ".tsx", ".py", ".java", ".c", ".cpp", ".h",
    ".hpp", ".cs", ".go", ".rb", ".swift", ".kt",
    ".html", ".htm", ".sql"
}

IGNORED_DIRS = {
    ".git", ".svn", ".hg", ".venv", "venv", "env",
    "node_modules", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".next", ".nuxt", ".cache",
    "vendor", "dist", "build", "target", ".idea",
    ".vscode", "coverage", ".turbo", ".output"
}


# ============================================================
# MODEL MACHINE LEARNING
# ============================================================

ml_model = None
vectorizer = None
model_error = None

try:
    if MODEL_PATH.is_file() and VECTORIZER_PATH.is_file():
        ml_model = joblib.load(MODEL_PATH)
        vectorizer = joblib.load(VECTORIZER_PATH)
        print("[OK] ML model loaded.")
    else:
        model_error = (
            "Model/vectorizer tidak ditemukan. "
            "Scanner tetap berjalan dengan aturan statis."
        )

except Exception as exc:
    model_error = str(exc)
    print("[WARNING] Model gagal dimuat:", exc)


# ============================================================
# UTILITIES
# ============================================================

def make_finding(
    name,
    category,
    severity,
    line,
    snippet,
    reason,
    fix,
    confidence="Rendah"
):
    return {
        "name": name,
        "category": category,
        "severity": severity,
        "line": int(line),
        "snippet": snippet.strip()[:500],
        "reason": reason,
        "fix": fix,
        "confidence": confidence
    }


def deduplicate(findings):
    output = []
    seen = set()

    for finding in findings:
        key = (
            finding["name"],
            finding["line"],
            finding["snippet"]
        )

        if key not in seen:
            seen.add(key)
            output.append(finding)

    return output[:MAX_FINDINGS_PER_FILE]


# ============================================================
# JAVASCRIPT TAINT ANALYSIS
# ============================================================

JS_SOURCES = re.compile(
    r"\b(?:location(?:\.search|\.hash|\.href)?|"
    r"document\.URL|document\.documentURI|document\.referrer|"
    r"window\.name|"
    r"(?:req|request)\.(?:query|body|params)|"
    r"event\.data)\b",
    re.IGNORECASE
)


JS_SINKS = [
    (
        "DOM XSS - innerHTML",
        re.compile(
            r"\b([A-Za-z_$][\w$]*)\.innerHTML\s*=\s*(.+?);?\s*$",
            re.I
        ),
        "Nilai ditulis ke innerHTML. Periksa apakah nilai berasal dari input yang tidak tepercaya."
    ),
    (
        "DOM XSS - outerHTML",
        re.compile(
            r"\b([A-Za-z_$][\w$]*)\.outerHTML\s*=\s*(.+?);?\s*$",
            re.I
        ),
        "Nilai ditulis ke outerHTML. Periksa sumber data dan lakukan sanitasi HTML."
    ),
    (
        "DOM XSS - insertAdjacentHTML",
        re.compile(
            r"\.insertAdjacentHTML\s*\(\s*['\"][^'\"]+['\"]\s*,\s*(.+?)\s*\)",
            re.I
        ),
        "insertAdjacentHTML memasukkan string sebagai markup HTML."
    ),
    (
        "DOM XSS - document.write",
        re.compile(
            r"\bdocument\.write(?:ln)?\s*\((.+?)\)",
            re.I
        ),
        "document.write memasukkan string ke dokumen sebagai HTML."
    ),
    (
        "Code Injection - eval",
        re.compile(
            r"\beval\s*\((.+?)\)",
            re.I
        ),
        "eval menjalankan string sebagai kode JavaScript."
    ),
    (
        "Code Injection - Function",
        re.compile(
            r"\bnew\s+Function\s*\((.+?)\)",
            re.I
        ),
        "Function constructor mengompilasi string menjadi kode."
    ),
]


JS_SAFE_SANITIZERS = re.compile(
    r"\b(?:DOMPurify\.sanitize|sanitizeHtml|sanitizeHTML|"
    r"escapeHtml|escapeHTML|textContent\s*=)\b",
    re.I
)


def scan_javascript(code):
    findings = []
    tainted = set()
    lines = code.splitlines()

    assignment_re = re.compile(
        r"^\s*(?:(?:const|let|var)\s+)?"
        r"([A-Za-z_$][\w$]*)\s*=\s*(.*?)\s*;?\s*$"
    )

    identifier_re = re.compile(
        r"\b[A-Za-z_$][\w$]*\b"
    )

    for line_no, line in enumerate(lines, 1):

        stripped = line.strip()

        if not stripped:
            continue

        if stripped.startswith(("//", "/*", "*")):
            continue

        assignment = assignment_re.match(line)

        if assignment:
            variable, rhs = assignment.groups()

            rhs_names = set(
                identifier_re.findall(rhs)
            )

            rhs_is_tainted = (
                bool(JS_SOURCES.search(rhs))
                or bool(rhs_names & tainted)
            )

            if JS_SAFE_SANITIZERS.search(rhs):
                tainted.discard(variable)

            elif rhs_is_tainted:
                tainted.add(variable)

            else:
                tainted.discard(variable)

        for sink_name, pattern, generic_reason in JS_SINKS:

            match = pattern.search(line)

            if not match:
                continue

            expression = match.group(
                match.lastindex or 1
            )

            names = set(
                identifier_re.findall(expression)
            )

            direct_source = bool(
                JS_SOURCES.search(expression)
            )

            flow = (
                direct_source
                or bool(names & tainted)
            )

            sanitized = bool(
                JS_SAFE_SANITIZERS.search(expression)
            )

            literal_only = bool(
                re.fullmatch(
                    r"""\s*(?:['"][^'"]*['"]|`[^$]*`)\s*""",
                    expression
                )
            )

            if flow and not sanitized:

                findings.append(
                    make_finding(
                        sink_name,
                        "XSS" if "XSS" in sink_name else "Code Injection",
                        "INDIKASI KUAT" if "XSS" in sink_name else "POTENSIAL",
                        line_no,
                        stripped,
                        generic_reason
                        + " Aliran input tidak tepercaya terdeteksi pada baris ini.",
                        (
                            "Untuk teks gunakan textContent. "
                            "Jika harus memasukkan HTML, sanitasi dengan "
                            "DOMPurify sebelum sink. Untuk eval/Function, "
                            "hindari eksekusi string."
                        ),
                        "Menengah"
                    )
                )

            elif not literal_only and not sanitized:

                findings.append(
                    make_finding(
                        sink_name,
                        "Code Injection" if "Code Injection" in sink_name else "XSS",
                        "PERLU DITINJAU",
                        line_no,
                        stripped,
                        generic_reason
                        + " Sumber nilai belum dapat dipastikan oleh analisis statis sederhana.",
                        (
                            "Telusuri asal nilai. Gunakan textContent "
                            "untuk teks, atau sanitasi HTML dengan "
                            "DOMPurify jika markup memang diperlukan."
                        ),
                        "Rendah"
                    )
                )

    return findings


# ============================================================
# HTML ANALYSIS
# ============================================================

def scan_html(code):
    findings = []
    lines = code.splitlines()

    for line_no, line in enumerate(lines, 1):

        stripped = line.strip()

        if not stripped:
            continue

        if re.search(
            r"\bon\w+\s*=\s*['\"][^'\"]*"
            r"(?:location|document\.cookie|URLSearchParams)",
            line,
            re.I
        ):

            findings.append(
                make_finding(
                    "HTML Inline Event Handler",
                    "XSS",
                    "PERLU DITINJAU",
                    line_no,
                    stripped,
                    (
                        "Inline event handler tampak menggunakan "
                        "sumber browser yang dapat dipengaruhi pengguna."
                    ),
                    (
                        "Pindahkan handler ke file JavaScript "
                        "dan validasi/encode data sesuai konteks."
                    ),
                    "Rendah"
                )
            )

        if re.search(
            r"<script\b[^>]*\bsrc\s*=\s*['\"]http://",
            line,
            re.I
        ):

            findings.append(
                make_finding(
                    "External Script over HTTP",
                    "Transport Security",
                    "POTENSIAL",
                    line_no,
                    stripped,
                    (
                        "Script eksternal dimuat melalui HTTP, "
                        "sehingga dapat dimodifikasi saat transit."
                    ),
                    (
                        "Gunakan HTTPS dan pastikan sumber "
                        "script tepercaya."
                    ),
                    "Menengah"
                )
            )

        if (
            re.search(r"<form\b", line, re.I)
            and re.search(
                r"\bmethod\s*=\s*['\"]?post",
                line,
                re.I
            )
        ):

            if not re.search(
                r"csrf|xsrf",
                code,
                re.I
            ):

                findings.append(
                    make_finding(
                        "POST Form - CSRF Token Not Obvious",
                        "CSRF",
                        "PERLU DITINJAU",
                        line_no,
                        stripped,
                        (
                            "Form POST ditemukan, tetapi token CSRF "
                            "tidak tampak pada source yang dipindai. "
                            "Validasi juga proteksi di backend."
                        ),
                        (
                            "Gunakan token CSRF yang divalidasi "
                            "server-side dan cookie SameSite "
                            "yang sesuai."
                        ),
                        "Rendah"
                    )
                )

    return findings


# ============================================================
# PHP TAINT ANALYSIS
# ============================================================

def scan_php_taint(code):
    findings = []
    tainted = set()

    source = re.compile(
        r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b",
        re.I
    )

    assignment = re.compile(
        r"\$([A-Za-z_]\w*)\s*=\s*(.+?);?\s*$"
    )

    variable = re.compile(
        r"\$([A-Za-z_]\w*)"
    )

    sinks = re.compile(
        r"\b(?:mysqli_query|mysql_query|pg_query|sqlite_query)\s*\((.*)|"
        r"->\s*query\s*\((.*)",
        re.I
    )

    sanitizers = re.compile(
        r"\b(?:htmlspecialchars|intval|filter_var|"
        r"mysqli_real_escape_string)\s*\(",
        re.I
    )

    for line_no, line in enumerate(code.splitlines(), 1):

        stripped = line.strip()

        if not stripped:
            continue

        if stripped.startswith(("//", "#", "*", "/*")):
            continue

        assignment_match = assignment.search(line)

        if assignment_match:

            name, rhs = assignment_match.groups()

            rhs_vars = set(
                variable.findall(rhs)
            )

            if sanitizers.search(rhs):
                tainted.discard(name)

            elif source.search(rhs) or rhs_vars & tainted:
                tainted.add(name)

            else:
                tainted.discard(name)

        sink_match = sinks.search(line)

        if sink_match:

            args = (
                sink_match.group(1)
                or sink_match.group(2)
                or ""
            )

            if (
                source.search(args)
                or (set(variable.findall(args)) & tainted)
            ):

                findings.append(
                    make_finding(
                        "PHP Taint Flow - Input ke Database Query",
                        "SQL Injection",
                        "INDIKASI KUAT",
                        line_no,
                        stripped,
                        (
                            "Input pengguna tampak mencapai fungsi query "
                            "melalui variabel yang dilacak."
                        ),
                        (
                            "Gunakan prepared statement dan bind parameter. "
                            "Escape string saja bukan pengganti "
                            "parameterized query."
                        ),
                        "Menengah"
                    )
                )

    return findings
    # ============================================================
# GENERAL SECURITY RULES
# ============================================================

GENERAL_RULES = [

    {
        "name": "SQL Query with Direct User Input",
        "category": "SQL Injection",
        "severity": "INDIKASI KUAT",
        "extensions": {".py", ".js", ".java", ".rb"},
        "pattern": re.compile(
            r"(?:execute|query|cursor\.execute)\s*\([^;\n]*"
            r"(?:request\.(?:args|form|values|GET|POST)|"
            r"req\.(?:query|body|params))",
            re.I
        ),
        "reason": (
            "Pemanggilan query tampak menggunakan "
            "input request secara langsung."
        ),
        "fix": (
            "Gunakan parameterized query/prepared statement."
        )
    },

    {
        "name": "Dangerous eval",
        "category": "Code Injection",
        "severity": "POTENSIAL",
        "extensions": {".py", ".js", ".php"},
        "pattern": re.compile(
            r"\beval\s*\(",
            re.I
        ),
        "reason": (
            "eval ditemukan dan dapat menjalankan "
            "ekspresi/kode secara dinamis."
        ),
        "fix": (
            "Hindari eval; gunakan parser atau logika eksplisit."
        )
    },

    {
        "name": "Command Execution",
        "category": "Command Injection",
        "severity": "PERLU DITINJAU",
        "extensions": {".py", ".php", ".js", ".rb"},
        "pattern": re.compile(
            r"\b(?:shell_exec|passthru|os\.system|"
            r"child_process\.exec|subprocess\.Popen|"
            r"subprocess\.run|system)\s*\(",
            re.I
        ),
        "reason": (
            "API eksekusi proses ditemukan. Risiko bergantung "
            "pada kontrol input dan cara argumen diberikan."
        ),
        "fix": (
            "Hindari shell dengan input mentah; gunakan "
            "argumen terpisah, validasi, dan allowlist."
        )
    },

    {
        "name": "Hardcoded Credential Candidate",
        "category": "Sensitive Information",
        "severity": "PERLU DITINJAU",
        "extensions": ALLOWED_EXTENSIONS,
        "pattern": re.compile(
            r"""(?i)\b(password|passwd|secret|api_key|apikey|access_token)\b\s*[:=]\s*["'][^"']{4,}["']"""
        ),
        "reason": (
            "Nilai string pada variabel yang menyerupai kredensial "
            "ditemukan. Bisa juga berupa placeholder atau nilai uji."
        ),
        "fix": (
            "Jangan commit secret aktif. Gunakan environment "
            "variable atau secret manager."
        )
    },

    {
        "name": "Weak Hash Algorithm",
        "category": "Cryptography",
        "severity": "PERLU DITINJAU",
        "extensions": ALLOWED_EXTENSIONS,
        "pattern": re.compile(
            r"\b(?:md5|sha1)\s*\(",
            re.I
        ),
        "reason": (
            "MD5/SHA1 ditemukan. Tidak otomatis rentan untuk "
            "semua penggunaan, tetapi tidak sesuai untuk "
            "penyimpanan password."
        ),
        "fix": (
            "Untuk password gunakan Argon2id, bcrypt, atau scrypt."
        )
    },

    {
        "name": "PHP Unsafe Unserialize",
        "category": "Unsafe Deserialization",
        "severity": "PERLU DITINJAU",
        "extensions": {".php", ".phtml"},
        "pattern": re.compile(
            r"\bunserialize\s*\(",
            re.I
        ),
        "reason": (
            "unserialize ditemukan. Risiko muncul jika data "
            "berasal dari sumber tidak tepercaya."
        ),
        "fix": (
            "Hindari unserialize pada data tidak tepercaya; "
            "pertimbangkan JSON."
        )
    }

]


# ============================================================
# MAIN SOURCE SCANNER
# ============================================================

def scan_source(code, extension):

    findings = []

    for line_no, line in enumerate(code.splitlines(), 1):

        stripped = line.strip()

        if not stripped:
            continue

        if stripped.startswith(
            ("//", "#", "*", "/*", "<!--")
        ):
            continue

        for rule in GENERAL_RULES:

            if extension not in rule["extensions"]:
                continue

            if rule["pattern"].search(line):

                findings.append(
                    make_finding(
                        rule["name"],
                        rule["category"],
                        rule["severity"],
                        line_no,
                        stripped,
                        rule["reason"],
                        rule["fix"],
                        "Rendah"
                    )
                )

    # JavaScript
    if extension in {
        ".js", ".jsx", ".mjs", ".cjs",
        ".ts", ".tsx"
    }:

        findings.extend(
            scan_javascript(code)
        )

    # HTML
    if extension in {".html", ".htm"}:

        findings.extend(
            scan_html(code)
        )

        script_pattern = re.compile(
            r"<script\b[^>]*>(.*?)</script\s*>",
            re.I | re.S
        )

        for match in script_pattern.finditer(code):

            prefix_lines = code[
                :match.start(1)
            ].count("\n")

            inline_findings = scan_javascript(
                match.group(1)
            )

            for finding in inline_findings:

                finding["line"] += prefix_lines

                findings.append(finding)

    # PHP
    if extension in {".php", ".phtml"}:

        findings.extend(
            scan_php_taint(code)
        )

    return deduplicate(findings)


# ============================================================
# MACHINE LEARNING PREDICTION
# ============================================================

def predict_with_model(code):

    if ml_model is None or vectorizer is None:

        return {
            "status": "MODEL TIDAK TERSEDIA",
            "confidence": None
        }

    try:

        matrix = vectorizer.transform([code])

        prediction = ml_model.predict(matrix)[0]

        vulnerable = str(prediction).lower() in {
            "1",
            "true",
            "vulnerable",
            "rentan"
        }

        confidence = None

        if hasattr(ml_model, "predict_proba"):

            confidence = round(
                float(
                    max(
                        ml_model.predict_proba(matrix)[0]
                    )
                ) * 100,
                1
            )

        return {
            "status": (
                "SINYAL RENTAN"
                if vulnerable
                else "SINYAL AMAN"
            ),
            "confidence": confidence
        }

    except Exception as exc:

        return {
            "status": "PREDIKSI GAGAL",
            "confidence": None,
            "error": str(exc)
        }


# ============================================================
# DETERMINE SECURITY STATUS
# ============================================================

def determine_status(findings):

    if any(
        x["severity"] == "INDIKASI KUAT"
        for x in findings
    ):
        return "INDIKASI KUAT"

    if any(
        x["severity"] == "POTENSIAL"
        for x in findings
    ):
        return "POTENSIAL"

    if findings:
        return "PERLU DITINJAU"

    return "TIDAK ADA POLA"

    # ============================================================
# HTML USER INTERFACE
# ============================================================

HTML_PAGE = r"""
<!DOCTYPE html>
<html lang="id">

<head>

<meta charset="UTF-8">

<meta name="viewport"
content="width=device-width, initial-scale=1.0">

<title>Kaydenn Sentinel AI</title>

<style>

:root {
    color-scheme: dark;
}

* {
    box-sizing: border-box;
}

body {
    margin: 0;
    padding: 32px 5%;
    background: #0b101b;
    color: #e5e7eb;
    font-family: Inter, Arial, sans-serif;
}

.container {
    max-width: 1150px;
    margin: auto;
}

h1 {
    color: #38bdf8;
    margin-bottom: 8px;
}

.subtitle,
.muted {
    color: #94a3b8;
    line-height: 1.6;
}

.panel,
.card,
.result {
    background: #172235;
    border: 1px solid #293950;
    border-radius: 14px;
}

.panel {
    padding: 24px;
    margin-top: 22px;
}

.dropzone {
    border: 2px dashed #278fc2;
    border-radius: 13px;
    padding: 42px 20px;
    text-align: center;
    background: #101b2b;
    transition: .2s;
}

.dropzone.dragover {
    border-color: #67e8f9;
    background: #123047;
    transform: scale(1.005);
}

.dropzone h3 {
    margin: 10px 0;
    color: #e2e8f0;
}

.dropzone p {
    color: #94a3b8;
}

button {
    background: #0284c7;
    color: white;
    padding: 11px 18px;
    border: 0;
    border-radius: 8px;
    cursor: pointer;
    font-weight: 700;
    margin: 5px 5px 5px 0;
}

button:disabled {
    opacity: .45;
    cursor: not-allowed;
}

.secondary {
    background: #334155;
}

.stats {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 12px;
    margin: 20px 0;
}

.card {
    padding: 17px;
}

.number {
    font-size: 25px;
    color: #38bdf8;
    font-weight: bold;
    margin-top: 8px;
}

progress {
    width: 100%;
    height: 17px;
    accent-color: #0ea5e9;
}

.result {
    padding: 18px;
    margin: 12px 0;
}

.finding {
    background: #101a2a;
    border-left: 4px solid #f59e0b;
    padding: 13px;
    margin-top: 10px;
    border-radius: 7px;
    line-height: 1.5;
    overflow-wrap: anywhere;
}

.finding.strong {
    border-color: #ef4444;
}

.finding.review {
    border-color: #64748b;
}

.tag {
    display: inline-block;
    padding: 5px 9px;
    border-radius: 20px;
    font-size: 12px;
    background: #713f12;
    color: #facc15;
}

.tag.strong {
    background: #7f1d1d;
    color: #fecaca;
}

.tag.none {
    background: #164e63;
    color: #bae6fd;
}

pre {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    background: #080e18;
    color: #7dd3fc;
    padding: 10px;
    border-radius: 7px;
}

.notice {
    color: #fbbf24;
    line-height: 1.6;
    font-size: 13px;
}

.path {
    overflow-wrap: anywhere;
    color: #cbd5e1;
}

@media(max-width:750px) {

    .stats {
        grid-template-columns: repeat(2, 1fr);
    }

    body {
        padding: 18px 4%;
    }

}

</style>

</head>

<body>

<div class="container">

<h1>SENTINEL AI</h1>

<p class="subtitle">
Local Static Code Security Analyzer —
pilih folder dengan drag & drop.
File source code diproses satu per satu di komputer lokal.
</p>


<div class="panel">

<h2>Analisis Project</h2>

<div id="dropzone" class="dropzone">

<div style="font-size:38px">📁</div>

<h3>Tarik folder project ke sini</h3>

<p>Atau pilih folder dari komputer</p>

<button type="button" id="browseBtn">
Pilih Folder Project
</button>

<input
    id="folderInput"
    type="file"
    webkitdirectory
    directory
    multiple
    hidden
>

</div>


<p id="folderName" class="path muted">
Belum ada folder yang dipilih.
</p>

<p class="notice">
Folder tidak dikirim sebagai arsip.
Browser hanya mengirim file source code yang didukung
satu per satu ke server lokal.
Folder dependency/cache diabaikan dan file di atas 2 MB dilewati.
</p>


<button id="startBtn" disabled>
Mulai Analisis
</button>

<button id="stopBtn" class="secondary" disabled>
Hentikan
</button>

<button id="clearBtn" class="secondary">
Bersihkan
</button>

<div id="message" class="muted">
Menunggu folder project.
</div>

</div>


<div class="stats">

<div class="card">
File diperiksa
<div class="number" id="scanned">0</div>
</div>

<div class="card">
Indikasi kuat
<div class="number" id="strong">0</div>
</div>

<div class="card">
Potensial
<div class="number" id="potential">0</div>
</div>

<div class="card">
Dilewati
<div class="number" id="skipped">0</div>
</div>

</div>


<div class="panel">

<h2>Progress</h2>

<progress
    id="progress"
    max="100"
    value="0">
</progress>

<p class="muted" id="progressText">
Belum dimulai.
</p>

</div>


<div class="panel">

<h2>Hasil Analisis</h2>

<div id="results" class="muted">
Belum ada hasil.
</div>

</div>

</div>


<script>

const ALLOWED = new Set([
    ".php", ".phtml",
    ".js", ".jsx", ".mjs", ".cjs",
    ".ts", ".tsx",
    ".py", ".java",
    ".c", ".cpp", ".h", ".hpp",
    ".cs", ".go", ".rb",
    ".swift", ".kt",
    ".html", ".htm", ".sql"
]);


const IGNORED = new Set([
    ".git", ".svn", ".hg",
    ".venv", "venv", "env",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".next", ".nuxt",
    ".cache",
    "vendor",
    "dist", "build", "target",
    ".idea", ".vscode",
    "coverage", ".turbo", ".output"
]);


const MAX_BYTES = 2 * 1024 * 1024;
const MAX_FILES = 200000;
const MAX_DISPLAY = 5000;


let selectedFiles = [];
let stopRequested = false;
let running = false;
let displayed = 0;


const $ = id => document.getElementById(id);


function extOf(name) {

    const i = name.lastIndexOf(".");

    return i >= 0
        ? name.slice(i).toLowerCase()
        : "";

}


function shouldIgnorePath(path) {

    return path.split("/").some(
        part => IGNORED.has(part)
    );

}


function formatBytes(n) {

    if (n < 1024) {
        return n + " B";
    }

    if (n < 1024 * 1024) {
        return (n / 1024).toFixed(1) + " KB";
    }

    return (n / 1024 / 1024).toFixed(1) + " MB";

}


function acceptFiles(fileList) {

    const accepted = [];
    let skipped = 0;

    for (const file of fileList) {

        const rel = file.webkitRelativePath || file.name;

        if (
            shouldIgnorePath(rel)
            || !ALLOWED.has(extOf(file.name))
            || file.size > MAX_BYTES
        ) {

            skipped++;
            continue;

        }

        accepted.push({
            file,
            path: rel
        });

        if (accepted.length >= MAX_FILES) {
            break;
        }

    }

    selectedFiles = accepted;

    $("folderName").textContent =
        `${accepted.length.toLocaleString()} file source code siap dipindai; ${skipped.toLocaleString()} file diabaikan saat seleksi.`;

    $("startBtn").disabled =
        accepted.length === 0 || running;

    $("message").textContent = accepted.length
        ? "Folder siap dianalisis."
        : "Tidak ditemukan file source code yang didukung dan memenuhi batas ukuran.";

    $("progress").value = 0;

    $("progressText").textContent =
        "Siap memulai.";

}


$("browseBtn").addEventListener(
    "click",
    () => $("folderInput").click()
);


$("folderInput").addEventListener(
    "change",
    e => acceptFiles(e.target.files)
);


const zone = $("dropzone");


zone.addEventListener("dragover", e => {

    e.preventDefault();

    zone.classList.add("dragover");

});


zone.addEventListener("dragleave", () => {

    zone.classList.remove("dragover");

});


async function walkEntry(entry, prefix, out) {

    if (!entry) {
        return;
    }

    if (entry.isFile) {

        await new Promise(resolve => {

            entry.file(file => {

                const rel = prefix + file.name;

                if (
                    !shouldIgnorePath(rel)
                    && ALLOWED.has(extOf(file.name))
                    && file.size <= MAX_BYTES
                ) {

                    out.push({
                        file,
                        path: rel
                    });

                }

                resolve();

            }, () => resolve());

        });

        return;

    }


    if (entry.isDirectory) {

        if (IGNORED.has(entry.name)) {
            return;
        }

        const reader = entry.createReader();

        while (true) {

            const entries = await new Promise(resolve => {

                reader.readEntries(
                    resolve,
                    () => resolve([])
                );

            });

            if (!entries.length) {
                break;
            }

            for (const child of entries) {

                if (out.length >= MAX_FILES) {
                    return;
                }

                await walkEntry(
                    child,
                    prefix + entry.name + "/",
                    out
                );

            }

        }

    }

}


zone.addEventListener("drop", async e => {

    e.preventDefault();

    zone.classList.remove("dragover");

    const out = [];

    const items = [
        ...(e.dataTransfer?.items || [])
    ];

    if (
        items.length
        && items.some(item => item.webkitGetAsEntry?.())
    ) {

        for (const item of items) {

            const entry = item.webkitGetAsEntry?.();

            if (entry) {

                await walkEntry(
                    entry,
                    "",
                    out
                );

            }

            if (out.length >= MAX_FILES) {
                break;
            }

        }

    } else {

        acceptFiles(e.dataTransfer.files);
        return;

    }


    selectedFiles = out.slice(0, MAX_FILES);

    $("folderName").textContent =
        `${selectedFiles.length.toLocaleString()} file source code ditemukan dari folder yang dijatuhkan.`;

    $("startBtn").disabled =
        selectedFiles.length === 0 || running;

    $("message").textContent = selectedFiles.length
        ? "Folder siap dianalisis."
        : "Browser tidak memberikan akses isi folder. Coba tombol Pilih Folder Project.";

});


function addResult(item) {

    if (displayed >= MAX_DISPLAY) {
        return;
    }

    displayed++;

    const card = document.createElement("div");

    card.className = "result";


    const title = document.createElement("strong");

    title.textContent = item.filename;

    card.appendChild(title);


    const meta = document.createElement("p");

    meta.className = "muted";

    meta.textContent =
        `${item.lines} baris · ${formatBytes(item.size)} · ML: ${item.ml.status}`;

    card.appendChild(meta);


    const badge = document.createElement("span");

    badge.className =
        "tag " +
        (
            item.status === "INDIKASI KUAT"
                ? "strong"
                : item.status === "TIDAK ADA POLA"
                    ? "none"
                    : ""
        );

    badge.textContent = item.status;

    card.appendChild(badge);


    for (const f of item.findings) {

        const box = document.createElement("div");

        box.className =
            "finding " +
            (
                f.severity === "INDIKASI KUAT"
                    ? "strong"
                    : f.severity === "PERLU DITINJAU"
                        ? "review"
                        : ""
            );


        const heading = document.createElement("strong");

        heading.textContent =
            `${f.name} — Baris ${f.line} · ${f.severity}`;

        box.appendChild(heading);


        const snippet = document.createElement("pre");

        snippet.textContent = f.snippet;

        box.appendChild(snippet);


        const reason = document.createElement("p");

        reason.textContent =
            "Analisis: " + f.reason;

        box.appendChild(reason);


        const fix = document.createElement("p");

        fix.textContent =
            "Rekomendasi: " + f.fix;

        box.appendChild(fix);


        const confidence = document.createElement("small");

        confidence.className = "muted";

        confidence.textContent =
            "Tingkat keyakinan analisis: " + f.confidence;

        box.appendChild(confidence);


        card.appendChild(box);

    }


    $("results").appendChild(card);

}


async function scanAll() {

    if (running || !selectedFiles.length) {
        return;
    }

    running = true;
    stopRequested = false;
    displayed = 0;

    $("results").textContent = "";

    $("startBtn").disabled = true;
    $("stopBtn").disabled = false;
    $("clearBtn").disabled = true;


    let scanned = 0;
    let skipped = 0;
    let strong = 0;
    let potential = 0;
    let review = 0;
    let totalFindings = 0;

    const total = selectedFiles.length;


    for (let i = 0; i < total; i++) {

        if (stopRequested) {
            break;
        }

        const entry = selectedFiles[i];

        try {

            const form = new FormData();

            form.append(
                "file",
                entry.file,
                entry.file.name
            );

            form.append(
                "filename",
                entry.path
            );


            const response = await fetch(
                "/scan-file",
                {
                    method: "POST",
                    body: form
                }
            );


            if (!response.ok) {

                skipped++;

            } else {

                const result = await response.json();

                scanned++;

                if (result.status === "INDIKASI KUAT") {
                    strong++;
                }

                else if (result.status === "POTENSIAL") {
                    potential++;
                }

                else if (result.status === "PERLU DITINJAU") {
                    review++;
                }

                totalFindings += result.findings.length;

                if (result.findings.length) {
                    addResult(result);
                }

            }

        } catch (err) {

            skipped++;

        }


        $("scanned").textContent =
            scanned.toLocaleString();

        $("strong").textContent =
            strong.toLocaleString();

        $("potential").textContent =
            (potential + review).toLocaleString();

        $("skipped").textContent =
            skipped.toLocaleString();


        $("progress").value =
            ((i + 1) / total) * 100;


        $("progressText").textContent =
            `${i + 1} / ${total} file diproses (${Math.round((i + 1) / total * 100)}%).`;


        $("message").textContent = stopRequested
            ? "Menghentikan pemindaian..."
            : `Memindai: ${entry.path}`;

    }


    running = false;

    $("startBtn").disabled = false;
    $("stopBtn").disabled = true;
    $("clearBtn").disabled = false;


    $("message").textContent = stopRequested
        ? "Pemindaian dihentikan oleh pengguna."
        : "Pemindaian selesai.";


    $("progressText").textContent =
        `${scanned} file diperiksa · ${skipped} dilewati · ${totalFindings} temuan tercatat.`;


    if (!displayed) {

        $("results").textContent =
            "Tidak ada pola yang terdeteksi. Ini bukan jaminan project bebas kerentanan.";

    }

    else if (totalFindings > displayed) {

        const note = document.createElement("p");

        note.className = "notice";

        note.textContent =
            "Tampilan hasil dibatasi untuk menjaga penggunaan memori browser.";

        $("results").appendChild(note);

    }

}


$("startBtn").addEventListener(
    "click",
    scanAll
);


$("stopBtn").addEventListener(
    "click",
    () => {
        stopRequested = true;
    }
);


$("clearBtn").addEventListener("click", () => {

    if (running) {
        return;
    }

    selectedFiles = [];

    $("folderInput").value = "";

    $("folderName").textContent =
        "Belum ada folder yang dipilih.";

    $("message").textContent =
        "Menunggu folder project.";

    $("results").textContent =
        "Belum ada hasil.";

    $("scanned").textContent =
        $("strong").textContent =
        $("potential").textContent =
        $("skipped").textContent = "0";

    $("progress").value = 0;

    $("progressText").textContent =
        "Belum dimulai.";

    $("startBtn").disabled = true;

});

</script>

</body>
</html>
"""
# ============================================================
# FLASK ROUTES
# ============================================================

@app.route("/", methods=["GET"])
def index():

    return render_template_string(HTML_PAGE)


@app.route("/scan-file", methods=["POST"])
def scan_file_route():

    uploaded = request.files.get("file")

    filename = request.form.get(
        "filename",
        "unknown"
    )

    if uploaded is None:

        return jsonify(
            error="File tidak ditemukan."
        ), 400


    extension = Path(filename).suffix.lower()

    if extension not in ALLOWED_EXTENSIONS:

        return jsonify(
            error="Ekstensi tidak didukung."
        ), 400


    raw = uploaded.read(
        MAX_FILE_SIZE + 1
    )

    if len(raw) > MAX_FILE_SIZE:

        return jsonify(
            error="File melebihi batas 2 MB."
        ), 413


    try:

        code_text = raw.decode("utf-8")

    except UnicodeDecodeError:

        code_text = raw.decode("latin-1")


    findings = scan_source(
        code_text,
        extension
    )

    status = determine_status(
        findings
    )

    ml = predict_with_model(
        code_text
    )


    return jsonify({

        "filename": filename,

        "size": len(raw),

        "lines": len(
            code_text.splitlines()
        ),

        "status": status,

        "findings": findings,

        "ml": ml

    })


@app.errorhandler(413)
def too_large(_error):

    return jsonify(
        error="Ukuran file terlalu besar."
    ), 413


# ============================================================
# RUN APPLICATION
# ============================================================

if __name__ == "__main__":

    print("========================================")
    print("          KAYDENN SENTINEL AI")
    print("========================================")

    print("Buka: http://127.0.0.1:5000")

    print("Mode: browser drag-and-drop, localhost")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        threaded=True
    )
    