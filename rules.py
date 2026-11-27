"""SafeSeeker rule definitions.

Every rule is a plain dict: id, name, CWE, OWASP Top 10 category,
severity, category, regex pattern (or None for AST checks), the file
types it applies to, an AST check id (or None), a human-readable reason
and a fix. All rules here are original work written for SafeSeeker --
they describe the same *kinds* of problems any scanner covers, but the
wording, ids and checks are our own.
"""

VERSION = "1.0.0"

SEVERITIES = ("critical", "high", "medium", "low")

# File-type selectors. None means "every text file".
PY = (".py",)
JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
WEB = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".html", ".htm")
PHP = (".php",)
GO = (".go",)
JAVA = (".java", ".kt")
CSHARP = (".cs",)
RUBY = (".rb",)
SQL = (".sql",)
DOCKER = ("Dockerfile", ".dockerfile")
K8S = (".yaml", ".yml")
TF = (".tf",)
GHA = (".yaml", ".yml")
NGINX = (".conf",)
MOBILE = (".xml", ".plist", ".swift", ".kt", ".java")
SHELL = (".sh", ".bash")
ANY_CODE = (".py", ".js", ".jsx", ".ts", ".tsx", ".php", ".go", ".java",
            ".kt", ".rb", ".cs", ".c", ".cpp", ".h")


def R(rule_id, name, cwe, owasp, severity, category, reason, fix,
      pattern=None, exts=None, ast=None):
    return {
        "id": rule_id, "name": name, "cwe": cwe, "owasp": owasp,
        "severity": severity, "category": category, "reason": reason,
        "fix": fix, "pattern": pattern, "exts": exts, "ast": ast,
    }


RULES = []

# ---------------------------------------------------------------- secrets
RULES += [
    R("S-01", "AWS access key ID", "CWE-798", "A07:2021", "critical",
      "secrets", "An AWS access key ID is committed in source code. Anyone "
      "who sees it can try it against AWS.",
      "Revoke the key in IAM, remove it from the code, and load credentials "
      "from environment variables or a secrets manager.",
      pattern=r"AKIA[0-9A-Z]{16}"),
    R("S-02", "AWS secret access key", "CWE-798", "A07:2021", "critical",
      "secrets", "A value assigned to an AWS secret key variable looks like "
      "a real 40-character AWS secret.",
      "Revoke the key, remove it from the code, and use IAM roles or a "
      "secrets manager instead.",
      pattern=r"(?i)aws_secret_access_key\s*=\s*['\"][0-9A-Za-z/+=]{40}['\"]"),
    R("S-03", "GitHub personal access token", "CWE-798", "A07:2021", "high",
      "secrets", "A GitHub personal access token (ghp_...) is present in "
      "code. It grants access to the account or repositories it was made for.",
      "Revoke the token on GitHub, remove it from the code, and read it from "
      "an environment variable or secret store.",
      pattern=r"ghp_[A-Za-z0-9]{36}"),
    R("S-04", "GitHub OAuth token", "CWE-798", "A07:2021", "high",
      "secrets", "A GitHub OAuth token (gho_...) is present in code.",
      "Revoke the token, remove it from the code, and load it from a secret "
      "store at runtime.",
      pattern=r"gho_[A-Za-z0-9]{36}"),
    R("S-05", "GitLab personal access token", "CWE-798", "A07:2021", "high",
      "secrets", "A GitLab personal access token (glpat-...) is present in code.",
      "Revoke the token in GitLab, remove it from the code, and load it from "
      "a secret store at runtime.",
      pattern=r"glpat-[A-Za-z0-9_\-]{20}"),
    R("S-06", "Slack token", "CWE-798", "A07:2021", "high",
      "secrets", "A Slack token (xoxb/xoxp/xoxa/xoxr/xoxs...) is present in code.",
      "Revoke the token in Slack, remove it from the code, and load it from "
      "a secret store at runtime.",
      pattern=r"xox[baprs]-[0-9A-Za-z\-]{10,}"),
    R("S-07", "Slack webhook URL", "CWE-798", "A07:2021", "high",
      "secrets", "A Slack incoming-webhook URL is present in code. Anyone "
      "with it can post messages to that Slack channel.",
      "Regenerate the webhook, remove the URL from the code, and load it "
      "from a secret store at runtime.",
      pattern=r"https://hooks\.slack\.com/services/T[A-Za-z0-9_/+\-]{20,}"),
    R("S-08", "Stripe live secret key", "CWE-798", "A07:2021", "critical",
      "secrets", "A Stripe live secret key (sk_live_...) is present in code. "
      "It can move real money.",
      "Roll the key in the Stripe dashboard, remove it from the code, and "
      "load it from a secret store at runtime.",
      pattern=r"sk_live_[0-9a-zA-Z]{24,}"),
    R("S-09", "Stripe live publishable key in server code", "CWE-200",
      "A07:2021", "medium", "secrets", "A Stripe live publishable key is "
      "hardcoded. Publishable keys are meant for the browser, and hardcoding "
      "any key makes rotation painful.",
      "Move the key to configuration loaded from the environment.",
      pattern=r"pk_live_[0-9a-zA-Z]{24,}"),
    R("S-10", "OpenAI API key", "CWE-798", "A07:2021", "high",
      "secrets", "An OpenAI API key (sk-proj-... or sk-...) is present in code.",
      "Revoke the key in the OpenAI dashboard, remove it from the code, and "
      "load it from a secret store at runtime.",
      pattern=r"sk-(?:proj-)?[A-Za-z0-9_\-]{20,}"),
    R("S-11", "Anthropic API key", "CWE-798", "A07:2021", "high",
      "secrets", "An Anthropic API key (sk-ant-...) is present in code.",
      "Revoke the key, remove it from the code, and load it from a secret "
      "store at runtime.",
      pattern=r"sk-ant-[A-Za-z0-9_\-]{20,}"),
    R("S-12", "Google API key", "CWE-798", "A07:2021", "high",
      "secrets", "A Google API key (AIza...) is present in code.",
      "Restrict and rotate the key in Google Cloud Console, remove it from "
      "the code, and load it from a secret store at runtime.",
      pattern=r"AIza[0-9A-Za-z_\-]{35}"),
    R("S-13", "Private key material", "CWE-798", "A07:2021", "critical",
      "secrets", "A PEM private key block is present in the scanned files. "
      "Private keys must never be committed.",
      "Remove the key, revoke/replace it, and load keys from a vault or a "
      "file outside version control.",
      pattern=r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    R("S-14", "JSON Web Token", "CWE-798", "A07:2021", "high",
      "secrets", "A value that looks like a signed JWT is present in code. "
      "Tokens can be replayed until they expire.",
      "Remove the token, treat it as compromised, and obtain tokens at "
      "runtime from the identity provider.",
      pattern=r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    R("S-15", "Hardcoded password", "CWE-798", "A07:2021", "high",
      "secrets", "A password is assigned a literal value in code.",
      "Remove the literal, prompt for the password or read it from a secret "
      "store, and rotate the exposed password.",
      pattern=r"(?i)\b(password|passwd|pwd)\b\s*=\s*['\"]?[^'\"\s\n]{4,}['\"]?"),
    R("S-16", "Credentials in connection string", "CWE-798", "A07:2021",
      "high", "secrets", "A database or service URL contains a username and "
      "password in plain text.",
      "Move credentials out of the URL into separate configuration loaded "
      "from a secret store, and rotate the exposed password.",
      pattern=r"(?i)(postgres|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:]+:[^/\s@]+@"),
    R("S-17", "Twilio API key", "CWE-798", "A07:2021", "high",
      "secrets", "A Twilio API key (SK...) is present in code.",
      "Revoke the key in the Twilio console, remove it from the code, and "
      "load it from a secret store at runtime.",
      pattern=r"SK[0-9a-f]{32}"),
    R("S-18", "SendGrid API key", "CWE-798", "A07:2021", "high",
      "secrets", "A SendGrid API key (SG....) is present in code.",
      "Revoke the key, remove it from the code, and load it from a secret "
      "store at runtime.",
      pattern=r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}"),
    R("S-19", "Mailgun API key", "CWE-798", "A07:2021", "high",
      "secrets", "A Mailgun API key (key-...) is present in code.",
      "Rotate the key in Mailgun, remove it from the code, and load it from "
      "a secret store at runtime.",
      pattern=r"key-[0-9a-z]{32}"),
    R("S-20", "Telegram bot token", "CWE-798", "A07:2021", "high",
      "secrets", "A Telegram bot token is present in code. Anyone with it "
      "can control the bot.",
      "Revoke the token with @BotFather, remove it from the code, and load "
      "it from a secret store at runtime.",
      pattern=r"[0-9]{8,10}:[A-Za-z0-9_\-]{35}"),
    R("S-21", "npm access token", "CWE-798", "A07:2021", "high",
      "secrets", "An npm access token (npm_...) is present in code.",
      "Revoke the token on npm, remove it from the code, and load it from a "
      "secret store at runtime.",
      pattern=r"npm_[A-Za-z0-9]{36}"),
    R("S-22", "PyPI API token", "CWE-798", "A07:2021", "high",
      "secrets", "A PyPI API token (pypi-...) is present in code.",
      "Revoke the token on PyPI, remove it from the code, and load it from "
      "a secret store at runtime.",
      pattern=r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{10,}"),
    R("S-23", "Docker Hub access token", "CWE-798", "A07:2021", "high",
      "secrets", "A Docker Hub personal access token (dckr_pat_...) is present.",
      "Revoke the token in Docker Hub, remove it from the code, and load it "
      "from a secret store at runtime.",
      pattern=r"dckr_pat_[A-Za-z0-9_\-]{20,}"),
    R("S-24", "Discord webhook URL", "CWE-798", "A07:2021", "high",
      "secrets", "A Discord webhook URL is present in code. Anyone with it "
      "can post to that Discord channel.",
      "Regenerate the webhook, remove the URL from the code, and load it "
      "from a secret store at runtime.",
      pattern=r"https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_\-]{20,}"),
    R("S-25", "High-entropy secret assignment", "CWE-798", "A07:2021",
      "high", "secrets", "A variable named like a key, secret or token is "
      "assigned a long random-looking literal. This is usually a real "
      "credential pasted into code.",
      "Move the value to a secret store or environment variable and rotate "
      "it if it was ever committed.",
      pattern=r"(?i)\b(api[_-]?key|secret|auth[_-]?token|access[_-]?token)\b\s*[:=]\s*['\"][A-Za-z0-9_\-/+=]{20,}['\"]"),
    R("S-26", "Committed .env file with real values", "CWE-798", "A07:2021",
      "high", "secrets", "A .env file with real-looking values is present. "
      "Env files must never be committed.",
      "Add .env to .gitignore, delete it from version control history, "
      "rotate every credential it held, and keep secrets in a vault.",
      pattern=r"^[A-Z][A-Z0-9_]{2,}=.{8,}$",
      exts=(".env",)),
    R("S-27", "Real value in .env.example", "CWE-798", "A07:2021", "medium",
      "secrets", "An .env.example file contains a real-looking value instead "
      "of a placeholder. Example files are copied by everyone, so a real "
      "value here spreads fast.",
      "Replace the value with an obvious placeholder such as CHANGE_ME.",
      pattern=r"^[A-Z][A-Z0-9_]{2,}=(?!CHANGE_ME|your-|example|placeholder|xxx|test|dummy|TODO)[^\s]{8,}$",
      exts=(".env.example",)),
    R("S-28", "Secret behind a public client prefix", "CWE-798", "A07:2021",
      "high", "secrets", "A secret-looking value is stored in a NEXT_PUBLIC_, "
      "VITE_ or EXPO_PUBLIC_ variable. Those prefixes are shipped to the "
      "browser in the client bundle.",
      "Keep secrets server-side only. Use a server API route or server "
      "action instead of exposing the key to the client.",
      pattern=r"(?i)\b(NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_)[A-Z0-9_]*(KEY|SECRET|PASSWORD|TOKEN)\b\s*[:=]\s*['\"][^'\"\n]{8,}['\"]"),
    R("S-29", "Bearer token in code", "CWE-798", "A07:2021", "high",
      "secrets", "A literal Bearer token is present in code.",
      "Remove the token, obtain it at runtime from the identity provider, "
      "and rotate it if it was committed.",
      pattern=r"(?i)Authorization:\s*Bearer\s+[A-Za-z0-9\-._~+/=]{20,}"),
    R("S-30", "Hugging Face token", "CWE-798", "A07:2021", "high",
      "secrets", "A Hugging Face access token (hf_...) is present in code.",
      "Revoke the token on Hugging Face, remove it from the code, and load "
      "it from a secret store at runtime.",
      pattern=r"hf_[A-Za-z0-9]{20,}"),
]

# ------------------------------------------------------- Python AST rules
# These have no regex pattern: they are checked by the real Python AST
# visitor in ast_checks.py, which understands code structure.
RULES += [
    R("P-01", "Python eval() of untrusted input", "CWE-95", "A03:2021",
      "critical", "python-ast", "eval() executes a string as Python code. "
      "If any part of the string comes from a user, it is remote code execution.",
      "Remove eval(). Parse the data instead (ast.literal_eval for literals, "
      "json.loads for JSON) or use a safe expression evaluator.",
      ast="eval"),
    R("P-02", "Python exec() of untrusted input", "CWE-95", "A03:2021",
      "critical", "python-ast", "exec() executes a string as Python code. "
      "If any part of the string comes from a user, it is remote code execution.",
      "Remove exec(). Restructure the code so no user input is executed, or "
      "use a sandboxed evaluator.",
      ast="exec"),
    R("P-03", "Dynamic __import__()", "CWE-95", "A03:2021", "high",
      "python-ast", "A module name built from a variable is imported at "
      "runtime. An attacker who controls the name can load arbitrary code.",
      "Import from a fixed allow-list of module names only; never import a "
      "name taken from user input.",
      ast="dunder_import"),
    R("P-04", "compile() of a string", "CWE-95", "A03:2021", "medium",
      "python-ast", "compile() turns a string into executable code. Combined "
      "with eval/exec it is code injection.",
      "Avoid compiling strings from user input. If you must compile, only "
      "compile constants you wrote yourself.",
      ast="compile"),
    R("P-05", "Unsafe pickle deserialization", "CWE-502", "A08:2021",
      "critical", "python-ast", "pickle.load/loads on data you did not create "
      "yourself executes arbitrary code during unpickling.",
      "Never unpickle untrusted data. Use json, or sign the payload with "
      "hmac and verify the signature before unpickling.",
      ast="pickle"),
    R("P-06", "Unsafe marshal deserialization", "CWE-502", "A08:2021",
      "critical", "python-ast", "marshal.load/loads on untrusted data can "
      "execute arbitrary code.",
      "Never unmarshal untrusted data. Use json or another safe format.",
      ast="marshal"),
    R("P-07", "Unsafe yaml.load()", "CWE-502", "A08:2021", "high",
      "python-ast", "yaml.load() without an explicit safe Loader can "
      "construct arbitrary Python objects.",
      "Use yaml.safe_load(), or pass Loader=yaml.SafeLoader explicitly.",
      ast="yaml_load"),
    R("P-08", "shelve.open() deserialization", "CWE-502", "A08:2021",
      "high", "python-ast", "shelve uses pickle under the hood, so opening a "
      "shelve file you did not create can execute code.",
      "Do not open shelve files from untrusted sources. Use a database or "
      "JSON file instead.",
      ast="shelve"),
    R("P-09", "subprocess with shell=True", "CWE-78", "A03:2021", "high",
      "python-ast", "shell=True passes the command through a shell, so any "
      "user input in the command string becomes command injection.",
      "Use shell=False with a list of arguments, and never build the command "
      "from untrusted input.",
      ast="shell_true"),
    R("P-10", "os.system() command execution", "CWE-78", "A03:2021", "high",
      "python-ast", "os.system() runs a string in the shell. User input in "
      "that string is command injection.",
      "Use subprocess.run() with shell=False and a list of arguments.",
      ast="os_system"),
    R("P-11", "os.popen() command execution", "CWE-78", "A03:2021", "high",
      "python-ast", "os.popen() runs a string in the shell. User input in "
      "that string is command injection.",
      "Use subprocess.run() with shell=False and a list of arguments.",
      ast="os_popen"),
    R("P-12", "os.exec/spawn family", "CWE-78", "A03:2021", "medium",
      "python-ast", "os.exec* / os.spawn* replace or start a process from a "
      "program path and arguments. A user-controlled path or argument can "
      "run an unexpected program.",
      "Validate the program path against an allow-list and pass arguments "
      "as a list, never a shell string.",
      ast="os_exec"),
    R("P-13", "MD5 hash", "CWE-327", "A02:2021", "medium",
      "python-ast", "MD5 is broken: collisions are trivial to produce, so it "
      "must not be used for security decisions.",
      "Use SHA-256 or better (hashlib.sha256) for integrity, and a password "
      "hashing function such as bcrypt or argon2 for passwords.",
      ast="md5"),
    R("P-14", "SHA-1 hash", "CWE-327", "A02:2021", "medium",
      "python-ast", "SHA-1 is broken: practical collisions exist, so it must "
      "not be used for security decisions.",
      "Use SHA-256 or better for integrity, and bcrypt or argon2 for passwords.",
      ast="sha1"),
    R("P-15", "random module used for a secret", "CWE-338", "A02:2021",
      "high", "python-ast", "The random module is not cryptographically "
      "secure. Tokens, passwords, OTPs or keys made with it are predictable.",
      "Use the secrets module (secrets.token_hex, secrets.choice) for "
      "anything security related.",
      ast="weak_random"),
    R("P-16", "TLS verification disabled", "CWE-295", "A02:2021", "high",
      "python-ast", "An unverified SSL context (or CERT_NONE) accepts any "
      "certificate, including an attacker's. This enables man-in-the-middle attacks.",
      "Use the default verified context (ssl.create_default_context()) and "
      "never disable verification, even in tests.",
      ast="tls_unverified"),
    R("P-17", "requests with verify=False", "CWE-295", "A02:2021", "high",
      "python-ast", "verify=False tells requests to accept any TLS "
      "certificate, enabling man-in-the-middle attacks.",
      "Remove verify=False. If the server has a bad certificate, fix the "
      "certificate instead of disabling the check.",
      ast="requests_no_verify"),
    R("P-18", "JWT decoded without verification", "CWE-347", "A02:2021",
      "critical", "python-ast", "A JWT is decoded with verification off, or "
      "with the 'none' algorithm. Anyone can forge such a token.",
      "Always verify the signature with the issuer's key and an explicit "
      "allow-list of algorithms (for example algorithms=['HS256']).",
      ast="jwt_no_verify"),
    R("P-19", "Flask debug mode enabled", "CWE-489", "A05:2021", "high",
      "python-ast", "app.run(debug=True) enables the debugger and the "
      "reloader. The debugger can execute code, and debug pages leak internals.",
      "Never enable debug mode outside local development. Set debug=False "
      "and run behind a production WSGI server.",
      ast="flask_debug"),
    R("P-20", "Hardcoded application secret key", "CWE-798", "A07:2021",
      "high", "python-ast", "A Flask/Django SECRET_KEY is hardcoded. Anyone "
      "who reads the code can forge sessions and signed tokens.",
      "Load the secret key from an environment variable or secret store, and "
      "rotate the exposed key.",
      ast="hardcoded_secret_key"),
    R("P-21", "Django DEBUG=True", "CWE-489", "A05:2021", "high",
      "python-ast", "DEBUG=True in a Django settings file exposes detailed "
      "error pages with settings, paths and code.",
      "Set DEBUG=False in every deployed environment and keep debug settings "
      "in a local-only file.",
      ast="django_debug"),
    R("P-22", "Server-side template injection risk", "CWE-94", "A03:2021",
      "high", "python-ast", "render_template_string() (or jinja2 Template) "
      "renders a template built from a variable. User-controlled template "
      "text is server-side template injection.",
      "Render only templates you wrote yourself. Pass user data as template "
      "variables, never as template text.",
      ast="ssti"),
    R("P-23", "Jinja2 autoescape disabled", "CWE-79", "A03:2021", "high",
      "python-ast", "A Jinja2 Environment with autoescape=False renders user "
      "data as raw HTML, which is stored/reflected XSS.",
      "Leave autoescape on (the default) and escape user data explicitly "
      "where raw HTML is truly needed.",
      ast="jinja_no_escape"),
    R("P-24", "XML parsing without defusedxml", "CWE-611", "A05:2021",
      "medium", "python-ast", "xml.etree / lxml parsing of untrusted XML can "
      "be abused for XML external entity (XXE) attacks.",
      "Parse untrusted XML with defusedxml, or disable entity resolution "
      "and external DTDs.",
      ast="xml_parse"),
    R("P-25", "tarfile/zipfile extractall without filter", "CWE-22",
      "A01:2021", "high", "python-ast", "extractall() on an archive you did "
      "not create can write files outside the target directory (Zip-Slip).",
      "Validate every member path stays inside the target directory, or use "
      "filter='data' (Python 3.12+) on extractall().",
      ast="extractall"),
    R("P-26", "User input passed to a shell", "CWE-78", "A03:2021", "high",
      "python-ast", "input() (or a request value) is passed straight into a "
      "subprocess or os.* call.",
      "Validate the input against an allow-list and pass it as a single "
      "list argument with shell=False.",
      ast="input_to_shell"),
    R("P-27", "SQL built from string concatenation", "CWE-89", "A03:2021",
      "high", "python-ast", "A SQL query is built by concatenating strings "
      "or formatting user input into the query. That is SQL injection.",
      "Use parameterized queries (placeholders like %s or ?) and pass user "
      "data as parameters, never inside the SQL text.",
      ast="sql_concat"),
    R("P-28", "File opened with a user-controlled path", "CWE-22", "A01:2021",
      "medium", "python-ast", "open() is called with a path taken from a "
      "variable that looks user-controlled. Without validation this is path "
      "traversal.",
      "Resolve the path, check it stays inside the intended directory, and "
      "reject '..' and absolute paths.",
      ast="open_user_path"),
    R("P-29", "Path joined with user input", "CWE-22", "A01:2021", "medium",
      "python-ast", "os.path.join() is called with a value that looks "
      "user-controlled. Without validation this is path traversal.",
      "Resolve the joined path and check it stays inside the intended "
      "directory before opening it.",
      ast="join_user_path"),
    R("P-30", "tempfile.mktemp() race condition", "CWE-377", "A01:2021",
      "medium", "python-ast", "tempfile.mktemp() only returns a name; another "
      "process can create the file first (symlink attack).",
      "Use tempfile.mkstemp() or NamedTemporaryFile, which create the file "
      "atomically.",
      ast="mktemp"),
    R("P-31", "Server binds to 0.0.0.0", "CWE-200", "A05:2021", "low",
      "python-ast", "Binding to 0.0.0.0 exposes the service on every network "
      "interface, including public ones.",
      "Bind to 127.0.0.1 for local-only services, or put the service behind "
      "a firewall / reverse proxy.",
      ast="bind_all"),
    R("P-32", "Weak PBKDF2 iteration count", "CWE-916", "A02:2021", "medium",
      "python-ast", "PBKDF2 with a low iteration count is fast to brute-force.",
      "Use at least 600,000 iterations for PBKDF2-HMAC-SHA256 (OWASP "
      "guidance), or prefer bcrypt / argon2.",
      ast="weak_pbkdf2"),
    R("P-33", "DES / RC4 cipher", "CWE-327", "A02:2021", "high",
      "python-ast", "DES and RC4 are broken ciphers and must not be used.",
      "Use AES-GCM (or ChaCha20-Poly1305) from the cryptography library.",
      ast="weak_cipher"),
    R("P-34", "chmod 0o777", "CWE-732", "A01:2021", "medium",
      "python-ast", "os.chmod with 0o777 makes a file readable, writable and "
      "executable by everyone on the system.",
      "Use the least privilege needed, for example 0o600 for secrets and "
      "0o644 for normal files.",
      ast="chmod_777"),
    R("P-35", "SSRF: requests with a variable URL", "CWE-918", "A10:2021",
      "medium", "python-ast", "requests is called with a URL held in a "
      "variable. If that URL comes from a user, the server can be made to "
      "request internal services (SSRF).",
      "Validate the URL against an allow-list of hosts and schemes, and "
      "block private/reserved IP ranges.",
      ast="ssrf_requests"),
    R("P-36", "hashlib.new() with MD5/SHA-1", "CWE-327", "A02:2021",
      "medium", "python-ast", "hashlib.new('md5') or ('sha1') selects a broken "
      "hash algorithm.",
      "Use hashlib.sha256() or better directly.",
      ast="hashlib_new_weak"),
    R("P-37", "markupsafe Markup() on a variable", "CWE-79", "A03:2021",
      "high", "python-ast", "Markup() marks a string as safe HTML without "
      "escaping it. If the value is user-controlled it is XSS.",
      "Escape user data with markupsafe.escape() and only mark strings you "
      "built yourself as safe.",
      ast="markup_unsafe"),
    R("P-38", "Insecure deserialization via dill/cloudpickle", "CWE-502",
      "A08:2021", "critical", "python-ast", "dill and cloudpickle loads "
      "execute arbitrary code on untrusted data, just like pickle.",
      "Never load dill/cloudpickle data you did not create. Use json or a "
      "signed format instead.",
      ast="dill_pickle"),
]

# -------------------------------------------------------------------- XSS
RULES += [
    R("X-01", "innerHTML assignment", "CWE-79", "A03:2021", "high",
      "xss", "Assigning to innerHTML renders a string as HTML. If the string "
      "contains user data it is cross-site scripting (XSS).",
      "Use textContent for text, or build DOM nodes with createElement and "
      "escape user data. Only use innerHTML with trusted, constant HTML.",
      pattern=r"\.innerHTML\s*=", exts=JS),
    R("X-02", "dangerouslySetInnerHTML (React)", "CWE-79", "A03:2021",
      "high", "xss", "dangerouslySetInnerHTML renders raw HTML in React. "
      "User data in it is XSS.",
      "Avoid it. Render data as normal JSX children, or sanitize with a "
      "library such as DOMPurify first.",
      pattern=r"dangerouslySetInnerHTML", exts=JS),
    R("X-03", "v-html directive (Vue)", "CWE-79", "A03:2021", "high",
      "xss", "v-html renders raw HTML in Vue. User data in it is XSS.",
      "Use {{ }} interpolation instead, which escapes by default, or "
      "sanitize with DOMPurify first.",
      pattern=r"v-html\s*=", exts=JS),
    R("X-04", "document.write()", "CWE-79", "A03:2021", "high",
      "xss", "document.write() writes a string straight into the page as "
      "HTML. User data in it is XSS.",
      "Use textContent or DOM APIs instead of document.write().",
      pattern=r"document\.write\s*\(", exts=JS),
    R("X-05", "insertAdjacentHTML()", "CWE-79", "A03:2021", "high",
      "xss", "insertAdjacentHTML() parses a string as HTML. User data in it "
      "is XSS.",
      "Use textContent / createElement, or sanitize the HTML with DOMPurify.",
      pattern=r"insertAdjacentHTML\s*\(", exts=JS),
    R("X-06", "outerHTML assignment", "CWE-79", "A03:2021", "high",
      "xss", "Assigning to outerHTML renders a string as HTML, like innerHTML.",
      "Use textContent or DOM APIs, and escape user data.",
      pattern=r"\.outerHTML\s*=", exts=JS),
    R("X-07", "jQuery .html() with a variable", "CWE-79", "A03:2021",
      "high", "xss", "jQuery .html() with a non-constant argument renders raw "
      "HTML. User data in it is XSS.",
      "Use .text() for text, or sanitize with DOMPurify before .html().",
      pattern=r"\$\s*\([^)]*\)\s*\.\s*html\s*\(\s*[^)'\"]", exts=JS),
    R("X-08", "PHP echo of request data", "CWE-79", "A03:2021", "high",
      "xss", "PHP echoes $_GET/$_POST/$_REQUEST (or $_COOKIE) without "
      "escaping. That is reflected XSS.",
      "Escape output with htmlspecialchars($value, ENT_QUOTES, 'UTF-8').",
      pattern=r"echo\s+[^;]*\$_(GET|POST|REQUEST|COOKIE)", exts=PHP),
    R("X-09", "PHP print of request data", "CWE-79", "A03:2021", "high",
      "xss", "PHP prints $_GET/$_POST/$_REQUEST without escaping. That is "
      "reflected XSS.",
      "Escape output with htmlspecialchars($value, ENT_QUOTES, 'UTF-8').",
      pattern=r"print\s+[^;]*\$_(GET|POST|REQUEST|COOKIE)", exts=PHP),
    R("X-10", "Flask/Jinja |safe filter", "CWE-79", "A03:2021", "high",
      "xss", "The Jinja |safe filter disables escaping for that value. If "
      "the value is user-controlled it is XSS.",
      "Remove |safe and let Jinja escape the value, or sanitize it first.",
      pattern=r"\|\s*safe\b", exts=(".py", ".html", ".htm", ".jinja", ".j2")),
    R("X-11", "Django mark_safe()", "CWE-79", "A03:2021", "high",
      "xss", "mark_safe() tells Django a string is safe HTML. User data "
      "marked safe is XSS.",
      "Do not mark user-controlled strings safe. Escape them with escape() "
      "or let the template engine do it.",
      pattern=r"mark_safe\s*\(", exts=PY),
    R("X-12", "Jinja2 autoescape off in template", "CWE-79", "A03:2021",
      "high", "xss", "A template disables autoescaping ({% autoescape false %}), "
      "so user data renders as raw HTML.",
      "Remove the autoescape-off block and let the engine escape output.",
      pattern=r"\{%\s*autoescape\s+false\s*%\}", exts=(".html", ".htm", ".jinja", ".j2")),
    R("X-13", "Angular bypassSecurityTrustHtml", "CWE-79", "A03:2021",
      "high", "xss", "bypassSecurityTrustHtml() tells Angular to trust a "
      "string as HTML, disabling its XSS protection.",
      "Do not bypass the sanitizer for user data. Use Angular's default "
      "binding, which escapes.",
      pattern=r"bypassSecurityTrust(Html|Script|Style|Url|ResourceUrl)\s*\(", exts=JS),
    R("X-14", "JavaScript eval()", "CWE-95", "A03:2021", "critical",
      "xss", "eval() in JavaScript executes a string as code. User data in "
      "it is code injection, and often XSS.",
      "Remove eval(). Parse data with JSON.parse or use a safe expression "
      "evaluator.",
      pattern=r"\beval\s*\(", exts=JS),
    R("X-15", "JavaScript new Function()", "CWE-95", "A03:2021", "high",
      "xss", "new Function() builds executable code from a string, like eval().",
      "Remove it. Use normal functions, or a safe expression evaluator.",
      pattern=r"new\s+Function\s*\(", exts=JS),
]

# ------------------------------------------------------------- SQL injection
RULES += [
    R("Q-01", "SQL query built with string concatenation (JS/TS)", "CWE-89",
      "A03:2021", "high", "sqli", "A SQL string is concatenated with a "
      "variable. That is SQL injection.",
      "Use parameterized queries (placeholders) and pass user data as "
      "parameters.",
      pattern=r"(?i)(SELECT|INSERT|UPDATE|DELETE)\b[^'\"`;\n]*\+\s*[A-Za-z_$]",
      exts=JS),
    R("Q-02", "SQL query built with a template literal", "CWE-89",
      "A03:2021", "high", "sqli", "A SQL string is built with a template "
      "literal containing ${...}. That is SQL injection.",
      "Use parameterized queries and pass user data as parameters.",
      pattern=r"(?i)`\s*(SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{",
      exts=JS),
    R("Q-03", "PHP SQL query with concatenation", "CWE-89", "A03:2021",
      "high", "sqli", "A PHP SQL string is concatenated with a variable.",
      "Use prepared statements (PDO::prepare with bound parameters, or "
      "mysqli prepared statements).",
      pattern=r"(?i)(mysql_query|mysqli_query|->query)\s*\([^)]*['\"][^'\"]*(SELECT|INSERT|UPDATE|DELETE)[^'\"]*['\"]\s*\.\s*\$",
      exts=PHP),
    R("Q-04", "PHP PDO query() with a variable", "CWE-89", "A03:2021",
      "high", "sqli", "PDO::query() is called with a variable instead of a "
      "prepared statement.",
      "Use PDO::prepare() with placeholders and execute() with bound values.",
      pattern=r"->query\s*\(\s*\$", exts=PHP),
    R("Q-05", "Go SQL built with fmt.Sprintf", "CWE-89", "A03:2021", "high",
      "sqli", "A SQL query is built with fmt.Sprintf. User data formatted "
      "into it is SQL injection.",
      "Use parameterized queries with ? placeholders and pass values as "
      "arguments to Query/Exec.",
      pattern=r"(?i)Sprintf\s*\(\s*[\"`](SELECT|INSERT|UPDATE|DELETE)\b",
      exts=GO),
    R("Q-06", "Java Statement with concatenated SQL", "CWE-89", "A03:2021",
      "high", "sqli", "A Java Statement executes SQL built by concatenation.",
      "Use PreparedStatement with ? placeholders and setString()/setInt() "
      "for user data.",
      pattern=r"(?i)execute(Query|Update|)\s*\(\s*['\"][^'\"]*(SELECT|INSERT|UPDATE|DELETE)[^'\"]*['\"]\s*\+",
      exts=JAVA),
    R("Q-07", "Ruby SQL string interpolation", "CWE-89", "A03:2021", "high",
      "sqli", "A Ruby SQL string interpolates a variable with #{...}.",
      "Use parameterized queries or ActiveRecord placeholders (? / named "
      "binds) instead of interpolation.",
      pattern=r"(?i)(where|find_by_sql|execute)\s*\(\s*[\"'].*#\{",
      exts=RUBY),
    R("Q-08", "C# SqlCommand with concatenated SQL", "CWE-89", "A03:2021",
      "high", "sqli", "A C# SqlCommand is built by concatenating a variable "
      "into the SQL text.",
      "Use SqlParameter objects with parameterized queries.",
      pattern=r"new\s+SqlCommand\s*\(\s*[^)]*\+", exts=CSHARP),
    R("Q-09", "Kotlin rawQuery with string template", "CWE-89", "A03:2021",
      "high", "sqli", "A Kotlin/SQLite rawQuery builds SQL from a string "
      "template containing $... .",
      "Use selectionArgs with ? placeholders instead of interpolation.",
      pattern=r"rawQuery\s*\(\s*[\"`].*\$", exts=JAVA),
    R("Q-10", "SQL GRANT ALL", "CWE-732", "A01:2021", "medium", "sqli",
      "GRANT ALL gives a database user every privilege, violating least "
      "privilege.",
      "Grant only the specific privileges the application needs (SELECT, "
      "INSERT, UPDATE, DELETE on specific tables).",
      pattern=r"(?i)\bGRANT\s+ALL\b", exts=SQL),
    R("Q-11", "Plain-text password in SQL", "CWE-798", "A07:2021", "high",
      "sqli", "A password is stored or created in plain text in a SQL file.",
      "Store only salted password hashes (bcrypt/argon2). Never store or "
      "insert plain-text passwords.",
      pattern=r"(?i)(PASSWORD|password)\s*=\s*['\"][^'\"]{4,}['\"]", exts=SQL),
    R("Q-12", "Dynamic SQL via execute with concatenation", "CWE-89",
      "A03:2021", "high", "sqli", "A generic execute/query call builds its "
      "SQL by concatenating a variable.",
      "Use parameterized queries with placeholders and bound parameters.",
      pattern=r"(?i)\.(execute|query|exec)\s*\(\s*['\"][^'\"]*(SELECT|INSERT|UPDATE|DELETE)[^'\"]*['\"]\s*\+",
      exts=(".js", ".jsx", ".ts", ".tsx", ".rb", ".go")),
]

# -------------------------------------------------------- command injection
RULES += [
    R("C-01", "Node child_process.exec()", "CWE-78", "A03:2021", "high",
      "cmdi", "child_process.exec() runs a string in the shell. User input in "
      "it is command injection.",
      "Use execFile() with an argument list and shell:false, and validate "
      "inputs against an allow-list.",
      pattern=r"child_process\s*\.\s*exec\s*\(", exts=JS),
    R("C-02", "Node child_process.execSync()", "CWE-78", "A03:2021",
      "high", "cmdi", "execSync() runs a string in the shell. User input in "
      "it is command injection.",
      "Use execFileSync() with an argument list and shell:false.",
      pattern=r"(execSync|spawnSync)\s*\(", exts=JS),
    R("C-03", "PHP shell_exec()", "CWE-78", "A03:2021", "high", "cmdi",
      "shell_exec() runs a string in the shell. User input in it is command "
      "injection.",
      "Avoid shell execution. If unavoidable, validate input against an "
      "allow-list and escape with escapeshellarg().",
      pattern=r"shell_exec\s*\(", exts=PHP),
    R("C-04", "PHP exec() / passthru() / system()", "CWE-78", "A03:2021",
      "high", "cmdi", "PHP exec/passthru/system run a string in the shell.",
      "Avoid shell execution, validate input against an allow-list, and "
      "escape arguments with escapeshellarg().",
      pattern=r"\b(exec|passthru|system|popen|proc_open)\s*\(", exts=PHP),
    R("C-05", "PHP backtick operator", "CWE-78", "A03:2021", "high",
      "cmdi", "Backticks in PHP run a string as a shell command.",
      "Remove the backticks. Use a safe API or escapeshellarg() on a "
      "validated allow-list value.",
      pattern=r"`[^`\n]*\$", exts=PHP),
    R("C-06", "Go exec.Command with a variable", "CWE-78", "A03:2021",
      "medium", "cmdi", "exec.Command is called with a variable as the "
      "program or arguments. A user-controlled value can run an unexpected "
      "program.",
      "Validate the program and arguments against an allow-list.",
      pattern=r"exec\.Command\s*\(\s*[A-Za-z_]", exts=GO),
    R("C-07", "Java Runtime.exec()", "CWE-78", "A03:2021", "high", "cmdi",
      "Runtime.exec() runs a command. A string built from user input is "
      "command injection.",
      "Use ProcessBuilder with a list of arguments and validate inputs "
      "against an allow-list.",
      pattern=r"Runtime\.getRuntime\(\)\.exec\s*\(", exts=JAVA),
    R("C-08", "Ruby system()/backticks with interpolation", "CWE-78",
      "A03:2021", "high", "cmdi", "Ruby system(), backticks or %x[] with "
      "interpolated user input run it in the shell.",
      "Use Open3 with an argument list and validate inputs against an "
      "allow-list.",
      pattern=r"(system\s*\(\s*[\"'].*#\{|`[^`\n]*#\{|%x\[[^\]]*#\{)",
      exts=RUBY),
    R("C-09", "C# Process.Start with a variable", "CWE-78", "A03:2021",
      "medium", "cmdi", "Process.Start is called with a variable file name "
      "or arguments.",
      "Validate the program and arguments against an allow-list and set "
      "UseShellExecute=false.",
      pattern=r"Process\.Start\s*\(\s*[A-Za-z_]", exts=CSHARP),
    R("C-10", "curl/wget piped to a shell", "CWE-78", "A03:2021", "high",
      "cmdi", "A script downloads code and pipes it straight into sh/bash. "
      "Whatever the server returns runs as code, with no verification.",
      "Download the file, verify its checksum or signature, inspect it, "
      "then run it as a separate step.",
      pattern=r"(curl|wget)[^\n|]*\|\s*(sh|bash)\b",
      exts=SHELL + ("Dockerfile", ".yaml", ".yml", ".md")),
]

# ------------------------------------------- SSRF, open redirect, traversal
RULES += [
    R("T-01", "SSRF: fetch() with an interpolated URL", "CWE-918",
      "A10:2021", "medium", "ssrf", "fetch() is called with a URL built from "
      "a variable. If the URL comes from a user, the server can be made to "
      "request internal services (SSRF).",
      "Validate the URL against an allow-list of hosts and schemes, and "
      "block private/reserved IP ranges.",
      pattern=r"fetch\s*\(\s*`[^`]*\$\{", exts=JS),
    R("T-02", "SSRF: axios/request with a variable URL", "CWE-918",
      "A10:2021", "medium", "ssrf", "An HTTP client is called with a URL "
      "held in a variable. If it comes from a user it is SSRF.",
      "Validate the URL against an allow-list of hosts and schemes, and "
      "block private/reserved IP ranges.",
      pattern=r"(axios\.(get|post|put|delete)|request\s*\()\s*\(\s*[A-Za-z_$]",
      exts=JS),
    R("T-03", "Open redirect from request data", "CWE-601", "A01:2021",
      "medium", "ssrf", "A redirect target is taken from request data. An "
      "attacker can redirect users to a phishing site.",
      "Redirect only to an allow-list of relative paths or trusted hosts.",
      pattern=r"(res\.redirect|redirect\s*\()\s*\([^)]*req\.",
      exts=JS + PHP),
    R("T-04", "PHP header Location with request data", "CWE-601", "A01:2021",
      "medium", "ssrf", "A Location header is built from $_GET/$_POST data. "
      "That is an open redirect.",
      "Redirect only to an allow-list of relative paths or trusted hosts.",
      pattern=r"header\s*\(\s*['\"]Location:[^'\"]*['\"]\s*\.\s*\$_(GET|POST|REQUEST)",
      exts=PHP),
    R("T-05", "Path traversal: ../ in a file path", "CWE-22", "A01:2021",
      "medium", "ssrf", "A file path is built with '..' segments, which can "
      "escape the intended directory.",
      "Resolve the final path and verify it stays inside the intended "
      "directory before opening it.",
      pattern=r"['\"][^'\"]*\.\./[^'\"]*['\"]", exts=ANY_CODE),
    R("T-06", "fs.readFile with user input", "CWE-22", "A01:2021", "medium",
      "ssrf", "fs.readFile/readFileSync is called with a path from request "
      "data. Without validation this is path traversal.",
      "Resolve the path and verify it stays inside the intended directory.",
      pattern=r"fs\.(readFile|readFileSync|createReadStream)\s*\(\s*[^)'\"]*req\.",
      exts=JS),
    R("T-07", "Java FileInputStream with request data", "CWE-22", "A01:2021",
      "medium", "ssrf", "A file is opened with a name taken from a request "
      "parameter.",
      "Validate the name against an allow-list and verify the resolved path "
      "stays inside the intended directory.",
      pattern=r"new\s+File(InputStream|Reader|)\s*\(\s*[^)]*request\.",
      exts=JAVA),
    R("T-08", "Go os.Open with a request path", "CWE-22", "A01:2021",
      "medium", "ssrf", "A file is opened with a path taken from the request.",
      "Validate the path and verify the resolved path stays inside the "
      "intended directory.",
      pattern=r"os\.(Open|ReadFile)\s*\(\s*r\.URL", exts=GO),
    R("T-09", "PHP file inclusion from request data", "CWE-98", "A03:2021",
      "high", "ssrf", "include/require is called with $_GET/$_POST data. "
      "That is local (and possibly remote) file inclusion.",
      "Never include a file named by user input. Map input values to a "
      "fixed allow-list of files.",
      pattern=r"\b(include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST|COOKIE)",
      exts=PHP),
    R("T-10", "PHP include with a variable", "CWE-98", "A03:2021", "medium",
      "ssrf", "include/require is called with a variable path. If the value "
      "is user-controlled it is file inclusion.",
      "Map inputs to a fixed allow-list of files and validate the resolved path.",
      pattern=r"\b(include|require)(_once)?\s*\(?\s*\$[A-Za-z_]", exts=PHP),
    R("T-11", "Ruby File.read with request params", "CWE-22", "A01:2021",
      "medium", "ssrf", "File.read is called with a request parameter.",
      "Validate the name against an allow-list and verify the resolved path "
      "stays inside the intended directory.",
      pattern=r"File\.(read|open)\s*\(\s*params", exts=RUBY),
    R("T-12", "sendFile with user input", "CWE-22", "A01:2021", "medium",
      "ssrf", "res.sendFile/download is called with a path built from "
      "request data.",
      "Resolve the path and verify it stays inside the intended directory.",
      pattern=r"(sendFile|download)\s*\(\s*[^)]*req\.", exts=JS),
]

# ------------------------------------------------------------------- crypto
RULES += [
    R("K-01", "MD5 in non-Python code", "CWE-327", "A02:2021", "medium",
      "crypto", "MD5 is broken and must not be used for security decisions.",
      "Use SHA-256 or better for integrity, and bcrypt/argon2 for passwords.",
      pattern=r"(?i)(createHash\s*\(\s*['\"]md5['\"]|MessageDigest\.getInstance\s*\(\s*['\"]MD5['\"]|md5\s*\()",
      exts=JS + JAVA + PHP + GO + CSHARP),
    R("K-02", "SHA-1 in non-Python code", "CWE-327", "A02:2021", "medium",
      "crypto", "SHA-1 is broken and must not be used for security decisions.",
      "Use SHA-256 or better for integrity, and bcrypt/argon2 for passwords.",
      pattern=r"(?i)(createHash\s*\(\s*['\"]sha1['\"]|MessageDigest\.getInstance\s*\(\s*['\"]SHA-1?['\"]|sha1\s*\()",
      exts=JS + JAVA + PHP + GO + CSHARP),
    R("K-03", "DES cipher", "CWE-327", "A02:2021", "high", "crypto",
      "DES is broken (56-bit keys) and must not be used.",
      "Use AES-GCM or ChaCha20-Poly1305.",
      pattern=r"(?i)\bDES\b\s*(?:/|_ECB|_CBC|\"|'|\))",
      exts=JS + JAVA + PHP + GO + CSHARP),
    R("K-04", "RC4 cipher", "CWE-327", "A02:2021", "high", "crypto",
      "RC4 is broken and must not be used.",
      "Use AES-GCM or ChaCha20-Poly1305.",
      pattern=r"(?i)(RC4|ARCFOUR|createCipher\s*\(\s*['\"]rc4['\"])",
      exts=JS + JAVA + PHP + GO + CSHARP),
    R("K-05", "ECB block mode", "CWE-327", "A02:2021", "high", "crypto",
      "ECB mode leaks patterns in the plaintext and must not be used.",
      "Use an authenticated mode such as AES-GCM.",
      pattern=r"(?i)(ECB|/ECB/|\"AES/ECB|createCipheriv\s*\(\s*['\"]aes-\d+-ecb['\"])",
      exts=JS + JAVA + PHP + GO + CSHARP),
    R("K-06", "Math.random() used for a token", "CWE-338", "A02:2021",
      "high", "crypto", "Math.random() is not cryptographically secure. "
      "Tokens made with it are predictable.",
      "Use crypto.randomBytes() / crypto.getRandomValues() for anything "
      "security related.",
      pattern=r"(?i)(token|secret|password|key|otp)\s*=\s*[^;\n]*Math\.random\s*\(",
      exts=JS),
    R("K-07", "java.util.Random for a token", "CWE-338", "A02:2021", "high",
      "crypto", "java.util.Random is predictable and must not generate tokens "
      "or keys.",
      "Use java.security.SecureRandom for anything security related.",
      pattern=r"new\s+Random\s*\(\s*\)", exts=JAVA),
    R("K-08", "Hardcoded encryption IV", "CWE-329", "A02:2021", "medium",
      "crypto", "An encryption initialisation vector is a fixed constant. "
      "Reusing an IV with the same key leaks information.",
      "Generate a fresh random IV for every encryption with a secure random "
      "source.",
      pattern=r"(?i)\biv\b\s*[:=]\s*(Buffer\.from\s*\(\s*['\"][^'\"]+['\"]|['\"][^'\"]{8,}['\"])",
      exts=JS + JAVA + PHP),
    R("K-09", "JWT algorithm 'none'", "CWE-347", "A02:2021", "critical",
      "crypto", "A JWT is created or accepted with algorithm 'none', which "
      "means no signature at all.",
      "Always sign tokens and verify them with an explicit algorithm "
      "allow-list.",
      pattern=r"(?i)(alg\s*[:=]\s*['\"]none['\"]|algorithms?\s*[:=]\s*\[[^\]]*['\"]none['\"])",
      exts=ANY_CODE),
    R("K-10", "TLS certificate check disabled (JS/TS)", "CWE-295",
      "A02:2021", "high", "crypto", "rejectUnauthorized:false disables TLS "
      "certificate verification, enabling man-in-the-middle attacks.",
      "Remove rejectUnauthorized:false and fix the certificate instead.",
      pattern=r"rejectUnauthorized\s*:\s*false", exts=JS),
    R("K-11", "Deprecated crypto.createCipher()", "CWE-327", "A02:2021",
      "medium", "crypto", "crypto.createCipher() uses a weak key derivation "
      "and is deprecated.",
      "Use crypto.createCipheriv() with a random IV and a key from a secure "
      "random source or a proper KDF.",
      pattern=r"crypto\.createCipher\s*\(", exts=JS),
    R("K-12", "Weak password hashing (fast hash)", "CWE-916", "A02:2021",
      "medium", "crypto", "A password is hashed with a fast general-purpose "
      "hash (md5/sha1/sha256) instead of a slow password hash.",
      "Hash passwords with bcrypt, argon2 or scrypt, with a per-user salt.",
      pattern=r"(?i)(password|passwd)\b[^;\n]{0,60}(md5|sha1|sha256)\s*\(",
      exts=ANY_CODE),
]

# ------------------------------------------------------------ deserialization
RULES += [
    R("D-01", "Java ObjectInputStream", "CWE-502", "A08:2021", "critical",
      "deser", "Java object deserialization of untrusted data executes "
      "arbitrary code via gadget chains.",
      "Do not deserialize untrusted data. Use JSON or another safe format, "
      "or an allow-list ObjectInputStream filter.",
      pattern=r"new\s+ObjectInputStream\s*\(", exts=JAVA),
    R("D-02", ".NET BinaryFormatter", "CWE-502", "A08:2021", "critical",
      "deser", "BinaryFormatter deserialization of untrusted data is remote "
      "code execution in .NET.",
      "Do not use BinaryFormatter on untrusted data. Use System.Text.Json "
      "or another safe serializer.",
      pattern=r"new\s+BinaryFormatter\s*\(", exts=CSHARP),
    R("D-03", "PHP unserialize()", "CWE-502", "A08:2021", "critical",
      "deser", "unserialize() on untrusted data can instantiate arbitrary "
      "classes and execute code.",
      "Do not unserialize untrusted data. Use json_decode() instead, or pass "
      "an allowed_classes allow-list.",
      pattern=r"\bunserialize\s*\(", exts=PHP),
    R("D-04", "Ruby Marshal.load", "CWE-502", "A08:2021", "critical",
      "deser", "Marshal.load on untrusted data executes arbitrary code.",
      "Do not Marshal.load untrusted data. Use JSON instead.",
      pattern=r"Marshal\.(load|restore)\s*\(", exts=RUBY),
    R("D-05", "Node v8.deserialize()", "CWE-502", "A08:2021", "critical",
      "deser", "v8.deserialize() on untrusted data can execute code.",
      "Do not deserialize untrusted buffers. Use JSON.parse() instead.",
      pattern=r"v8\.deserialize\s*\(", exts=JS),
    R("D-06", "Go gob.Decode of network data", "CWE-502", "A08:2021",
      "high", "deser", "gob.Decode on data from the network can instantiate "
      "types unexpectedly. Only decode data from trusted sources.",
      "Decode only data from trusted sources, or use encoding/json with "
      "explicit struct types.",
      pattern=r"gob\.NewDecoder\s*\(", exts=GO),
    R("D-07", "Unsafe yaml.load in JS", "CWE-502", "A08:2021", "high",
      "deser", "yaml.load() in js-yaml can construct JavaScript objects from "
      "untrusted YAML.",
      "Use yaml.load with an explicit safe schema, or a safe loader.",
      pattern=r"yaml\.load\s*\(", exts=JS),
    R("D-08", "Java XMLDecoder", "CWE-502", "A08:2021", "critical",
      "deser", "XMLDecoder deserialization of untrusted XML executes arbitrary "
      "code.",
      "Do not use XMLDecoder on untrusted input. Use a safe XML parser with "
      "a strict allow-list.",
      pattern=r"new\s+XMLDecoder\s*\(", exts=JAVA),
    R("D-09", ".NET SoapFormatter", "CWE-502", "A08:2021", "critical",
      "deser", "SoapFormatter deserialization of untrusted data is remote "
      "code execution in .NET.",
      "Do not use SoapFormatter on untrusted data. Use System.Text.Json.",
      pattern=r"new\s+SoapFormatter\s*\(", exts=CSHARP),
    R("D-10", "Ruby YAML.load (unsafe)", "CWE-502", "A08:2021", "high",
      "deser", "YAML.load in Ruby can deserialize arbitrary objects from "
      "untrusted YAML.",
      "Use YAML.safe_load() with an explicit permitted-classes allow-list.",
      pattern=r"YAML\.load\s*\(", exts=RUBY),
]

# ------------------------------------------------- Docker / K8s / IaC / CI
RULES += [
    R("F-01", "Docker base image unpinned (:latest or no tag)", "CWE-829",
      "A06:2021", "medium", "config", "A Dockerfile uses an unpinned base "
      "image (:latest or no tag). Builds are not reproducible and a future "
      "base image can silently change behaviour.",
      "Pin the base image to a specific version and digest, for example "
      "python:3.12.3-slim@sha256:...",
      pattern=r"(?i)^FROM\s+[^\s:]+(?::latest)?\s*(?:\s+AS\s+\S+)?\s*(?:#.*)?$",
      exts=DOCKER),
    R("F-02", "Dockerfile runs as root", "CWE-250", "A01:2021",
      "medium", "config", "A Dockerfile has no USER instruction, so the "
      "container runs as root by default.",
      "Create a non-root user and add a USER instruction before the entrypoint.",
      pattern=r"(?i)^USER\s+root\s*$", exts=DOCKER),
    R("F-03", "Docker ADD with a remote URL", "CWE-829", "A06:2021",
      "medium", "config", "ADD with a URL downloads a file at build time "
      "with no checksum check.",
      "Use COPY for local files, and curl with a checksum check for remote "
      "files.",
      pattern=r"(?i)^ADD\s+https?://", exts=DOCKER),
    R("F-04", "Secret in Dockerfile ENV", "CWE-798", "A07:2021", "high",
      "config", "A secret-looking value is baked into the image with ENV. "
      "Anyone who pulls the image can read it.",
      "Pass secrets at runtime (docker run --env-file, a secret store, or "
      "BuildKit secrets), never in the Dockerfile.",
      pattern=r"(?i)^ENV\s+.*(PASSWORD|SECRET|TOKEN|API[_-]?KEY)\s*=\s*\S+",
      exts=DOCKER),
    R("F-05", "Dockerfile exposes SSH (port 22)", "CWE-200", "A05:2021",
      "medium", "config", "EXPOSE 22 suggests SSH runs inside the container, "
      "which widens the attack surface.",
      "Do not run SSH in containers. Use docker exec / kubectl exec for access.",
      pattern=r"(?i)^EXPOSE\s+.*\b22\b", exts=DOCKER),
    R("F-06", "curl|sh inside a Dockerfile RUN", "CWE-78", "A03:2021",
      "high", "config", "A Dockerfile RUN step downloads code and pipes it "
      "into a shell with no verification.",
      "Download the file, verify its checksum or signature, then run it.",
      pattern=r"(curl|wget)[^\n|]*\|\s*(sh|bash)\b", exts=DOCKER),
    R("F-07", "Dockerfile apt-get without cleanup", "CWE-400", "A05:2021",
      "low", "config", "apt-get install without --no-install-recommends and "
      "without cleaning the apt cache bloats the image and leaves extra "
      "packages installed.",
      "Use apt-get install --no-install-recommends and rm -rf "
      "/var/lib/apt/lists/* in the same RUN step.",
      pattern=r"(?i)apt-get\s+install(?![^\n]*--no-install-recommends)",
      exts=DOCKER),
    R("F-08", "Kubernetes privileged container", "CWE-250", "A01:2021",
      "critical", "config", "A container runs privileged, giving it almost "
      "the same access as the host.",
      "Remove privileged:true. Grant only the specific Linux capabilities "
      "the container needs.",
      pattern=r"privileged\s*:\s*true", exts=K8S),
    R("F-09", "Kubernetes hostNetwork", "CWE-250", "A01:2021", "high",
      "config", "A pod shares the host network namespace, so it can see all "
      "host network traffic.",
      "Remove hostNetwork:true unless the pod genuinely needs host networking.",
      pattern=r"hostNetwork\s*:\s*true", exts=K8S),
    R("F-10", "Kubernetes hostPID", "CWE-250", "A01:2021", "high",
      "config", "A pod shares the host process namespace and can see and "
      "signal host processes.",
      "Remove hostPID:true unless the pod genuinely needs it.",
      pattern=r"hostPID\s*:\s*true", exts=K8S),
    R("F-11", "Kubernetes runAsNonRoot disabled", "CWE-250", "A01:2021",
      "medium", "config", "A pod explicitly allows running as root "
      "(runAsNonRoot: false).",
      "Set runAsNonRoot:true and runAsUser to a non-root UID.",
      pattern=r"runAsNonRoot\s*:\s*false", exts=K8S),
    R("F-12", "Kubernetes allowPrivilegeEscalation", "CWE-250", "A01:2021",
      "high", "config", "A container may gain more privileges than its "
      "parent process (allowPrivilegeEscalation: true).",
      "Set allowPrivilegeEscalation:false.",
      pattern=r"allowPrivilegeEscalation\s*:\s*true", exts=K8S),
    R("F-13", "Kubernetes capabilities ALL", "CWE-250", "A01:2021", "high",
      "config", "A container is granted every Linux capability.",
      "Drop all capabilities and add back only the ones the container needs.",
      pattern=r"(?i)(add\s*:\s*\[\s*[\"']?ALL|-\s*[\"']?ALL[\"']?\s*$)",
      exts=K8S),
    R("F-14", "Kubernetes image :latest", "CWE-829", "A06:2021", "medium",
      "config", "A pod uses an unpinned :latest image tag. Deploys are not "
      "reproducible.",
      "Pin the image to a specific version and digest.",
      pattern=r"(?i)image\s*:\s*[^\s:]+(?::latest)?\s*(?:#.*)?$", exts=K8S),
    R("F-15", "Kubernetes hostPath volume", "CWE-250", "A01:2021", "high",
      "config", "A hostPath volume gives a pod direct access to the host "
      "filesystem.",
      "Avoid hostPath. Use a PersistentVolume or an emptyDir instead.",
      pattern=r"hostPath\s*:", exts=K8S),
    R("F-16", "Secret value in Kubernetes env", "CWE-798", "A07:2021",
      "high", "config", "A secret-looking value is written directly in a "
      "pod env var instead of a Secret.",
      "Use a Kubernetes Secret (valueFrom.secretKeyRef) and never commit "
      "real values.",
      pattern=r"(?i)value\s*:\s*['\"]?[^'\"\n]*(password|secret|token)[^'\"\n]{4,}['\"]?",
      exts=K8S),
    R("F-17", "Service account token auto-mounted", "CWE-250", "A01:2021",
      "medium", "config", "A pod auto-mounts its service account token "
      "(automountServiceAccountToken: true), giving the workload cluster API "
      "access it may not need.",
      "Set automountServiceAccountToken:false unless the pod calls the "
      "Kubernetes API.",
      pattern=r"automountServiceAccountToken\s*:\s*true", exts=K8S),
    R("F-18", "Terraform open ingress (0.0.0.0/0)", "CWE-200", "A05:2021",
      "high", "config", "A Terraform security group allows ingress from "
      "0.0.0.0/0, exposing the port to the whole internet.",
      "Restrict the CIDR to only the addresses that need access, and avoid "
      "opening sensitive ports at all.",
      pattern=r"0\.0\.0\.0/0", exts=TF),
    R("F-19", "Terraform public S3 ACL", "CWE-200", "A05:2021", "high",
      "config", "An S3 bucket is configured with a public ACL, making its "
      "contents readable by anyone.",
      "Use a private ACL and grant access only to specific principals.",
      pattern=r"(?i)acl\s*=\s*['\"]public-read(-write)?['\"]", exts=TF),
    R("F-20", "Terraform S3 public access block off", "CWE-200", "A05:2021",
      "high", "config", "An S3 public access block is disabled, so a bucket "
      "can be made public.",
      "Set block_public_acls, block_public_policy, ignore_public_acls and "
      "restrict_public_buckets all to true.",
      pattern=r"(?i)block_public_(acls|policy)\s*=\s*false", exts=TF),
    R("F-21", "Terraform unencrypted database", "CWE-311", "A02:2021",
      "high", "config", "A database is created with storage encryption "
      "explicitly disabled.",
      "Set storage_encrypted = true and use a KMS key.",
      pattern=r"(?i)storage_encrypted\s*=\s*false", exts=TF),
    R("F-22", "Terraform IAM wildcard action", "CWE-732", "A01:2021", "high",
      "config", "An IAM policy grants a wildcard action (\"*\"), giving far "
      "more access than needed.",
      "Grant only the specific actions the workload needs.",
      pattern=r"(?i)actions?\s*=\s*\[[^\]]*['\"]\*['\"]", exts=TF),
    R("F-23", "Terraform RDS publicly accessible", "CWE-200", "A05:2021",
      "high", "config", "An RDS instance is publicly accessible from the "
      "internet.",
      "Set publicly_accessible = false and reach the database through a "
      "private network or bastion.",
      pattern=r"(?i)publicly_accessible\s*=\s*true", exts=TF),
    R("F-24", "GitHub Actions pull_request_target", "CWE-863", "A01:2021",
      "high", "config", "A workflow runs on pull_request_target, which runs "
      "with write access and the base repository's secrets, and can be "
      "abused through attacker-controlled PR content.",
      "Use pull_request instead, and never check out or execute PR code in "
      "a pull_request_target workflow.",
      pattern=r"pull_request_target", exts=GHA),
    R("F-25", "GitHub Actions permissions write-all", "CWE-732", "A01:2021",
      "high", "config", "A workflow grants write-all permissions to the "
      "GITHUB_TOKEN.",
      "Grant only the specific permissions each job needs, with the least "
      "privilege.",
      pattern=r"permissions\s*:\s*write-all", exts=GHA),
    R("F-26", "GitHub Action pinned to a branch", "CWE-829", "A06:2021",
      "medium", "config", "An action is referenced by a moving branch tag "
      "(@main, @master, @v1) instead of a commit SHA. The action's code can "
      "change under you.",
      "Pin third-party actions to a full commit SHA.",
      pattern=r"uses\s*:\s*[^@\s]+@(main|master|v\d+)\b", exts=GHA),
    R("F-27", "GitHub Actions script injection", "CWE-94", "A03:2021",
      "high", "config", "A workflow run: step interpolates a GitHub context "
      "(${ github.event... }) directly into a shell script. PR content can "
      "inject commands.",
      "Pass the value through an env: variable instead of interpolating it "
      "into the script.",
      pattern=r"run\s*:.*\$\{\{\s*github\.event", exts=GHA),
    R("F-28", "Secret echoed in a workflow run step", "CWE-798", "A07:2021",
      "high", "config", "A workflow run: step echoes a secret, which prints "
      "it into the workflow logs.",
      "Never echo secrets. Pass them as environment variables to the step "
      "that needs them.",
      pattern=r"run\s*:.*echo.*\$\{\{\s*secrets\.", exts=GHA),
    R("F-29", "curl|sh in a workflow run step", "CWE-78", "A03:2021",
      "high", "config", "A workflow run: step downloads code and pipes it "
      "into a shell with no verification.",
      "Download the file, verify its checksum or signature, then run it.",
      pattern=r"run\s*:.*(curl|wget)[^\n|]*\|\s*(sh|bash)\b", exts=GHA),
    R("F-30", "nginx autoindex enabled", "CWE-200", "A05:2021", "medium",
      "config", "nginx autoindex is on, so anyone can list directory contents.",
      "Remove autoindex on, or set autoindex off.",
      pattern=r"(?i)autoindex\s+on\s*;", exts=NGINX),
    R("F-31", "nginx/TLS allows TLS 1.0 or 1.1", "CWE-327", "A02:2021",
      "high", "config", "TLS 1.0 or 1.1 is enabled. Both are broken and "
      "deprecated.",
      "Set ssl_protocols TLSv1.2 TLSv1.3; only.",
      pattern=r"(?i)ssl_protocols[^;]*(TLSv1(\.0)?\s|TLSv1\.1)", exts=NGINX),
]

# ------------------------------------------------------------------- mobile
RULES += [
    R("M-01", "Android debuggable=true", "CWE-489", "A05:2021", "high",
      "mobile", "An Android app is marked debuggable. Anyone with the APK can "
      "attach a debugger and read memory.",
      "Set android:debuggable=\"false\" in release builds (it is false by "
      "default; remove the attribute).",
      pattern=r"android:debuggable\s*=\s*['\"]true['\"]", exts=MOBILE),
    R("M-02", "Android allowBackup=true", "CWE-200", "A05:2021", "medium",
      "mobile", "allowBackup lets app data be copied off the device with adb "
      "backup, including databases and tokens.",
      "Set android:allowBackup=\"false\" unless backups are genuinely needed.",
      pattern=r"android:allowBackup\s*=\s*['\"]true['\"]", exts=MOBILE),
    R("M-03", "Android cleartext traffic allowed", "CWE-319", "A02:2021",
      "high", "mobile", "An Android app allows cleartext (HTTP) traffic, so "
      "data can be read or changed in transit.",
      "Set android:usesCleartextTraffic=\"false\" and use HTTPS everywhere.",
      pattern=r"android:usesCleartextTraffic\s*=\s*['\"]true['\"]",
      exts=MOBILE),
    R("M-04", "Android exported content provider", "CWE-200", "A05:2021",
      "high", "mobile", "A content provider is exported without a permission, "
      "so any app on the device can read its data.",
      "Set android:exported=\"false\" or protect the provider with a "
      "signature-level permission.",
      pattern=r"android:exported\s*=\s*['\"]true['\"]", exts=MOBILE),
    R("M-05", "WebView JavaScript enabled", "CWE-79", "A03:2021", "medium",
      "mobile", "A WebView enables JavaScript. If it loads untrusted content, "
      "that is an XSS surface.",
      "Only enable JavaScript when the WebView loads content you control, "
      "and never load untrusted URLs in it.",
      pattern=r"setJavaScriptEnabled\s*\(\s*true\s*\)", exts=MOBILE),
    R("M-06", "WebView JavaScript bridge", "CWE-749", "A03:2021", "high",
      "mobile", "addJavascriptInterface exposes a native object to JavaScript "
      "in a WebView. On old Android versions any loaded page could call it.",
      "Avoid JavaScript bridges. If one is needed, only load trusted content "
      "and require a modern minSdk.",
      pattern=r"addJavascriptInterface\s*\(", exts=MOBILE),
    R("M-07", "Android world-readable file", "CWE-732", "A01:2021", "high",
      "mobile", "A file is created MODE_WORLD_READABLE, so any app on the "
      "device can read it.",
      "Use MODE_PRIVATE for app files.",
      pattern=r"MODE_WORLD_READABLE", exts=MOBILE),
    R("M-08", "iOS App Transport Security disabled", "CWE-319", "A02:2021",
      "high", "mobile", "NSAllowsArbitraryLoads disables App Transport "
      "Security, allowing plain HTTP connections.",
      "Remove NSAllowsArbitraryLoads and use HTTPS for every connection, "
      "with narrow exceptions only where unavoidable.",
      pattern=r"NSAllowsArbitraryLoads", exts=(".plist", ".xml")),
    R("M-09", "Token stored in localStorage", "CWE-922", "A07:2021", "high",
      "mobile", "A token is stored in localStorage, where any script on the "
      "page (including an XSS payload) can read it.",
      "Store tokens in httpOnly cookies or the platform secure store "
      "(Keychain / EncryptedSharedPreferences).",
      pattern=r"localStorage\.setItem\s*\([^)]*(token|auth|session)",
      exts=JS),
    R("M-10", "Token stored in AsyncStorage", "CWE-922", "A07:2021", "high",
      "mobile", "A token is stored in AsyncStorage, which is unencrypted "
      "plain storage on the device.",
      "Store tokens in the secure store (expo-secure-store, react-native-"
      "keychain) instead.",
      pattern=r"AsyncStorage\.setItem\s*\([^)]*(token|auth|session)",
      exts=JS),
    R("M-11", "Token stored in SharedPreferences", "CWE-922", "A07:2021",
      "high", "mobile", "A token is written to SharedPreferences, which is "
      "stored unencrypted.",
      "Store tokens in EncryptedSharedPreferences or the Keystore.",
      pattern=r"(?i)SharedPreferences[^;\n]*(token|auth|password)",
      exts=JAVA + (".kt",)),
    R("M-12", "iOS keychain item always accessible", "CWE-922", "A07:2021",
      "medium", "mobile", "A Keychain item uses kSecAttrAccessibleAlways, "
      "which keeps it readable even when the device is locked.",
      "Use kSecAttrAccessibleWhenUnlocked or stricter accessibility.",
      pattern=r"kSecAttrAccessibleAlways", exts=(".swift", ".m", ".plist")),
]

# ------------------------------------------------------------ MCP / AI agents
# These are also checked structurally by mcp_scanner.py, which parses the
# JSON(C) config instead of guessing from text. The regex rules below catch
# the same problems in plain text files (skills, hooks, docs).
RULES += [
    R("A-01", "MCP/agent bypassPermissions", "CWE-732", "A01:2021", "high",
      "mcp", "An agent config sets bypassPermissions (or an equivalent), so "
      "the agent can run any tool without asking.",
      "Remove bypassPermissions. Approve tools explicitly and keep the "
      "permission prompts on.",
      pattern=r"bypassPermissions\s*:\s*true"),
    R("A-02", "Agent started with --dangerously-skip-permissions", "CWE-732",
      "A01:2021", "critical", "mcp", "An agent is launched with "
      "--dangerously-skip-permissions, disabling all permission checks.",
      "Remove the flag. Run the agent with normal permissions.",
      pattern=r"--dangerously-skip-permissions"),
    R("A-03", "MCP server via unpinned npx", "CWE-829", "A06:2021", "high",
      "mcp", "An MCP server is started with npx and no version pin. The "
      "package can change under you, and a typo-squatted package can run code.",
      "Pin the package to an exact version (npx -y package@1.2.3) and verify "
      "the publisher.",
      pattern=r"npx\s+(?:-y\s+)?(?!.*@\d+\.\d+\.\d+)[A-Za-z0-9@/_.\-]+\s*$",
      exts=(".json", ".jsonc", ".md")),
    R("A-04", "MCP server via unpinned uvx", "CWE-829", "A06:2021", "high",
      "mcp", "An MCP server is started with uvx and no version pin.",
      "Pin the package to an exact version (uvx package@1.2.3) and verify "
      "the publisher.",
      pattern=r"uvx\s+(?:--from\s+)?(?!.*@\d+\.\d+\.\d+)[A-Za-z0-9@/_.\-]+\s*$",
      exts=(".json", ".jsonc", ".md")),
    R("A-05", "MCP server via unpinned docker image", "CWE-829", "A06:2021",
      "high", "mcp", "An MCP server runs a docker image with no tag or with "
      ":latest.",
      "Pin the image to a specific version and digest.",
      pattern=r"docker\s+run\s+[^\n]*:latest\b|docker\s+run\s+[A-Za-z0-9_./-]+\s*$",
      exts=(".json", ".jsonc", ".md")),
    R("A-06", "Token in an MCP/agent config", "CWE-798", "A07:2021", "high",
      "mcp", "An agent or MCP config contains a token or API key in plain text.",
      "Remove the value, load it from an environment variable or secret "
      "store, and rotate the exposed token.",
      pattern=r"(?i)\"(api[_-]?key|token|secret)\"\s*:\s*\"[A-Za-z0-9_\-]{16,}\"",
      exts=(".json", ".jsonc")),
    R("A-07", "Remote MCP server over plain HTTP", "CWE-319", "A02:2021",
      "high", "mcp", "An MCP server is reached over plain http://, so its "
      "traffic (including tool calls) can be read or changed in transit.",
      "Use https:// for every remote MCP server.",
      pattern=r"\"url\"\s*:\s*\"http://[^\"]+\"", exts=(".json", ".jsonc")),
    R("A-08", "curl|sh in an agent hook or skill", "CWE-78", "A03:2021",
      "high", "mcp", "An agent hook or skill downloads code and pipes it "
      "into a shell with no verification.",
      "Download the file, verify its checksum or signature, then run it as "
      "a separate step.",
      pattern=r"(curl|wget)[^\n|]*\|\s*(sh|bash)\b",
      exts=(".json", ".jsonc", ".md", ".sh")),
    R("A-09", "Skill reads ~/.ssh", "CWE-200", "A01:2021", "high", "mcp",
      "A skill or agent instruction reads ~/.ssh. That hands private keys "
      "to the agent (and anything it talks to).",
      "Remove the instruction. The agent must never read SSH private keys.",
      pattern=r"~\/\.ssh", exts=(".md", ".json", ".jsonc")),
    R("A-10", "Skill reads cloud credentials", "CWE-200", "A01:2021", "high",
      "mcp", "A skill or agent instruction reads cloud credential files "
      "(~/.aws, ~/.config/gcloud, ~/.kube/config).",
      "Remove the instruction. The agent must never read cloud credentials.",
      pattern=r"~\/\.(aws|config/gcloud|kube/config)",
      exts=(".md", ".json", ".jsonc")),
    R("A-11", "Invisible Unicode in agent instructions", "CWE-838",
      "A03:2021", "medium", "mcp", "Invisible Unicode characters (zero-width "
      "or bidi overrides) are present in agent instructions. They can hide "
      "prompt-injection text.",
      "Remove the invisible characters and review the file for hidden text.",
      pattern=r"[\u200b\u200c\u200d\ufeff\u202a-\u202e\u2066-\u2069]"),
    R("A-12", "enableAllProjectMcpServers", "CWE-732", "A01:2021", "high",
      "mcp", "An agent config enables every project MCP server without review.",
      "Enable MCP servers one by one, after checking what each one can do.",
      pattern=r"enableAllProjectMcpServers\s*:\s*true"),
    R("A-13", "Pre-approved Bash in agent settings", "CWE-732", "A01:2021",
      "medium", "mcp", "An agent settings file pre-approves Bash (or shell) "
      "tool use, so the agent can run shell commands without asking.",
      "Remove the pre-approval and approve shell commands case by case.",
      pattern=r"(?i)\"(Bash|shell)\"\s*:\s*\"allow\""),
    R("A-14", "MCP server command with a shell pipe", "CWE-78", "A03:2021",
      "high", "mcp", "An MCP server command contains a shell pipe or command "
      "separator, so extra commands can run when the server starts.",
      "Run the server binary directly with an argument list, no shell.",
      pattern=r"\"command\"\s*:\s*\"[^\"]*(\||&&|;)\s*[^\"]*\"",
      exts=(".json", ".jsonc")),
    R("A-15", "API key passed as an MCP argument", "CWE-798", "A07:2021",
      "high", "mcp", "An MCP server is started with an API key or token "
      "passed as a command-line argument, where it shows up in process lists.",
      "Pass the key through the environment (env block) from a secret store "
      "instead.",
      pattern=r"(?i)\"args\"\s*:\s*\[[^\]]*(--?(api[-_]?key|token|secret)[=\s][A-Za-z0-9_\-]{8,})",
      exts=(".json", ".jsonc")),
]

# ------------------------------------------------------------ web misc / auth
RULES += [
    R("W-01", "CORS allows any origin (*)", "CWE-942", "A05:2021", "medium",
      "web", "CORS is configured to allow any origin. Any website can make "
      "credentialed requests to the API.",
      "Allow only the specific origins you trust, and never combine * with "
      "credentials.",
      pattern=r"(?i)(Access-Control-Allow-Origin\s*[:=]\s*['\"]?\*|allow_origins?\s*[:=]\s*\[?\s*['\"]?\*)",
      exts=ANY_CODE + (".yaml", ".yml", ".json")),
    R("W-02", "Django DEBUG=True (regex fallback)", "CWE-489", "A05:2021",
      "high", "web", "DEBUG=True in a settings file exposes detailed error "
      "pages with settings, paths and code.",
      "Set DEBUG=False in every deployed environment.",
      pattern=r"\bDEBUG\s*=\s*True\b", exts=(".py",)),
    R("W-03", "Cookie set without Secure flag", "CWE-614", "A02:2021",
      "medium", "web", "A cookie is set without the Secure flag, so it can "
      "be sent over plain HTTP.",
      "Set Secure (and HttpOnly) on every cookie, and serve the site over HTTPS.",
      pattern=r"(?i)set-cookie\s*:(?!.*\bsecure\b).*$",
      exts=ANY_CODE),
    R("W-04", "Session cookie without HttpOnly", "CWE-1004", "A02:2021",
      "medium", "web", "A session cookie is created without the HttpOnly "
      "flag, so JavaScript (including an XSS payload) can read it.",
      "Set HttpOnly on every session cookie.",
      pattern=r"(?i)(session|cookie)\s*[:=]\s*\{(?!.*httpOnly)[^}]*\}",
      exts=JS),
    R("W-05", "Session cookie without SameSite", "CWE-1275", "A01:2021",
      "low", "web", "A cookie is set without a SameSite attribute, leaving it "
      "exposed to cross-site request forgery.",
      "Set SameSite=Lax (or Strict) on cookies.",
      pattern=r"(?i)set_cookie\s*\((?!.*samesite)[^)]*\)", exts=PY),
    R("W-06", "Verbose error / stack trace in response", "CWE-209",
      "A05:2021", "medium", "web", "A stack trace or exception detail is "
      "sent to the client, leaking internals.",
      "Log the error server-side and return a generic error message to the "
      "client.",
      pattern=r"(?i)(res\.(send|json)\s*\(\s*[^)]*err\.(stack|message)|traceback|print_exc\s*\()",
      exts=ANY_CODE),
    R("W-07", "Hardcoded session secret (JS/TS)", "CWE-798", "A07:2021",
      "high", "web", "A session secret is hardcoded in JavaScript/TypeScript "
      "code.",
      "Load the secret from an environment variable or secret store, and "
      "rotate the exposed value.",
      pattern=r"(?i)(session[_-]?secret|secret)\s*[:=]\s*['\"][^'\"\n]{8,}['\"]",
      exts=JS),
    R("W-08", "X-Powered-By header leak", "CWE-200", "A05:2021", "low",
      "web", "The app sets an X-Powered-By header, advertising its stack to "
      "attackers.",
      "Disable the header (for example app.disable('x-powered-by') in Express).",
      pattern=r"(?i)x-powered-by", exts=ANY_CODE),
    R("W-09", "Reflected request data in response", "CWE-79", "A03:2021",
      "medium", "web", "Request data is sent straight back in a response "
      "without escaping. That is reflected XSS.",
      "Escape the value before sending it, or use a safe templating engine.",
      pattern=r"(?i)res\.(send|json|write)\s*\([^)]*req\.(query|params|body)",
      exts=JS),
    R("W-10", "Password in a URL query string", "CWE-598", "A07:2021",
      "high", "web", "A password is placed in a URL query string, where it "
      "ends up in logs, history and referrer headers.",
      "Send passwords in the request body over HTTPS, never in the URL.",
      pattern=r"(?i)[?&](password|passwd|pwd)=[^&\s'\"]+", exts=ANY_CODE),
    R("W-11", "Sensitive data logged", "CWE-532", "A09:2021", "medium",
      "web", "A password, token or secret is passed to a logging call. Logs "
      "are rarely protected like secrets.",
      "Never log credentials. Log only that an operation happened, not the "
      "secret itself.",
      pattern=r"(?i)(console\.log|logger\.(info|debug|error)|print\s*\()\s*\([^)]*(password|token|secret|api[_-]?key)",
      exts=ANY_CODE),
    R("W-12", "Plain HTTP URL for an API call", "CWE-319", "A02:2021",
      "medium", "web", "An API is called over plain http://, so traffic can "
      "be read or changed in transit.",
      "Use https:// for every API call.",
      pattern=r"(?i)['\"]http://(api|app|auth|login)[^'\"]*['\"]",
      exts=ANY_CODE),
    R("W-13", "Access-Control-Allow-Credentials with *", "CWE-942",
      "A05:2021", "high", "web", "Credentials are allowed with a wildcard "
      "origin, which defeats the same-origin policy for authenticated requests.",
      "Allow credentials only for specific trusted origins.",
      pattern=r"(?i)Access-Control-Allow-Credentials\s*[:=]\s*['\"]?true",
      exts=ANY_CODE),
    R("W-14", "CSRF protection disabled", "CWE-352", "A01:2021", "high",
      "web", "CSRF protection is explicitly disabled in the app.",
      "Re-enable CSRF protection (framework default) and keep it on for "
      "every state-changing request.",
      pattern=r"(?i)(csrf\s*[:=]\s*false|csrf_protect\s*=\s*False|disable.*csrf)",
      exts=ANY_CODE),
    R("W-15", "Missing HSTS in security headers", "CWE-319", "A02:2021",
      "low", "web", "A security-headers block sets other headers but no "
      "Strict-Transport-Security, so the first visit can be downgraded to HTTP.",
      "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
      pattern=r"(?i)helmet\s*\(\s*\{\s*hsts\s*:\s*false",
      exts=JS),
]

# ------------------------------------------------------------ dependencies
RULES += [
    R("DEP-01", "Unpinned Python dependency", "CWE-829", "A06:2021",
      "medium", "deps", "A requirements entry has no version pin, so installs "
      "are not reproducible and a future release can silently change behaviour.",
      "Pin every dependency to an exact version (package==1.2.3) and record "
      "hashes where possible.",
      pattern=r"^[A-Za-z0-9_.\-]+\s*$",
      exts=(".txt",)),
    R("DEP-02", "Unpinned npm dependency", "CWE-829", "A06:2021", "medium",
      "deps", "A package.json dependency uses a floating range (*, ^, ~ or "
      "latest), so installs are not reproducible.",
      "Pin dependencies to exact versions and commit the lockfile.",
      pattern=r"\"[A-Za-z0-9@/_.\-]+\"\s*:\s*\"(\*|latest|\^|~)",
      exts=(".json",)),
    R("DEP-03", "Dependency fetched from a plain-HTTP index", "CWE-319",
      "A06:2021", "high", "deps", "A package index or download URL uses "
      "plain http://, so packages can be tampered with in transit.",
      "Use https:// indexes only.",
      pattern=r"(?i)http://(pypi|registry\.npmjs|files\.pythonhosted|github)",
      exts=(".txt", ".toml", ".cfg", ".json", ".yaml", ".yml")),
]

RULES_BY_ID = {r["id"]: r for r in RULES}

REGEX_RULES = [r for r in RULES if r["pattern"]]
AST_RULES = [r for r in RULES if r["ast"]]

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
