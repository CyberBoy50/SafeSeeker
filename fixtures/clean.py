# CLEAN fixture -- safe equivalents of the patterns in vulnerable.py.
# The scanner should report ZERO findings on this file.
import ast
import hashlib
import json
import os
import secrets
import sqlite3
import ssl
import subprocess
import tempfile
from pathlib import Path

import requests
import yaml

# Secrets come from the environment, never from literals.
APP_SECRET_KEY = os.environ.get("APP_SECRET_KEY", "")
API_KEY = os.environ.get("API_KEY", "")

# Safe parsing instead of eval/exec.
value = ast.literal_eval("[1, 2, 3]")
data = json.loads('{"ok": true}')

# Parameterized SQL, never string building.
conn = sqlite3.connect(":memory:")
cur = conn.cursor()
cur.execute("CREATE TABLE users (id INTEGER, name TEXT)")
user_id = 7
cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))

# Strong hashes and real randomness.
digest = hashlib.sha256(b"hello").hexdigest()
token = secrets.token_hex(16)
key = hashlib.pbkdf2_hmac("sha256", b"pw", b"salt", 600_000)

# Verified TLS, constant URL.
ctx = ssl.create_default_context()
resp = requests.get("https://api.example.com/status", timeout=10)

# Safe YAML and subprocess with an argument list, no shell.
cfg = yaml.safe_load("key: value")
subprocess.run(["ls", "-l"], check=False)

# Constant, validated paths only.
with open("config.json", encoding="utf-8") as fh:
    settings = json.load(fh)
text = Path("data.txt").read_text(encoding="utf-8")

# Atomic temp file.
with tempfile.NamedTemporaryFile(delete=False) as tmp:
    tmp.write(b"hello")

print("clean fixture: all good")
