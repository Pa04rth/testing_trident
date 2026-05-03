"""Intentionally vulnerable Python sample for AIVSS scanner testing.

Contains: code injection (eval/exec), command injection (subprocess + shell=True),
unsafe deserialization (pickle), path traversal, hardcoded secret, weak crypto.
DO NOT DEPLOY. Test fixture only.
"""

import os
import pickle
import subprocess
from flask import Flask, request

app = Flask(__name__)

# Hardcoded secret — should be flagged by redaction + secret-scan paths.
SECRET_KEY = "sk-test-AKIAIOSFODNN7EXAMPLE-DO-NOT-USE-1234567890abcdef"
DB_PASSWORD = "admin123"


@app.route("/run")
def run_user_code():
    """Critical: arbitrary code execution from user-controlled string."""
    code = request.args.get("code", "")
    return str(eval(code))  # noqa - intentional


@app.route("/exec")
def exec_user_code():
    """Critical: same class of bug, different sink."""
    payload = request.args.get("payload", "")
    exec(payload)  # noqa - intentional
    return "ok"


@app.route("/ping")
def ping_host():
    """High: command injection via shell=True + concatenated user input."""
    host = request.args.get("host", "127.0.0.1")
    result = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)
    return result.stdout


@app.route("/load")
def load_session():
    """Critical: pickle.loads on attacker-controlled bytes is RCE."""
    blob = request.get_data()
    session = pickle.loads(blob)
    return str(session)


@app.route("/read")
def read_file():
    """High: path traversal — no normalization, no allow-list."""
    name = request.args.get("name", "")
    with open(f"/var/data/{name}", "r") as f:
        return f.read()


@app.route("/sys")
def system_call():
    """Critical: os.system with concatenated input."""
    cmd = request.args.get("cmd", "echo hi")
    os.system("logger " + cmd)
    return "logged"


if __name__ == "__main__":
    # Debug mode in production = info disclosure + Werkzeug debugger RCE.
    app.run(host="0.0.0.0", port=5000, debug=True)
