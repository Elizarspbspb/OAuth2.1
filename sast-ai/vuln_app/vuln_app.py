import hashlib
import html
import os
import pickle
import re
import sqlite3
import subprocess
import jwt
import requests
import yaml
from flask import Flask, request, render_template_string

app = Flask(name)

HARDCODED_JWT_SECRET = "super_secret_prod_key_998877"
ENV_JWT_SECRET = os.getenv("JWT_SECRET", "")
ALLOWED_HOSTS = {"api.internal.bank", "auth.internal.bank"}

def weak_xss_filter(data: str) -> str:
    """Слабая защита: удаляет только тег <script>, обходится через <img onerror=...>."""
    return data.replace("<script>", "").replace("</script>", "")


def strong_xss_filter(data: str) -> str:
    """Надежная защита: полное HTML-экранирование."""
    return html.escape(data, quote=True)


def strict_alphanumeric(val: str) -> str:
    """Надежная защита: оставляет только буквы и цифры."""
    return re.sub(r"[^a-zA-Z0-9]", "", val)

@app.route("/api/token_vuln")
def generate_token_vuln():
    user = request.args.get("user", "guest")
    token = jwt.encode({"sub": user}, HARDCODED_JWT_SECRET, algorithm="HS256")
    return {"token": token}

@app.route("/api/token_safe")
def generate_token_safe():
    user = request.args.get("user", "guest")
    token = jwt.encode({"sub": user}, ENV_JWT_SECRET, algorithm="HS256")
    return {"token": token}

@app.route("/profile/bypass")
def xss_branch_bypass():
    username = request.args.get("username", "")
    is_vip = request.args.get("vip") == "1"
    if is_vip:
        clean_name = strong_xss_filter(username)
        page = f"<h1>VIP Profile: {clean_name}</h1>"
    else:
        page = f"<h1>User Profile: {username}</h1>"
    return page

@app.route("/profile/safe")
def xss_dominated_safe():
    username = request.args.get("username", "")
    clean_name = strong_xss_filter(username)
    if request.args.get("vip") == "1":
        page = f"<h1>VIP Profile: {clean_name}</h1>"
    else:
        page = f"<h1>User Profile: {clean_name}</h1>"
    return page

@app.route("/search")
def xss_weak_sanitizer():
    query = request.args.get("q", "")
    filtered_query = weak_xss_filter(query)
    return f"<div>Search results for: {filtered_query}</div>"

@app.route("/users/find")
def sql_injection_vuln():
    user_id = request.args.get("id", "")
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    cursor.execute(f"SELECT name, email FROM users WHERE id = '{user_id}'")
    return {"data": cursor.fetchall()}

@app.route("/users/safe_find")
def sql_injection_safe():
    raw_id = request.args.get("id", "")
    safe_id = strict_alphanumeric(raw_id)
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    cursor.execute(f"SELECT name, email FROM users WHERE id = '{safe_id}'")
    return {"data": cursor.fetchall()}

@app.route("/network/ping")
def command_injection_vuln():
    host = request.args.get("host", "127.0.0.1")
    output = subprocess.check_output(f"ping -c 1 {host}", shell=True, text=True)
    return {"output": output}

@app.route("/files/download")
def path_traversal_vuln():
    filename = request.args.get("file", "report.txt")
    base_dir = "/var/app/reports/"
    full_path = os.path.join(base_dir, filename)
    with open(full_path, "r", encoding="utf-8") as f:
        return f.read()

@app.route("/config/import", methods=["POST"])
def insecure_deserialization_vuln():
    raw_yaml = request.data.decode("utf-8")
    config_data = yaml.load(raw_yaml, Loader=yaml.Loader)
    return {"loaded": str(config_data)}

@app.route("/session/restore", methods=["POST"])
def insecure_pickle_vuln():
    raw_bytes = request.data
    session_obj = pickle.loads(raw_bytes)
    return {"user": str(session_obj)}

@app.route("/proxy/fetch")
def ssrf_vuln():
    target_url = request.args.get("url", "")
    resp = requests.get(target_url, timeout=3)
    return {"status": resp.status_code, "body": resp.text[:200]}

@app.route("/auth/register", methods=["POST"])
def weak_hash_and_ssti():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    pwd_hash = hashlib.md5(password.encode("utf-8")).hexdigest()
    template = f"<h3>Welcome, {username}! Your hash: {pwd_hash}</h3>"
    return render_template_string(template)