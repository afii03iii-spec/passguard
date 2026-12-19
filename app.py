import math, re, secrets, sqlite3, string
from datetime import datetime, timezone
from pathlib import Path
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)
DB_PATH = Path(__file__).with_name("passguard.db")
COMMON = {"password", "123456", "12345678", "qwerty", "abc123", "admin", "pass@123"}

def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT, length INTEGER, score INTEGER, rating TEXT)")

def evaluate(pw):
    length = len(pw)
    lower = bool(re.search(r"[a-z]", pw))
    upper = bool(re.search(r"[A-Z]", pw))
    digit = bool(re.search(r"\d", pw))
    symbol = bool(re.search(r"[^A-Za-z0-9]", pw))
    pool = (26 if lower else 0) + (26 if upper else 0) + (10 if digit else 0) + (32 if symbol else 0)
    entropy = length * math.log2(pool) if pool and length else 0
    score = min(100, int((entropy / 80) * 100))
    tips = []
    if pw.lower() in COMMON:
        score = min(score, 15); tips.append("Too common; pick something unique.")
    if length < 12:
        score = min(score, 45); tips.append("Use at least 12–16 characters.")
    if not (lower and upper and digit and symbol):
        tips.append("Mix uppercase, lowercase, numbers, and symbols.")
    rating = "Weak" if score < 35 else "Fair" if score < 60 else "Strong" if score < 85 else "Very Strong"
    return {"length": length, "entropy_bits": round(entropy, 1), "score": score, "rating": rating, "tips": tips or ["Looks strong."]}

@app.get("/")
def index():
    return render_template("index.html")

@app.post("/api/check")
def api_check():
    pw = (request.get_json(silent=True) or {}).get("password", "")
    res = evaluate(pw)
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("INSERT INTO audit_logs (created_at, length, score, rating) VALUES (?, ?, ?, ?)",
                     (datetime.now(timezone.utc).isoformat(timespec="seconds"), res["length"], res["score"], res["rating"]))
    return jsonify(res)

@app.get("/api/generate")
def api_generate():
    alphabet = string.ascii_lowercase + string.ascii_uppercase + string.digits + "!@#$%^&*()-_=+"
    pw = "".join(secrets.choice(alphabet) for _ in range(16))
    return jsonify({"password": pw, **evaluate(pw)})

@app.get("/api/logs")
def api_logs():
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        rows = conn.execute("SELECT id, created_at, length, score, rating FROM audit_logs ORDER BY id DESC LIMIT 10").fetchall()
    return jsonify([{"id": r[0], "created_at": r[1], "length": r[2], "score": r[3], "rating": r[4]} for r in rows])

if __name__ == "__main__":
    init_db()
    app.run(debug=True)