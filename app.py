import base64
import hashlib
import hmac
import os
import secrets
import sqlite3
import struct
import time
from datetime import datetime
from urllib.parse import quote

import requests
from flask import Flask, flash, g, redirect, render_template, request, session, url_for

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))
DATABASE = os.environ.get("DATABASE_PATH", "portal.db")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_e=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            totp_secret TEXT NOT NULL,
            price_consumption REAL DEFAULT 0,
            price_feedin REAL DEFAULT 0,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS timeseries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            ts TEXT NOT NULL,
            consumption_kwh REAL DEFAULT 0,
            feedin_kwh REAL DEFAULT 0,
            source TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        """
    )
    db.commit()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return base64.b64encode(salt + digest).decode("utf-8")


def verify_password(password: str, encoded_hash: str) -> bool:
    raw = base64.b64decode(encoded_hash.encode("utf-8"))
    salt, expected = raw[:16], raw[16:]
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return hmac.compare_digest(actual, expected)


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("utf-8").replace("=", "")


def totp_token(secret: str, interval: int = 30, digits: int = 6, ts: int | None = None) -> str:
    if ts is None:
        ts = int(time.time())
    counter = ts // interval
    key = base64.b32decode(secret + "=" * ((8 - len(secret) % 8) % 8))
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset: offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10**digits)).zfill(digits)


def verify_totp(secret: str, candidate: str, window: int = 1) -> bool:
    if not candidate.isdigit():
        return False
    now = int(time.time())
    for i in range(-window, window + 1):
        if hmac.compare_digest(totp_token(secret, ts=now + i * 30), candidate):
            return True
    return False


def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    return get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


def login_required_2fa(view):
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login"))
        if not session.get("is_2fa_verified"):
            return redirect(url_for("verify_2fa"))
        return view(*args, **kwargs)

    wrapped.__name__ = view.__name__
    return wrapped


def parse_ords_payload(payload):
    if isinstance(payload, dict):
        for key in ("items", "data", "results"):
            if key in payload and isinstance(payload[key], list):
                payload = payload[key]
                break
        else:
            raise ValueError("JSON-Struktur nicht erkannt (erwarte Liste oder items/data/results).")

    if not isinstance(payload, list):
        raise ValueError("ORDS-Antwort muss eine Liste enthalten.")

    normalized = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        ts = item.get("timestamp") or item.get("ts") or item.get("datetime")
        c = item.get("consumption_kwh") or item.get("verbrauch_kwh") or item.get("consumption") or 0
        f = item.get("feedin_kwh") or item.get("einspeisung_kwh") or item.get("feedin") or 0
        if not ts:
            continue
        normalized.append((str(ts), float(c), float(f)))

    if not normalized:
        raise ValueError("Keine verwertbaren Zeitreihendaten gefunden.")
    return normalized


@app.before_request
def before_request():
    init_db()


@app.route("/")
def index():
    if session.get("user_id") and session.get("is_2fa_verified"):
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not email or not password:
            flash("E-Mail und Passwort sind erforderlich.", "error")
            return render_template("register.html")

        db = get_db()
        try:
            secret = generate_totp_secret()
            db.execute(
                "INSERT INTO users(email, password_hash, totp_secret, created_at) VALUES (?, ?, ?, ?)",
                (email, hash_password(password), secret, datetime.utcnow().isoformat()),
            )
            db.commit()
            flash("Konto erstellt. Bitte einloggen und 2FA verwenden.", "ok")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("E-Mail ist bereits registriert.", "error")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if not user or not verify_password(password, user["password_hash"]):
            flash("Ungültige Login-Daten.", "error")
            return render_template("login.html")

        session.clear()
        session["user_id"] = user["id"]
        session["is_2fa_verified"] = False
        return redirect(url_for("setup_2fa"))

    return render_template("login.html")


@app.route("/setup-2fa")
def setup_2fa():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    issuer = "MSBG-Webportal"
    label = quote(user["email"])
    secret = user["totp_secret"]
    otpauth = f"otpauth://totp/{issuer}:{label}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30"
    return render_template("setup_2fa.html", secret=secret, otpauth=otpauth)


@app.route("/verify-2fa", methods=["GET", "POST"])
def verify_2fa():
    user = current_user()
    if not user:
        return redirect(url_for("login"))

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        if verify_totp(user["totp_secret"], code):
            session["is_2fa_verified"] = True
            flash("2FA erfolgreich bestätigt.", "ok")
            return redirect(url_for("dashboard"))
        flash("Ungültiger 2FA-Code.", "error")
    return render_template("verify_2fa.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Erfolgreich ausgeloggt.", "ok")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required_2fa
def dashboard():
    user = current_user()
    rows = get_db().execute(
        "SELECT ts, consumption_kwh, feedin_kwh, source FROM timeseries WHERE user_id = ? ORDER BY ts DESC LIMIT 200",
        (user["id"],),
    ).fetchall()

    total_consumption = sum(r["consumption_kwh"] for r in rows)
    total_feedin = sum(r["feedin_kwh"] for r in rows)
    cost = total_consumption * (user["price_consumption"] or 0)
    revenue = total_feedin * (user["price_feedin"] or 0)
    return render_template(
        "dashboard.html",
        user=user,
        rows=rows,
        total_consumption=total_consumption,
        total_feedin=total_feedin,
        cost=cost,
        revenue=revenue,
    )


@app.post("/prices")
@login_required_2fa
def update_prices():
    user = current_user()
    try:
        p_cons = float(request.form.get("price_consumption", "0").replace(",", "."))
        p_feed = float(request.form.get("price_feedin", "0").replace(",", "."))
    except ValueError:
        flash("Preise müssen numerisch sein.", "error")
        return redirect(url_for("dashboard"))

    db = get_db()
    db.execute(
        "UPDATE users SET price_consumption = ?, price_feedin = ? WHERE id = ?",
        (p_cons, p_feed, user["id"]),
    )
    db.commit()
    flash("Preise gespeichert.", "ok")
    return redirect(url_for("dashboard"))


@app.post("/import-ords")
@login_required_2fa
def import_ords():
    user = current_user()
    endpoint = request.form.get("endpoint", "").strip()
    auth_token = request.form.get("auth_token", "").strip()
    if not endpoint:
        flash("Bitte ORDS-Endpunkt angeben.", "error")
        return redirect(url_for("dashboard"))

    headers = {"Accept": "application/json"}
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token}"

    try:
        response = requests.get(endpoint, headers=headers, timeout=10)
        response.raise_for_status()
        entries = parse_ords_payload(response.json())
    except Exception as exc:
        flash(f"Import fehlgeschlagen: {exc}", "error")
        return redirect(url_for("dashboard"))

    db = get_db()
    now = datetime.utcnow().isoformat()
    db.executemany(
        "INSERT INTO timeseries(user_id, ts, consumption_kwh, feedin_kwh, source, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        [(user["id"], ts, c, f, endpoint, now) for ts, c, f in entries],
    )
    db.commit()

    flash(f"{len(entries)} Datensätze von ORDS importiert.", "ok")
    return redirect(url_for("dashboard"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
