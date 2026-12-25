"""ThreatLens: a small security operations dashboard."""
import csv
import io
import os
import secrets
import sqlite3
import time

from flask import (Flask, Response, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from detector import analyse

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT UNIQUE, pw TEXT);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, user_id INTEGER, ip TEXT,
  rule TEXT, severity TEXT, mitre TEXT, evidence TEXT, status TEXT DEFAULT 'Open');
"""


def create_app(database="ThreatLens.db"):
    app = Flask(__name__)
    app.config.update(SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
                      MAX_CONTENT_LENGTH=2 * 1024 * 1024,
                      SESSION_COOKIE_SAMESITE="Lax", DATABASE=database)
    attempts = {}

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close(_):
        if "db" in g:
            g.db.close()

    with sqlite3.connect(database) as con:
        con.executescript(SCHEMA)

    @app.before_request
    def guard():
        session.setdefault("csrf", secrets.token_hex(16))
        if request.method == "POST" and request.form.get("csrf") != session["csrf"]:
            abort(400, "Invalid form token")
        if request.endpoint not in ("login", "static") and "uid" not in session:
            return redirect(url_for("login"))

    @app.after_request
    def headers(response):
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            password = request.form.get("password", "")
            ip = request.remote_addr
            recent = [t for t in attempts.get(ip, []) if time.time() - t < 300]
            if len(recent) >= 5:
                flash("Too many attempts. Wait 5 minutes.")
            elif request.form.get("action") == "register":
                if len(name) < 3 or len(password) < 10:
                    flash("Use a name of 3+ and a password of 10+ characters.")
                else:
                    try:
                        with db():
                            db().execute("INSERT INTO users(name,pw) VALUES(?,?)",
                                         (name, generate_password_hash(password)))
                        flash("Account created. Now log in.")
                    except sqlite3.IntegrityError:
                        flash("That name is taken.")
            else:
                user = db().execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()
                if user and check_password_hash(user["pw"], password):
                    session.clear()
                    session["uid"] = user["id"]
                    return redirect(url_for("dashboard"))
                attempts[ip] = recent + [time.time()]
                flash("Wrong name or password.")
        return render_template("login.html")

    def my_alerts():
        return db().execute(
            "SELECT * FROM alerts WHERE user_id=? ORDER BY status, CASE severity "
            "WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 ELSE 2 END", (session["uid"],)).fetchall()

    @app.get("/")
    def dashboard():
        alerts = my_alerts()
        counts = {s: sum(a["severity"] == s and a["status"] == "Open" for a in alerts)
                  for s in ("Critical", "High", "Medium")}
        return render_template("dashboard.html", alerts=alerts, counts=counts)

    @app.post("/upload")
    def upload():
        file = request.files.get("log")
        if not file or not file.filename:
            flash("Choose a log file first.")
        else:
            found = analyse(file.stream.read().decode("utf-8", "replace").splitlines())
            with db():
                db().executemany(
                    "INSERT INTO alerts(user_id,ip,rule,severity,mitre,evidence) "
                    "VALUES(:uid,:ip,:rule,:severity,:mitre,:evidence)",
                    [{**a, "uid": session["uid"]} for a in found])
            flash(f"{len(found)} alerts found.")
        return redirect(url_for("dashboard"))

    @app.post("/alerts/<int:alert_id>")
    def toggle(alert_id):
        with db():
            done = db().execute(
                "UPDATE alerts SET status=CASE status WHEN 'Open' THEN 'Resolved' "
                "ELSE 'Open' END WHERE id=? AND user_id=?", (alert_id, session["uid"]))
        if not done.rowcount:
            abort(404)
        return redirect(url_for("dashboard"))

    @app.get("/export")
    def export():
        out = io.StringIO()
        writer = csv.writer(out)
        keys = ["ip", "rule", "severity", "mitre", "status", "evidence"]
        writer.writerow(keys)
        for a in my_alerts():  # stop spreadsheet formula injection
            writer.writerow(["'" + a[k] if a[k].startswith(("=", "+", "-", "@")) else a[k]
                             for k in keys])
        return Response(out.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=alerts.csv"})

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    return app


if __name__ == "__main__":
    create_app().run(debug=False)
