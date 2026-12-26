#!/usr/bin/env bash
set -e
mkdir -p "$(dirname 'app.py')"
cat > 'app.py' <<'EOF_X'
import re
import sqlite3
import subprocess

from flask import Flask, abort, redirect, render_template, request, session
from werkzeug.security import check_password_hash, generate_password_hash

import settings

app = Flask(__name__)
app.secret_key = settings.SECRET_KEY
app.config.update(
    SESSION_COOKIE_NAME="members",
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)


def db():
    con = sqlite3.connect(settings.DATABASE)
    con.row_factory = sqlite3.Row
    return con


def password_problem(password):
    if len(password) < 8:
        return "Use at least 8 characters."
    if not re.search(r"[A-Z]", password) or not re.search(r"[0-9]", password):
        return "Use at least one capital letter and one number."
    return None


@app.post("/signup")
def signup():
    password = request.form["password"].strip()
    problem = password_problem(password)
    if problem:
        return render_template("signup.html", problem=problem), 400
    con = db()
    con.execute(
        "INSERT INTO members (email, name, website, password) VALUES (?, ?, ?, ?)",
        (request.form["email"], request.form["name"], request.form["website"], generate_password_hash(password)),
    )
    con.commit()
    return redirect("/login")


@app.post("/login")
def login():
    row = db().execute("SELECT * FROM members WHERE email = ?", (request.form["email"],)).fetchone()
    if row is None or not check_password_hash(row["password"], request.form["password"].strip()):
        abort(401)
    session.clear()
    session["member"] = row["id"]
    return redirect("/members")


@app.post("/password")
def change_password():
    if "member" not in session:
        abort(401)
    password = request.form["new_password"].strip()
    problem = password_problem(password)
    if problem:
        return problem, 400
    con = db()
    con.execute("UPDATE members SET password = ? WHERE id = ?", (generate_password_hash(password), session["member"]))
    con.commit()
    return redirect("/members")


@app.get("/members")
def members():
    if "member" not in session:
        abort(401)
    word = request.args.get("q", "")
    rows = db().execute(f"SELECT id, name, website FROM members WHERE name LIKE '%{word}%' ORDER BY name").fetchall()
    return render_template("members.html", rows=rows, word=word)


@app.post("/avatar")
def avatar():
    if "member" not in session:
        abort(401)
    path = f"{settings.UPLOADS}/{int(session['member'])}.png"
    request.files["picture"].save(path)
    subprocess.run(["convert", path, "-resize", "128x128", path], check=True, timeout=20)
    return redirect("/members")
EOF_X
mkdir -p "$(dirname 'settings.py')"
cat > 'settings.py' <<'EOF_X'
import os

SECRET_KEY = os.environ["SECRET_KEY"]
DATABASE = os.environ["DATABASE"]
UPLOADS = os.environ["UPLOADS"]
EOF_X
mkdir -p "$(dirname 'templates/members.html')"
cat > 'templates/members.html' <<'EOF_X'
<!doctype html>
<title>Members</title>
<form><input name="q" value="{{ word }}"><button>Search</button></form>
<ul>
{% for m in rows %}
  <li>{{ m.name }} <a href="{{ m.website }}">website</a></li>
{% endfor %}
</ul>
<form method="post" action="/password">
  <label>New password <input name="new_password" type="password" required></label>
  <button>Change password</button>
</form>
<script>
  const lastSearch = {{ word|tojson }};
  document.title = "Members: " + lastSearch;
</script>
EOF_X
mkdir -p "$(dirname 'templates/signup.html')"
cat > 'templates/signup.html' <<'EOF_X'
<!doctype html>
<title>Sign up</title>
{% if problem %}<p class="error">{{ problem }}</p>{% endif %}
<form method="post" action="/signup">
  <label>E-mail <input name="email" type="email" required></label>
  <label>Name <input name="name" required></label>
  <label>Website <input name="website"></label>
  <label>Password <input name="password" type="password" onpaste="return false" required></label>
  <button>Sign up</button>
</form>
EOF_X
