import os
import secrets
from functools import wraps
from pathlib import Path

import pymysql
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from db import ROLES, connect, init_db

def secret_key():
    """Ambil dari env, atau buat sekali dan simpan di file."""
    if os.environ.get("SECRET_KEY"):
        return os.environ["SECRET_KEY"]
    path = Path(__file__).with_name(".secret_key")
    if not path.exists():
        path.write_text(secrets.token_hex(32))
    return path.read_text()

app = Flask(__name__)
app.config.update(SECRET_KEY=secret_key(), SESSION_COOKIE_SAMESITE="Lax")
init_db()

def db():
    if "db" not in g:
        g.db = connect()
    return g.db

@app.teardown_appcontext
def close_db(_):
    if "db" in g:
        g.db.close()

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]

app.jinja_env.globals["csrf_token"] = csrf_token

@app.before_request
def muat_user():
    if request.method == "POST":
        token = session.get("csrf")
        if not token or request.form.get("csrf") != token:
            abort(400)
    g.user = None
    if "user_id" in session:
        g.user = db().execute("SELECT * FROM users WHERE id=%s", (session["user_id"],)).fetchone()

def wajib_login(*roles):
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("login"))
            if roles and g.user["role"] not in roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapper
    return decorator

def daftar_musyrif():
    return db().execute("SELECT id, nama FROM users WHERE role='musyrif' ORDER BY nama").fetchall()

def cari_musyrif(nilai):
    """Kembalikan id musyrif yang valid, atau None."""
    row = db().execute("SELECT id FROM users WHERE id=%s AND role='musyrif'", (nilai,)).fetchone()
    return row["id"] if row else None

@app.route("/")
def home():
    return render_template("home.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = db().execute("SELECT * FROM users WHERE username=%s",
                            (request.form.get("username", "").strip(),)).fetchone()
        if user and check_password_hash(user["password_hash"], request.form.get("password", "")):
            session.clear()
            session["user_id"] = user["id"]
            return redirect(url_for("dashboard"))
        flash("Username atau password salah.")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("home"))

@app.route("/dashboard")
@wajib_login()
def dashboard():
    role, data = g.user["role"], {}
    if role in ("admin", "pengurus"):
        data["jumlah"] = {r: 0 for r in ROLES}
        for row in db().execute("SELECT role, COUNT(*) AS n FROM users GROUP BY role"):
            data["jumlah"][row["role"]] = row["n"]
    if role == "pengurus":
        data["mahasiswa"] = db().execute(
            """SELECT m.nama, m.nim, s.nama AS musyrif FROM users m
               LEFT JOIN users s ON s.id = m.musyrif_id
               WHERE m.role='mahasiswa' ORDER BY m.nama""").fetchall()
    if role == "musyrif":
        # Musyrif hanya melihat mahasiswa binaannya sendiri
        data["mahasiswa"] = db().execute(
            "SELECT nama, nim FROM users WHERE role='mahasiswa' AND musyrif_id=%s ORDER BY nama",
            (g.user["id"],)).fetchall()
    if role == "mahasiswa":
        data["musyrif"] = db().execute(
            "SELECT nama FROM users WHERE id=%s", (g.user["musyrif_id"],)).fetchone()
    return render_template("dashboard.html", **data)

@app.route("/admin/daftar", methods=["GET", "POST"])
@wajib_login("admin")
def daftar():
    if request.method == "POST":
        f = request.form
        nama, username = f.get("nama", "").strip(), f.get("username", "").strip()
        password, role = f.get("password", ""), f.get("role")
        if not nama or not username or len(password) < 8 or role not in ROLES:
            flash("Lengkapi data. Password minimal 8 karakter.")
        else:
            mhs = role == "mahasiswa"
            try:
                with db():
                    db().execute(
                        """INSERT INTO users (nama, username, password_hash, role, nim, musyrif_id)
                           VALUES (%s,%s,%s,%s,%s,%s)""",
                        (nama, username, generate_password_hash(password, method="pbkdf2:sha256"), role,
                         f.get("nim", "").strip() if mhs else None,
                         cari_musyrif(f.get("musyrif_id")) if mhs else None))
                flash(f"Akun {username} berhasil didaftarkan.")
                return redirect(url_for("pengguna"))
            except pymysql.IntegrityError:
                flash("Username sudah dipakai. Pilih username lain.")
    return render_template("daftar.html", roles=ROLES, musyrif=daftar_musyrif())

@app.route("/admin/pengguna")
@wajib_login("admin")
def pengguna():
    users = db().execute("SELECT * FROM users ORDER BY role, nama").fetchall()
    return render_template("pengguna.html", users=users, musyrif=daftar_musyrif())

@app.route("/admin/mahasiswa/<int:user_id>/musyrif", methods=["POST"])
@wajib_login("admin")
def atur_musyrif(user_id):
    with db():
        db().execute("UPDATE users SET musyrif_id=%s WHERE id=%s AND role='mahasiswa'",
                     (cari_musyrif(request.form.get("musyrif_id")), user_id))
    flash("Musyrif mahasiswa disimpan.")
    return redirect(url_for("pengguna"))

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
