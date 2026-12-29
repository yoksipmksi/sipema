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
    if role == 'musyrif':
        data['ringkasan'] = {
            'tugas': db().execute("SELECT COUNT(*) AS n FROM tugas WHERE musyrif_id=%s", (g.user['id'],)).fetchone()['n'],
            'dispensasi': db().execute("SELECT COUNT(*) AS n FROM dispensasi d JOIN users u ON u.id=d.mahasiswa_id WHERE u.musyrif_id=%s AND d.status='menunggu'", (g.user['id'],)).fetchone()['n'],
            'agenda': db().execute("SELECT COUNT(*) AS n FROM agenda WHERE musyrif_id=%s", (g.user['id'],)).fetchone()['n']}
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


def binaan_ids():
    rows = db().execute("SELECT id FROM users WHERE role='mahasiswa' AND musyrif_id=%s", (g.user['id'],)).fetchall()
    return [x['id'] for x in rows]

def binaan():
    return db().execute("SELECT id,nama,nim FROM users WHERE role='mahasiswa' AND musyrif_id=%s ORDER BY nama", (g.user['id'],)).fetchall()

@app.route('/musyrif/kelas')
@wajib_login('musyrif')
def kelas_musyrif():
    return render_template('musyrif_kelas.html', mahasiswa=binaan())

@app.route('/musyrif/tugas', methods=['GET','POST'])
@wajib_login('musyrif')
def musyrif_tugas():
    if request.method == 'POST':
        judul=request.form.get('judul','').strip()
        if judul:
            with db(): db().execute("INSERT INTO tugas(musyrif_id,judul,deskripsi,tenggat) VALUES(%s,%s,%s,%s)",(g.user['id'],judul,request.form.get('deskripsi','').strip(),request.form.get('tenggat') or None))
            flash('Tugas berhasil dibuat dan diterbitkan.')
        return redirect(url_for('musyrif_tugas'))
    tugas=db().execute("SELECT t.*, (SELECT COUNT(*) FROM pengumpulan_tugas p WHERE p.tugas_id=t.id) AS terkumpul FROM tugas t WHERE t.musyrif_id=%s ORDER BY t.dibuat DESC",(g.user['id'],)).fetchall()
    return render_template('musyrif_tugas.html',tugas=tugas)

@app.route('/musyrif/tugas/<int:tugas_id>/pengumpulan')
@wajib_login('musyrif')
def nilai_tugas(tugas_id):
    tugas=db().execute("SELECT * FROM tugas WHERE id=%s AND musyrif_id=%s",(tugas_id,g.user['id'])).fetchone()
    if not tugas: abort(404)
    rows=db().execute("SELECT p.*,u.nama,u.nim FROM pengumpulan_tugas p JOIN users u ON u.id=p.mahasiswa_id WHERE p.tugas_id=%s AND u.musyrif_id=%s ORDER BY p.dikumpulkan DESC",(tugas_id,g.user['id'])).fetchall()
    return render_template('musyrif_nilai.html',tugas=tugas,pengumpulan=rows)

@app.route('/musyrif/pengumpulan/<int:pid>/nilai',methods=['POST'])
@wajib_login('musyrif')
def simpan_nilai(pid):
    row=db().execute("SELECT p.id FROM pengumpulan_tugas p JOIN tugas t ON t.id=p.tugas_id JOIN users u ON u.id=p.mahasiswa_id WHERE p.id=%s AND t.musyrif_id=%s AND u.musyrif_id=%s",(pid,g.user['id'],g.user['id'])).fetchone()
    if not row: abort(404)
    try: nilai=float(request.form.get('nilai',''))
    except ValueError: nilai=-1
    if not 0 <= nilai <= 100: flash('Nilai harus antara 0 sampai 100.')
    else:
        with db(): db().execute("UPDATE pengumpulan_tugas SET nilai=%s,catatan=%s,status='dinilai' WHERE id=%s",(nilai,request.form.get('catatan','').strip(),pid))
        flash('Penilaian berhasil disimpan.')
    return redirect(request.referrer or url_for('musyrif_tugas'))

@app.route('/musyrif/absensi',methods=['GET','POST'])
@wajib_login('musyrif')
def musyrif_absensi():
    if request.method=='POST':
        judul=request.form.get('judul','').strip(); tanggal=request.form.get('tanggal')
        if judul and tanggal:
            with db():
                db().execute("INSERT INTO absensi(musyrif_id,judul,tanggal,keterangan) VALUES(%s,%s,%s,%s)",(g.user['id'],judul,tanggal,request.form.get('keterangan','').strip()))
                aid=db().execute("SELECT LAST_INSERT_ID() AS id").fetchone()['id']
                for mid in binaan_ids(): db().execute("INSERT INTO absensi_detail(absensi_id,mahasiswa_id,status) VALUES(%s,%s,%s)",(aid,mid,request.form.get('status_'+str(mid),'Hadir')))
            flash('Absensi berhasil disimpan.')
        return redirect(url_for('musyrif_absensi'))
    riwayat=db().execute("SELECT a.*, (SELECT COUNT(*) FROM absensi_detail d WHERE d.absensi_id=a.id AND d.status='Hadir') AS hadir FROM absensi a WHERE a.musyrif_id=%s ORDER BY a.tanggal DESC,a.id DESC",(g.user['id'],)).fetchall()
    return render_template('musyrif_absensi.html',mahasiswa=binaan(),riwayat=riwayat)

@app.route('/musyrif/dispensasi')
@wajib_login('musyrif')
def musyrif_dispensasi():
    rows=db().execute("SELECT d.*,u.nama,u.nim FROM dispensasi d JOIN users u ON u.id=d.mahasiswa_id WHERE u.musyrif_id=%s ORDER BY FIELD(d.status,'menunggu','disetujui','ditolak'),d.dibuat DESC",(g.user['id'],)).fetchall()
    return render_template('musyrif_dispensasi.html',dispensasi=rows)

@app.route('/musyrif/dispensasi/<int:did>/proses',methods=['POST'])
@wajib_login('musyrif')
def proses_dispensasi(did):
    status=request.form.get('status')
    if status not in ('disetujui','ditolak'): abort(400)
    row=db().execute("SELECT d.id FROM dispensasi d JOIN users u ON u.id=d.mahasiswa_id WHERE d.id=%s AND u.musyrif_id=%s",(did,g.user['id'])).fetchone()
    if not row: abort(404)
    with db(): db().execute("UPDATE dispensasi SET status=%s,catatan_musyrif=%s,diproses=NOW() WHERE id=%s",(status,request.form.get('catatan','').strip(),did))
    flash('Pengajuan dispensasi '+status+'.')
    return redirect(url_for('musyrif_dispensasi'))

@app.route('/musyrif/agenda',methods=['GET','POST'])
@wajib_login('musyrif')
def musyrif_agenda():
    if request.method=='POST':
        judul=request.form.get('judul','').strip(); tanggal=request.form.get('tanggal')
        if judul and tanggal:
            with db(): db().execute("INSERT INTO agenda(musyrif_id,judul,deskripsi,tanggal,waktu,lokasi) VALUES(%s,%s,%s,%s,%s,%s)",(g.user['id'],judul,request.form.get('deskripsi','').strip(),tanggal,request.form.get('waktu') or None,request.form.get('lokasi','').strip()))
            flash('Agenda berhasil dibuat.')
        return redirect(url_for('musyrif_agenda'))
    agenda=db().execute("SELECT * FROM agenda WHERE musyrif_id=%s ORDER BY tanggal DESC,waktu DESC",(g.user['id'],)).fetchall()
    return render_template('musyrif_agenda.html',agenda=agenda)



@app.route('/mahasiswa/kelas')
@wajib_login('mahasiswa')
def kelas_saya():
    musyrif = db().execute("SELECT id,nama FROM users WHERE id=%s AND role='musyrif'", (g.user['musyrif_id'],)).fetchone() if g.user['musyrif_id'] else None
    mahasiswa = db().execute("SELECT nama,nim,username FROM users WHERE id=%s", (g.user['id'],)).fetchone()
    return render_template('mahasiswa_kelas.html', musyrif=musyrif, mahasiswa=mahasiswa)

@app.route('/mahasiswa/absensi')
@wajib_login('mahasiswa')
def absensi_mahasiswa():
    rows = db().execute("SELECT a.judul,a.tanggal,a.keterangan,d.status FROM absensi_detail d JOIN absensi a ON a.id=d.absensi_id WHERE d.mahasiswa_id=%s ORDER BY a.tanggal DESC,a.id DESC", (g.user['id'],)).fetchall()
    return render_template('mahasiswa_absensi.html', absensi=rows)

@app.route('/mahasiswa/penilaian')
@wajib_login('mahasiswa')
def penilaian():
    rows = db().execute("SELECT t.judul,t.tenggat,p.nilai,p.catatan,p.status,p.dikumpulkan FROM pengumpulan_tugas p JOIN tugas t ON t.id=p.tugas_id WHERE p.mahasiswa_id=%s ORDER BY p.dikumpulkan DESC", (g.user['id'],)).fetchall()
    return render_template('mahasiswa_penilaian.html', penilaian=rows)

@app.route('/mahasiswa/tugas',methods=['GET','POST'])
@wajib_login('mahasiswa')
def tugas_kuliah():
    if request.method=='POST':
        tid=request.form.get('tugas_id'); jawaban=request.form.get('jawaban','').strip(); file_url=request.form.get('file_url','').strip()
        tugas=db().execute("SELECT t.id FROM tugas t JOIN users u ON u.musyrif_id=t.musyrif_id WHERE t.id=%s AND u.id=%s",(tid,g.user['id'])).fetchone()
        if not tugas: abort(404)
        with db():
            db().execute("INSERT INTO pengumpulan_tugas(tugas_id,mahasiswa_id,jawaban,file_url) VALUES(%s,%s,%s,%s) ON DUPLICATE KEY UPDATE jawaban=VALUES(jawaban),file_url=VALUES(file_url),dikumpulkan=CURRENT_TIMESTAMP,status='terkirim'",(tid,g.user['id'],jawaban,file_url or None))
        flash('Tugas berhasil dikumpulkan.')
        return redirect(url_for('tugas_kuliah'))
    tugas=db().execute("SELECT t.*,p.id AS pengumpulan_id,p.nilai,p.catatan,p.status AS status_kirim,p.jawaban,p.file_url FROM tugas t JOIN users u ON u.musyrif_id=t.musyrif_id AND u.id=%s LEFT JOIN pengumpulan_tugas p ON p.tugas_id=t.id AND p.mahasiswa_id=u.id ORDER BY t.dibuat DESC",(g.user['id'],)).fetchall()
    return render_template('mahasiswa_tugas.html',tugas=tugas)

@app.route('/mahasiswa/dispensasi',methods=['GET','POST'])
@wajib_login('mahasiswa')
def dispensasi():
    if request.method=='POST':
        judul=request.form.get('judul','').strip(); alasan=request.form.get('alasan','').strip()
        if judul and alasan:
            with db(): db().execute("INSERT INTO dispensasi(mahasiswa_id,judul,alasan,tanggal_mulai,tanggal_selesai,bukti_url) VALUES(%s,%s,%s,%s,%s,%s)",(g.user['id'],judul,alasan,request.form.get('tanggal_mulai') or None,request.form.get('tanggal_selesai') or None,request.form.get('bukti_url','').strip() or None))
            flash('Pengajuan dispensasi berhasil dikirim.')
        return redirect(url_for('dispensasi'))
    rows=db().execute("SELECT * FROM dispensasi WHERE mahasiswa_id=%s ORDER BY dibuat DESC",(g.user['id'],)).fetchall()
    return render_template('mahasiswa_dispensasi.html',dispensasi=rows)

@app.route('/mahasiswa/agenda')
@wajib_login('mahasiswa')
def event_agenda():
    rows=db().execute("SELECT a.* FROM agenda a JOIN users u ON u.musyrif_id=a.musyrif_id WHERE u.id=%s ORDER BY a.tanggal,a.waktu",(g.user['id'],)).fetchall()
    return render_template('mahasiswa_agenda.html',agenda=rows)

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
