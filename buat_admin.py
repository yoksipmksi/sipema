"""Membuat akun admin utama. Jalankan sekali: python buat_admin.py"""
from getpass import getpass
from werkzeug.security import generate_password_hash
from db import connect, init_db

def main():
    init_db()
    conn = connect()
    if conn.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
        print("Admin sudah ada. Tambah admin lain lewat website.")
        return
    nama = input("Nama lengkap : ").strip()
    username = input("Username     : ").strip()
    password = getpass("Password (min. 8 karakter, tidak tampil): ")
    if not nama or not username or len(password) < 8:
        print("Gagal: semua wajib diisi dan password minimal 8 karakter.")
        return
    if password != getpass("Ulangi password: "):
        print("Gagal: password tidak sama.")
        return
    with conn:
        conn.execute(
            "INSERT INTO users (nama, username, password_hash, role) VALUES (%s,%s,%s,'admin')",
            (nama, username, generate_password_hash(password)),
        )
    print(f"Admin utama '{username}' berhasil dibuat.")

if __name__ == "__main__":
    main()
