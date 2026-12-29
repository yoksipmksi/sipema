"""Pengaturan koneksi MySQL. Sesuaikan dengan komputer Anda (default: XAMPP)."""
import os

DB_HOST = os.environ.get("DB_HOST", "127.0.0.1")
DB_PORT = int(os.environ.get("DB_PORT", "3306"))
DB_USER = os.environ.get("DB_USER", "root")
DB_PASSWORD = os.environ.get("DB_PASSWORD", "")
DB_NAME = os.environ.get("DB_NAME", "sipema")  # huruf, angka, garis bawah
