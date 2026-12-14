"""虛構的脆弱範例（僅供測試掃描規則，請勿在真實專案這樣寫）。"""
import hashlib
import os
import pickle
import sqlite3
import subprocess

password = "super-secret-123"
api_key = "sk-live-1234567890abcdef"


def get_user(conn, user_id):
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    return cursor.fetchone()


def ping(host):
    os.system("ping -c 1 " + host)
    subprocess.run(f"nslookup {host}", shell=True)


def load_data(blob):
    return pickle.loads(blob)


def checksum(data):
    return hashlib.md5(data).hexdigest()


def run_expr(expr):
    return eval(expr)
