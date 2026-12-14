"""乾淨範例：參數化查詢、環境變數讀密鑰、SHA-256、subprocess 清單傳參。"""
import ast
import hashlib
import json
import os
import subprocess


def get_user(conn, user_id):
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cursor.fetchone()


def ping(host):
    subprocess.run(["ping", "-c", "1", host], shell=False, check=False)


def load_data(blob):
    return json.loads(blob)


def checksum(data):
    return hashlib.sha256(data).hexdigest()


def parse_literal(text):
    return ast.literal_eval(text)


def api_token():
    return os.environ.get("API_TOKEN", "")
