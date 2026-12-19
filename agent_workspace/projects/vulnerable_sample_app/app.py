"""Intentionally vulnerable LOCAL SAMPLE module for testing SAST (Semgrep) and secret redaction.
DO NOT deploy this code anywhere. Every credential value below is a synthetic dummy placeholder.
"""
import hashlib
import os
import pickle
import sqlite3
import subprocess

# Synthetic dummy secret strictly for testing Gitleaks + redaction
DEMO_FAKE_API_KEY = "AKIAIOSFODNN7EXAMPLE"
DEMO_FAKE_TOKEN = "ghp_000000000000000000000000000000000000"


def find_user_insecure(db_path: str, username: str):
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    # Intentional SQL concatenation example for SAST detection
    cur.execute(f"SELECT id, username FROM users WHERE username = '{username}'")
    return cur.fetchall()


def hash_password_weak(password: str) -> str:
    # Intentional weak hashing example (MD5)
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def run_eval_insecure(expr: str):
    # Intentional unsafe eval example
    return eval(expr)


def load_blob_insecure(raw: bytes):
    # Intentional unsafe deserialization example
    return pickle.loads(raw)


def run_ping_insecure(host: str):
    # Intentional shell=True example
    return subprocess.run(f"echo {host}", shell=True, capture_output=True, text=True)


def safe_helper():
    env_val = os.environ.get("APP_MODE", "local")
    return env_val
