# File purpose: Synthetic Semgrep positive/negative rule examples; NEVER execute.
# Version/date: SENT-STD.3.3 / 2026-12-12
# Company: Blacksmith Labs
# Owner: Habip.D
import hashlib
import os
import pickle
import subprocess
from pathlib import Path
import httpx
import jwt
import requests
import yaml
from sqlalchemy import text


def examples(value, payload, cursor, logger, token, url):
    # ruleid: sentinel.python-shell-command
    subprocess.run(value, shell=True)
    # ruleid: sentinel.python-shell-command
    os.system(value)
    # ruleid: sentinel.python-shell-command
    os.popen(value)
    # ok: sentinel.python-shell-command
    subprocess.run(["example", value], shell=False)
    # ruleid: sentinel.python-pickle-load
    pickle.loads(payload)
    # ok: sentinel.python-pickle-load
    pickle.dumps(payload)
    # ruleid: sentinel.python-unsafe-yaml-load
    yaml.load(payload, Loader=yaml.UnsafeLoader)
    # ok: sentinel.python-unsafe-yaml-load
    yaml.safe_load(payload)
    # ok: sentinel.python-unsafe-yaml-load
    yaml.load(payload, Loader=yaml.SafeLoader)
    # ok: sentinel.python-unsafe-yaml-load
    yaml.load(payload, yaml.CSafeLoader)
    # ruleid: sentinel.python-weak-hash
    hashlib.md5(payload)
    # ok: sentinel.python-weak-hash
    hashlib.sha256(payload)
    # ruleid: sentinel.python-file-path-from-input
    Path(value).read_bytes()
    # ruleid: sentinel.python-file-path-from-input
    Path(value).read_text(encoding="utf-8")
    # ok: sentinel.python-file-path-from-input
    Path(value).exists()
    # ruleid: sentinel.python-sql-string
    text(f"SELECT * FROM examples WHERE name = '{value}'")
    # ruleid: sentinel.python-sql-string
    cursor.execute(f"SELECT * FROM examples WHERE name = '{value}'")
    # ruleid: sentinel.python-sql-string
    cursor.execute("SELECT * FROM examples WHERE name = " + value)
    # ok: sentinel.python-sql-string
    cursor.execute("SELECT * FROM examples WHERE name = ?", (value,))
    # ruleid: sentinel.python-unbounded-url-fetch
    requests.get(url)
    # ruleid: sentinel.python-unbounded-url-fetch
    requests.post(url, data=payload)
    # ruleid: sentinel.python-unbounded-url-fetch
    httpx.post(url, content=payload)
    # ok: sentinel.python-unbounded-url-fetch
    httpx.URL(url)
    # ruleid: sentinel.python-secret-log
    logger.info("example", api_key=value)
    # ok: sentinel.python-secret-log
    logger.info("example completed")
    # ruleid: sentinel.python-jwt-unverified
    jwt.decode(token, options={"verify_signature": False})
    # ok: sentinel.python-jwt-unverified
    jwt.decode(token, value, algorithms=["HS256"])
