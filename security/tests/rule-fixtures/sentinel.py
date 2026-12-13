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


import ssl
import tempfile

def additional_examples():
    # ruleid: sentinel.python-unverified-tls-context
    ssl._create_unverified_context()
    # ok: sentinel.python-unverified-tls-context
    ssl.create_default_context()
    # ruleid: sentinel.python-insecure-temp-name
    tempfile.mktemp()
    # ok: sentinel.python-insecure-temp-name
    tempfile.mkstemp()
    # ruleid: sentinel.python-quality-swallowed-exception
    try:
        operation()
    except:
        pass
    # ok: sentinel.python-quality-swallowed-exception
    try:
        operation()
    except ValueError:
        raise

# ruleid: sentinel.python-quality-mutable-default
def list_default(items=[]):
    return items

# ruleid: sentinel.python-quality-mutable-default
def dict_default(items={}):
    return items

# ok: sentinel.python-quality-mutable-default
def fresh_default(items=None):
    return [] if items is None else items


# SENT-KP.7.2: reviewed direct examples; never execute.
import django.template
import flask
import transformers


def kp_examples(token, key, raw, model):
    # ruleid: sentinel.kp.jwt-time-validation-disabled
    jwt.decode(token, key, options={"verify_exp": False})
    # ok: sentinel.kp.jwt-time-validation-disabled
    jwt.decode(token, key, options={"verify_exp": True})
    # ruleid: sentinel.kp.jwt-identity-validation-disabled
    jwt.decode(token, key, options={"verify_aud": False})
    # ok: sentinel.kp.jwt-identity-validation-disabled
    jwt.decode(token, key, options={"verify_aud": True})
    # ruleid: sentinel.kp.http-tls-verification-disabled
    httpx.AsyncClient(verify=False)
    # ok: sentinel.kp.http-tls-verification-disabled
    httpx.AsyncClient(verify=True)
    # ruleid: sentinel.kp.yaml-explicit-unsafe-load
    yaml.unsafe_load(raw)
    # ok: sentinel.kp.yaml-explicit-unsafe-load
    yaml.safe_load(raw)
    # ruleid: sentinel.kp.django-autoescape-disabled
    django.template.Engine(autoescape=False)
    # ok: sentinel.kp.django-autoescape-disabled
    django.template.Engine(autoescape=True)
    # ruleid: sentinel.kp.model-remote-code-trust
    transformers.AutoTokenizer.from_pretrained(model, trust_remote_code=True)
    # ok: sentinel.kp.model-remote-code-trust
    transformers.AutoTokenizer.from_pretrained(model, trust_remote_code=False)


kp_app = flask.Flask(__name__)
# ruleid: sentinel.kp.flask-debug-enabled
kp_app.run(debug=True)
# ok: sentinel.kp.flask-debug-enabled
kp_app.run(debug=False)
