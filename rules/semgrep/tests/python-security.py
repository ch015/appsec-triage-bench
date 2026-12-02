# Test cases for ../python-security.yaml (semgrep --test). Not real code.
import hashlib
import os
import pickle
import random
import subprocess
import tempfile

import requests
import yaml
from flask import Flask, redirect, request

app = Flask(__name__)


def cmd(x):
    # ruleid: atb.python.cmdi.shell-true
    subprocess.run(x, shell=True)
    # ok: atb.python.cmdi.shell-true
    subprocess.run(["ls", x])
    # ok: atb.python.cmdi.shell-true
    os.system("ls")


@app.route("/c")
def cmd_taint():
    name = request.args.get("n")
    # ruleid: atb.python.cmdi.taint
    subprocess.run(["ls", name])


def code(x):
    # ruleid: atb.python.codeinj.eval
    eval(x)
    # ok: atb.python.codeinj.eval
    eval("1 + 1")


def deser(b, s):
    # ruleid: atb.python.deser.pickle
    pickle.loads(b)
    # ruleid: atb.python.deser.yaml-load
    yaml.load(s, Loader=yaml.Loader)
    # ok: atb.python.deser.yaml-load
    yaml.load(s, Loader=yaml.SafeLoader)
    # ok: atb.python.deser.yaml-load
    yaml.safe_load(s)


def hashes(b):
    # ruleid: atb.python.hash.weak
    hashlib.md5(b)
    # ok: atb.python.hash.weak
    hashlib.md5(b, usedforsecurity=False)
    # ok: atb.python.hash.weak
    hashlib.sha256(b)


def rnd():
    # ruleid: atb.python.random.insecure
    return random.randint(0, 9)


def tls(u):
    # ruleid: atb.python.tls.verify-false
    requests.get(u, verify=False)
    # ok: atb.python.tls.verify-false
    requests.get(u)


def sql(cur, x):
    # ruleid: atb.python.sqli.string-built
    cur.execute(f"select * from t where a = '{x}'")
    # ok: atb.python.sqli.string-built
    cur.execute("select * from t where a = ?", (x,))


def tmp():
    # ruleid: atb.python.tmp.mktemp
    return tempfile.mktemp()


@app.route("/p")
def path():
    f = request.args.get("f")
    # ruleid: atb.python.path.taint
    return open(f).read()


@app.route("/r")
def redir():
    # ruleid: atb.python.redirect.taint
    return redirect(request.args.get("next"))


def cookie(resp):
    # ruleid: atb.python.cookie.not-secure
    resp.set_cookie("a", "b")
    # ok: atb.python.cookie.not-secure
    resp.set_cookie("a", "b", secure=True)


if __name__ == "__main__":
    # ruleid: atb.python.flask.debug
    app.run(debug=True)
