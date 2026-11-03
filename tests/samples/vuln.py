import os
import pickle
import subprocess
from flask import request


def get_user(cur, name):
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return cur.fetchall()


def get_user_safe(cur, name):
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
    return cur.fetchall()


def ping(host):
    os.system("ping -c 1 " + host)


def ping_safe(host):
    subprocess.run(["ping", "-c", "1", host], check=True)


def load_session(data):
    return pickle.loads(data)


def read_file(base):
    name = request.args["f"]
    with open(os.path.join(base, name)) as fh:
        return fh.read()
