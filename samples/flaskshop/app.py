import os
import pickle
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, request

app = Flask(__name__)
DB = sqlite3.connect("shop.db", check_same_thread=False)


@app.route("/product")
def product():
    pid = request.args.get("id")
    cur = DB.cursor()
    cur.execute(f"SELECT name, price FROM products WHERE id = {pid}")
    return str(cur.fetchone())


@app.route("/search")
def search():
    q = request.args.get("q", "")
    rows = DB.execute("SELECT name FROM products WHERE name LIKE '%" + q + "%'").fetchall()
    return {"rows": rows}


@app.route("/ping")
def ping():
    host = request.args.get("host")
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return out


@app.route("/calc")
def calc():
    return str(eval(request.args.get("expr")))


@app.route("/import", methods=["POST"])
def import_cfg():
    cfg = yaml.load(request.data)
    return {"keys": list(cfg)}


@app.route("/restore", methods=["POST"])
def restore():
    return str(pickle.loads(request.data))


@app.route("/file")
def read_file():
    name = request.args.get("name")
    with open(os.path.join("uploads", name)) as f:
        return f.read()


@app.route("/preview")
def preview():
    return requests.get(request.args.get("url"), timeout=5).text


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0")
