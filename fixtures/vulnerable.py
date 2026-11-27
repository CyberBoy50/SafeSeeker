# VULNERABLE fixture -- every line here is intentionally unsafe.
# Used only by the SafeSeeker test suite. DO NOT copy these patterns
# into real code.
import hashlib
import os
import pickle
import random
import shelve
import subprocess
import tarfile
import tempfile

import jwt
import requests
import yaml
from jinja2 import Environment, Template
from markupsafe import Markup

user_input = input("Enter command: ")
eval(user_input)                                  # P-01
exec(user_input)                                  # P-02
mod = __import__(user_input)                      # P-03
code = compile(user_input, "<x>", "exec")         # P-04
data = pickle.loads(user_input.encode())          # P-05
obj = shelve.open("data.db")                      # P-08
subprocess.run(user_input, shell=True)            # P-09
os.system(user_input)                             # P-10
os.popen(user_input)                              # P-11
os.execv("/bin/sh", ["sh"])                       # P-12
h = hashlib.md5(b"hello")                         # P-13
h2 = hashlib.sha1(b"hello")                       # P-14
token = random.choice("abcdefgh")                 # P-15
import ssl
ctx = ssl._create_unverified_context()            # P-16
requests.get("https://example.com", verify=False)  # P-17
jwt.decode("abc.def.ghi", options={"verify_signature": False})  # P-18
app_secret_key = "not-a-real-secret"              # (name check below)
SECRET_KEY = "hardcoded-secret-value-123"         # P-20
DEBUG = True                                      # P-21
from flask import Flask, render_template_string
app = Flask(__name__)
render_template_string(user_input)                # P-22
env = Environment(autoescape=False)               # P-23
import xml.etree.ElementTree as ET
ET.parse("data.xml")                              # P-24
tf = tarfile.open("a.tar")
tf.extractall("/tmp/out")                         # P-25
subprocess.run(["echo", input("x: ")])            # P-26 (input into shell)
import sqlite3
conn = sqlite3.connect(":memory:")
cur = conn.cursor()
cur.execute("SELECT * FROM users WHERE id = " + user_input)  # P-27
cur.execute(f"SELECT * FROM users WHERE id = '{user_input}'")  # P-27
f = open(user_input)                              # P-28
p = os.path.join("/srv/data", user_input)         # P-29
tmp = tempfile.mktemp()                           # P-30
import socket
s = socket.socket()
s.bind(("0.0.0.0", 8000))                         # P-31
dk = hashlib.pbkdf2_hmac("sha256", b"pw", b"salt", 1000)  # P-32
from Crypto.Cipher import DES
cipher = DES.new(b"12345678", DES.MODE_ECB)       # P-33
os.chmod("/tmp/x", 0o777)                         # P-34
requests.get(user_input)                          # P-35
h3 = hashlib.new("md5", b"x")                     # P-36
html = Markup(user_input)                         # P-37
import dill
dill.loads(user_input.encode())                   # P-38
import marshal
marshal.loads(user_input.encode())                # P-06
yaml.load(open("cfg.yaml"))                       # P-07
app.run(debug=True, host="0.0.0.0")               # P-19 + P-31
