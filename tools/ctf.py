#!/usr/bin/env python3
"""Flag checker for the ICS CTF pack. Stdlib only.

    python3 tools/ctf.py list
    python3 tools/ctf.py check 01 'ICSCTF{...}'
    python3 tools/ctf.py serve --port 8080      # tiny local web checker (binds 127.0.0.1 by default)

Only salted SHA-256 hashes of flags live in challenges/flags.json, so the
challenge folder can be handed to players without spoiling answers.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs

ROOT = Path(__file__).resolve().parents[1]
FLAGS = ROOT / "challenges" / "flags.json"


def load():
    return json.loads(FLAGS.read_text())


def find(db, key: str):
    for c in db["challenges"]:
        if c["id"] == key or c["id"].split("-")[0] == key.zfill(2):
            return c
    return None


def is_correct(db, key: str, flag: str) -> bool:
    c = find(db, key)
    if not c:
        return False
    digest = hashlib.sha256(f"{db['salt']}:{flag.strip()}".encode()).hexdigest()
    return digest == c["flag_sha256"]


PAGE = """<!doctype html><meta charset=utf-8><title>ICS CTF flag checker</title>
<style>body{{font:15px system-ui;max-width:760px;margin:40px auto;padding:0 16px}}
table{{border-collapse:collapse;width:100%}}td,th{{padding:6px 8px;border-bottom:1px solid #ddd;text-align:left}}
.ok{{color:#11772e;font-weight:600}}.bad{{color:#b3261e;font-weight:600}}input,select,button{{font:inherit;padding:6px}}</style>
<h1>ICS CTF flag checker</h1><p>Local, lab-only. Flags look like <code>ICSCTF{{...}}</code>.</p>
<table><tr><th>#</th><th>Challenge</th><th>Category</th><th>Level</th><th>Points</th></tr>{rows}</table>
<h2>Submit</h2><form method=post><select name=id>{opts}</select>
<input name=flag size=40 placeholder="ICSCTF{{...}}"> <button>Check</button></form><p>{result}</p>"""


def render(db, result=""):
    rows = "".join(f"<tr><td>{c['id'][:2]}</td><td>{html.escape(c['title'])}</td><td>{c['category']}</td>"
                   f"<td>{c['difficulty']}</td><td>{c['points']}</td></tr>" for c in db["challenges"])
    opts = "".join(f"<option value={c['id']}>{c['id']}</option>" for c in db["challenges"])
    return PAGE.format(rows=rows, opts=opts, result=result).encode()


class Handler(BaseHTTPRequestHandler):
    db = None

    def _send(self, body: bytes):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(render(self.db))

    def do_POST(self):
        n = min(int(self.headers.get("Content-Length", 0)), 4096)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        cid, flag = form.get("id", [""])[0], form.get("flag", [""])[0]
        ok = is_correct(self.db, cid, flag)
        msg = (f"<span class=ok>Correct! {html.escape(cid)} solved.</span>" if ok
               else f"<span class=bad>Not quite for {html.escape(cid)}. Keep digging.</span>")
        self._send(render(self.db, msg))

    def log_message(self, *a):
        pass


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    c = sub.add_parser("check")
    c.add_argument("challenge")
    c.add_argument("flag")
    s = sub.add_parser("serve")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    args = ap.parse_args()
    db = load()
    if args.cmd == "list":
        for ch in db["challenges"]:
            print(f"{ch['id']:<28} {ch['points']:>4} pts  {ch['difficulty']:<12} {ch['title']}")
        return 0
    if args.cmd == "check":
        if not find(db, args.challenge):
            print("unknown challenge id")
            return 2
        ok = is_correct(db, args.challenge, args.flag)
        print("correct" if ok else "incorrect")
        return 0 if ok else 1
    Handler.db = db
    print(f"flag checker on http://{args.host}:{args.port}")
    HTTPServer((args.host, args.port), Handler).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
