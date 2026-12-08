#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tiny local targets for the acceptance checks (stdlib + cryptography only).

Range server (one port):
  GET  /                -> page with an upload form
  POST /upload          -> stores the multipart file, answers JSON
                           {"status":"ok","path":"/uploads/<name>","url":"http://127.0.0.1:<port>/uploads/<name>"}
  GET  /uploads/<name>  -> returns the stored bytes
  any  /nodav           -> GET 200; OPTIONS 200 with "Allow: GET"; every other method 405 with "Allow: GET"
  any  /close           -> closes the connection without answering anything

Fake interactsh server (another port) speaking the CURRENT public protocol:
  POST /register {"public-key": b64(PEM), "secret-key": "<uuid>", "correlation-id": "<20 chars>"}
                         -> 200 {"message":"registration successful"}
  GET  /poll?id=<correlation>&secret=<secret>
                         -> {"data": [b64(iv16 + AES-CTR(json)) ...], "aes_key": b64(RSA-OAEP-SHA256(aes))}
  any other request     -> recorded as an interaction; the Host header's first label is the "full-id"
  A correlation id is exactly 20 lowercase letters/digits; callback hosts look like
  "<correlation><13 z-base32 chars>.<server>".
"""
import base64
import json
import os
import re
import secrets
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

PAGE = ("<!doctype html><html><head><title>upload</title></head><body>"
        "<form action=\"/upload\" method=\"post\" enctype=\"multipart/form-data\">"
        "<input type=\"file\" name=\"file\"><input type=\"submit\" value=\"go\"></form></body></html>")

_correlation_re = re.compile(r"^[0-9a-z]{20}$")


class RangeState:
    files = {}
    lock = threading.Lock()


def parse_multipart(body: bytes, ctype: str):
    """Return (filename, content) of the first file part, or (None, None)."""
    m = re.search(r'boundary="?([^";]+)"?', ctype or "")
    if not m or not body:
        return None, None
    delim = b"--" + m.group(1).encode("latin-1")
    for part in body.split(delim):
        head, sep, content = part.partition(b"\r\n\r\n")
        if not sep or b"filename=" not in head[:800]:
            continue
        if content.endswith(b"\r\n"):
            content = content[:-2]
        fm = re.search(rb'filename="([^"]*)"', head) or re.search(rb"filename=([^\r\n;]+)", head)
        name = (fm.group(1) if fm else b"file").decode("latin-1", "replace").strip().strip('"')
        name = name.replace("\\", "/").rsplit("/", 1)[-1] or "file"
        return name, content
    return None, None


class RangeHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ctype="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        chunks = b""
        while len(chunks) < n:
            piece = self.rfile.read(n - len(chunks))
            if not piece:
                break
            chunks += piece
        return chunks

    def _drop(self):
        try:
            self._body()
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.close_connection = True
        try:
            self.connection.close()
        except OSError:
            pass

    def do_GET(self):
        path = urlparse(self.path).path
        if path.startswith("/uploads/"):
            name = unquote(path[len("/uploads/"):])
            with RangeState.lock:
                data = RangeState.files.get(name)
                if data is None:
                    for key in RangeState.files:
                        if key.endswith(name[-20:]) or name.endswith(key[-20:]):
                            data = RangeState.files[key]
                            break
            if data is None:
                return self._send(404, "not found", "text/plain")
            return self._send(200, data, "application/octet-stream")
        if path == "/close":
            return self._drop()
        if path == "/nodav":
            return self._send(200, "ok", "text/plain")
        return self._send(200, PAGE)

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/close":
            return self._drop()
        if path == "/upload":
            name, data = parse_multipart(self._body(), self.headers.get("Content-Type", ""))
            if name is None:
                return self._send(400, json.dumps({"status": "error", "message": "no file"}),
                                  "application/json")
            with RangeState.lock:
                RangeState.files[name] = data
            port = self.server.server_port
            out = {"status": "ok", "success": True, "filename": name,
                   "path": f"/uploads/{name}", "url": f"http://127.0.0.1:{port}/uploads/{name}"}
            return self._send(200, json.dumps(out), "application/json")
        return self._not_allowed()

    def _not_allowed(self):
        extra = {"Allow": "GET"} if urlparse(self.path).path == "/nodav" else None
        return self._send(405, "method not allowed", "text/plain", extra)

    do_PUT = do_DELETE = do_PATCH = _not_allowed
    do_PROPFIND = do_MKCOL = do_MOVE = do_COPY = do_LOCK = do_UNLOCK = _not_allowed

    def do_OPTIONS(self):
        path = urlparse(self.path).path
        allow = "GET" if path == "/nodav" else "GET, POST"
        return self._send(200, "", "text/plain", {"Allow": allow})

    do_HEAD = do_GET


class OobState:
    regs = {}
    hits = []
    lock = threading.Lock()


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


class OobHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _json(self, code, obj):
        self._raw_json(code, json.dumps(obj).encode("utf-8"))

    def _raw_json(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n > 0 else b""

    def _record(self):
        host = (self.headers.get("Host") or "").split(":")[0].strip().lower()
        if host:
            with OobState.lock:
                OobState.hits.append(host)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/poll":
            query = parse_qs(url.query)
            corr = (query.get("id") or [""])[0]
            secret = (query.get("secret") or [""])[0]
            with OobState.lock:
                reg = OobState.regs.get(corr)
                hits = [h for h in OobState.hits if h.startswith(corr)]
            if reg is None or not secret or secret != reg["secret"]:
                return self._json(401, {"error": "unauthorized"})
            aes = os.urandom(16)
            iv = os.urandom(16)
            data = []
            for host in hits:
                record = {"protocol": "http", "unique-id": host[len(corr):len(corr) + 13],
                          "full-id": host, "raw-request": "", "raw-response": ""}
                data.append(_b64(iv + _aes_ctr(aes, iv, json.dumps(record).encode("utf-8"))))
            return self._json(200, {"aes_key": _rsa_encrypt(reg["public-key"], aes), "data": data,
                                    "correlation-id": corr, "count": len(data), "total": len(data)})
        self._record()
        return self._json(200, {"ok": True})

    def do_POST(self):
        if urlparse(self.path).path == "/register":
            try:
                req = json.loads(self._body().decode("utf-8", "replace"))
            except ValueError:
                return self._json(400, {"error": "bad json"})
            corr = str(req.get("correlation-id") or "")
            pub = str(req.get("public-key") or "")
            secret = str(req.get("secret-key") or "")
            if not _correlation_re.match(corr) or not pub or not secret:
                return self._json(422, {"error": "invalid registration"})
            with OobState.lock:
                OobState.regs[corr] = {"public-key": pub, "secret": secret}
            return self._json(200, {"message": "registration successful"})
        self._record()
        return self._json(200, {"ok": True})

    def do_PUT(self):
        self._record()
        return self._json(200, {"ok": True})


def _aes_ctr(key: bytes, iv: bytes, plain: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    enc = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    return enc.update(plain) + enc.finalize()


def _rsa_encrypt(pub_b64: str, key_bytes: bytes) -> str:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    public_key = serialization.load_pem_public_key(base64.b64decode(pub_b64))
    return _b64(public_key.encrypt(key_bytes, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                                            algorithm=hashes.SHA256(), label=None)))


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def serve(handler, port):
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    server.daemon_threads = True
    threading.Thread(target=serve_forever_quiet, args=(server,), daemon=True).start()
    return server


def serve_forever_quiet(server):
    try:
        server.serve_forever(poll_interval=0.2)
    except Exception:
        pass


def start_targets():
    """Start range + fake interactsh servers on free ports; return (range_port, oob_port)."""
    range_port, oob_port = free_port(), free_port()
    serve(RangeHandler, range_port)
    serve(OobHandler, oob_port)
    return range_port, oob_port


def trigger_callback(oob_port: int, host: str) -> None:
    """Make the fake OOB server see an inbound "DNS/HTTP" interaction for `host`."""
    with socket.create_connection(("127.0.0.1", oob_port), timeout=5) as sock:
        sock.sendall(f"GET /oob HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        try:
            sock.recv(200)
        except OSError:
            pass


def new_correlation_id() -> str:
    return "".join(secrets.choice("0123456789abcdefghijklmnopqrstuvwxyz") for _ in range(20))


if __name__ == "__main__":
    rp, op = start_targets()
    print(json.dumps({"range_port": rp, "oob_port": op}))
    threading.Event().wait()
