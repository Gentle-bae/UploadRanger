#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""代理模块端到端测试 v2：发送全部走后台线程（拦截模式下客户端本就该阻塞等待放行），
HTTPS 用本地自签 TLS 靶场。断言打印 PASS/FAIL。"""
import os
import ssl
import sys
import pathlib as _pl
REPO = _pl.Path(__file__).resolve().parent.parent
SCRIPTS = _pl.Path(__file__).resolve().parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(SCRIPTS))
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SRC = str(REPO)
sys.path.insert(0, SRC)
os.environ["QT_QPA_PLATFORM"] = "offscreen"
os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = "--disable-gpu --no-sandbox"

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}", flush=True)


from PySide6.QtWidgets import QApplication
from PySide6.QtCore import QTimer

app = QApplication([sys.argv[0]])
pump = QTimer()
pump.timeout.connect(app.processEvents)
pump.start(40)

from gui.main_window import MainWindow
import mini_range  # noqa: E402
import gui.proxy.addon as addon_mod  # noqa: E402

range_port, oob_port = mini_range.start_targets()
time.sleep(0.3)

# ---- 本地 HTTPS 靶场（自签证书）----
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import datetime

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
import ipaddress
san = x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))])
cert = (x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tlslocal")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tlslocal")]))
        .serial_number(x509.random_serial_number())
        .public_key(key.public_key())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30))
        .add_extension(san, critical=False)
        .sign(key, hashes.SHA256()))

TLS_PORT = range_port + 50


class TLSHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"tls-ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


tls_server = ThreadingHTTPServer(("127.0.0.1", TLS_PORT), TLSHandler)
tctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
# 用内存证书构造临时 PEM 文件
import tempfile
pem_cert = cert.public_bytes(serialization.Encoding.PEM)
pem_key = key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.TraditionalOpenSSL,
                            serialization.NoEncryption())
cert_file = tempfile.NamedTemporaryFile(delete=False, suffix=".pem")
key_file = tempfile.NamedTemporaryFile(delete=False, suffix=".pem")
cert_file.write(pem_cert); cert_file.close()
key_file.write(pem_key); key_file.close()
tctx.load_cert_chain(cert_file.name, key_file.name)
tls_server.socket = tctx.wrap_socket(tls_server.socket, server_side=True)
tls_server.daemon_threads = True
threading.Thread(target=tls_server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True).start()
time.sleep(0.3)

win = MainWindow()
win.resize(1400, 900)
win.show()
for _ in range(10):
    app.processEvents()

proxy_widget = win.proxy_widget
proxy_widget.host_input.setText("127.0.0.1")
proxy_widget.port_input.setText("18230")
proxy_widget.intercept_cb.setChecked(False)
proxy_widget._toggle_proxy()
pump_until_start = time.time() + 3
while time.time() < pump_until_start and (proxy_widget.proxy_thread is None or not proxy_widget.proxy_thread.isRunning()):
    app.processEvents()
    time.sleep(0.05)
pt = proxy_widget.proxy_thread
check("代理线程启动", pt is not None and pt.isRunning())

PROXY = "http://127.0.0.1:18230"
TARGET = f"http://127.0.0.1:{range_port}/level1"
CTX = ssl._create_unverified_context()


def wait_proxy_ready(timeout=12):
    """等待 mitmproxy 监听端口真正可连（QThread.isRunning 早于实际监听）。"""
    import socket
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", 18230), timeout=1):
                return True
        except OSError:
            app.processEvents()
            time.sleep(0.1)
    return False


def async_send(url, count, timeout=20):
    """并发后台线程发送（每条独立连接）：拦截模式下每个客户端挂起等待放行，
    顺序发送会导致只有第一条能进队列，与真实浏览器并发行为不符。"""
    ok_holder = {"ok": 0}

    def one(i):
        u = f"{url}{'&' if '?' in url else '?'}i={i}"
        try:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": PROXY, "https": PROXY}),
                urllib.request.HTTPSHandler(context=CTX))
            r = opener.open(u, timeout=timeout)
            r.read()
            ok_holder["ok"] += 1
        except Exception:
            pass

    ts = [threading.Thread(target=one, args=(i,), daemon=True) for i in range(count)]
    for th in ts:
        th.start()
    return ts, ok_holder


def pump_until(cond, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        app.processEvents()
        time.sleep(0.03)
        if cond():
            return True
    return cond()


def rows_now():
    return proxy_widget.history_tab.history_table.rowCount()


check("代理端口就绪", wait_proxy_ready())

# ---- 1) HTTP 抓包 + 丢包：100 条 ----
t1, _ = async_send(TARGET + "?bulk=1", 100)
ok1 = pump_until(lambda: rows_now() >= 100, timeout=25)
check("HTTP 抓包 100 条不丢包", ok1, f"历史表 {rows_now()} 行")

# ---- 2) HTTPS 抓包（自签证书，客户端不校验）----
t2, _ = async_send(f"https://127.0.0.1:{TLS_PORT}/tls-check", 2)


def _has_tls_row():
    tb = proxy_widget.history_tab.history_table
    for r in range(tb.rowCount()):
        it = tb.item(r, 3)  # URL 列
        if it and "tls-check" in it.text():
            return True
    return False


ok2 = pump_until(_has_tls_row, timeout=15)
check("HTTPS 抓包", ok2, f"历史表 {rows_now()} 行")

# ---- 3) 拦截 + 单条放行 ----
addon = pt.addon
proxy_widget.intercept_cb.setChecked(True)
proxy_widget.proxy_thread.set_intercept(True)
itab = proxy_widget.intercept_tab
base = rows_now()
t3, _ = async_send(TARGET + "?i=1", 5)
ok3 = pump_until(lambda: itab.intercept_table.rowCount() == 5, timeout=10)
check("拦截队列 5 条", ok3, f"队列 {itab.intercept_table.rowCount()}")

for i in range(5):
    if itab.intercept_table.rowCount() == 0:
        break
    itab.intercept_table.selectRow(0)
    item = itab.intercept_table.item(0, 0)
    itab._on_item_selected(item)
    for _ in range(3):
        app.processEvents()
    itab._forward()
    pump_until(lambda: len(addon.waiting_flows) == 0 or itab.intercept_table.rowCount() < 5 - i, timeout=3)
pump_until(lambda: itab.intercept_table.rowCount() == 0, timeout=4)
check("单条放行后队列清空", itab.intercept_table.rowCount() == 0,
      f"剩余 {itab.intercept_table.rowCount()}")
def _no_pending_intercepts():
    # waiting_flows 存全生命周期条目（含直通记录）：只检查拦截路径（event 非 None）
    # 且未标记 released 的条目
    return all(e[1] is None or getattr(e[2], "released", True)
               for e in addon.waiting_flows.values())


check("放行后无未放行拦截条目", _no_pending_intercepts(),
      f"waiting={len(addon.waiting_flows)}")

# ---- 4) 放行全部 ----
t4, _ = async_send(TARGET + "?i=2", 8)
pump_until(lambda: itab.intercept_table.rowCount() == 8, timeout=10)
n4 = itab.intercept_table.rowCount()
itab._forward_all()
pump_until(lambda: itab.intercept_table.rowCount() == 0, timeout=5)
itab._clean_forwarded_flows()
pump_until(lambda: not addon.waiting_flows, timeout=5)
check("放行全部（队列应有 8）", n4 == 8, f"队列 {n4}")
check("放行全部后队列清空", itab.intercept_table.rowCount() == 0,
      f"剩余 {itab.intercept_table.rowCount()}")
check("放行全部后无未放行拦截条目", _no_pending_intercepts(),
      f"waiting={len(addon.waiting_flows)}")

# ---- 5) 超时自动放行（2s）----
addon_mod.INTERCEPT_TIMEOUT = 2
t5, _ = async_send(TARGET + "?i=3", 3)
pump_until(lambda: itab.intercept_table.rowCount() == 3, timeout=10)
n5 = itab.intercept_table.rowCount()
pump_until(lambda: itab.intercept_table.rowCount() == 0 and not addon.waiting_flows, timeout=6)
check("超时自动放行（队列应有 3）", n5 == 3, f"队列 {n5}")
check("超时后队列清空", itab.intercept_table.rowCount() == 0,
      f"剩余 {itab.intercept_table.rowCount()}")
check("超时后无未放行拦截条目", _no_pending_intercepts(),
      f"waiting={len(addon.waiting_flows)}")
addon_mod.INTERCEPT_TIMEOUT = 30

# ---- 6) 关拦截后新请求直接放行 ----
proxy_widget.intercept_cb.setChecked(False)
proxy_widget.proxy_thread.set_intercept(False)
base6 = rows_now()
t6, _ = async_send(TARGET + "?i=4", 3)
pump_until(lambda: rows_now() >= base6 + 3, timeout=10)
check("关拦截后请求直通（+3 行）", rows_now() >= base6 + 3,
      f"{base6} -> {rows_now()}")

# ---- 7) 停止代理：线程干净退出 ----
proxy_widget._toggle_proxy()
end7 = time.time() + 6
while time.time() < end7 and proxy_widget.proxy_thread is not None:
    app.processEvents()
    time.sleep(0.05)
check("停止代理后线程退出", proxy_widget.proxy_thread is None)

fails = [n for n, ok, _ in RESULTS if not ok]
print(f"\n==== 代理端到端: {len(RESULTS) - len(fails)}/{len(RESULTS)} PASS ====")
if fails:
    print("FAIL 项:", fails)
    sys.exit(1)
