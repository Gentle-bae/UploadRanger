#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import sys
import pathlib as _pl
REPO = _pl.Path(__file__).resolve().parent.parent
SCRIPTS = _pl.Path(__file__).resolve().parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(SCRIPTS))
"""v1.4.1 代理页压测：
S1 大 multipart 二进制保真（拦截→GUI 未修改放行→服务端字节级比对）
S2 204/HEAD 空响应体不误报
S3 1000 条大响应历史灌入（耗时/内存/UI 行数）
S4 5000 条淘汰正确性
S5 修改后放行（latin-1 编辑）服务端收到的是编辑后字节
"""
import hashlib, json, os, sys, threading, time, gzip
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BIG = bytes(range(256)) * 2048          # 512KB，含全部 0-255 字节值
BOUNDARY = "XUploadRangerStress"
fails = []
def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)
    if not cond:
        fails.append(name)

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _echo_meta(self, body: bytes):
        resp = json.dumps({"len": len(body),
                           "sha256": hashlib.sha256(body).hexdigest()}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        self._echo_meta(self.rfile.read(n))
    def do_GET(self):
        if self.path.startswith("/nocontent"):
            self.send_response(204); self.end_headers()
        elif self.path.startswith("/big"):
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(BIG)))
            self.end_headers(); self.wfile.write(BIG)
        else:
            self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(BIG)))
        self.end_headers()

srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
srv_port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

from PySide6.QtWidgets import QApplication
from PySide6.QtCore import QEventLoop, QTimer
app = QApplication([])
# offscreen 自动化：QMessageBox 弹窗自动返回 Ok，防阻塞
from PySide6.QtWidgets import QMessageBox as _QMB
_QMB.warning = staticmethod(lambda *a, **k: _QMB.StandardButton.Ok)
_QMB.information = staticmethod(lambda *a, **k: _QMB.StandardButton.Ok)

from gui.proxy_widget import ProxyWidget
pw = ProxyWidget(); pw.resize(1315, 875); pw.show()
h, it = pw.history_tab, pw.intercept_tab

def pump(ms):
    loop = QEventLoop(); QTimer.singleShot(ms, loop.quit); loop.exec()

pw.host_input.setText("127.0.0.1")
pw.port_input.setText("18401")
pw._toggle_proxy()
deadline = time.time() + 15
while time.time() < deadline and (pw.proxy_thread is None or not pw.proxy_thread.isRunning()):
    pump(100)
pump(1200)
thread_ = pw.proxy_thread
proxy_port = thread_.port
print("proxy port:", proxy_port)
assert thread_.isRunning() and proxy_port == 18401

import httpx
def via_proxy(method, path, content=b"", headers=None):
    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=30) as c:
        return c.request(method, f"http://127.0.0.1:{srv_port}{path}",
                         content=content, headers=headers or {})

# ============ S1 大 multipart 拦截→未修改放行→字节级保真 ============
pw.intercept_cb.setChecked(True)   # 开拦截
pump(100)

def multipart(body: bytes) -> bytes:
    return (f"--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; "
            f"filename=\"stress.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            ).encode() + body + f"\r\n--{BOUNDARY}--\r\n".encode()

payload = multipart(BIG)
send_headers = {"Content-Type": f"multipart/form-data; boundary={BOUNDARY}"}

# 拦截发送（阻塞等待拦截队列出现）
res_box = {}
def do_post():
    try:
        r = via_proxy("POST", "/upload", payload, send_headers)
        res_box["r"] = r
    except Exception as e:
        res_box["err"] = e
t = threading.Thread(target=do_post, daemon=True); t.start()
deadline = time.time() + 20
while time.time() < deadline and not it.intercepted_list:
    pump(100)
check("S1 拦截队列捕获大 multipart", len(it.intercepted_list) == 1,
      f"queue={len(it.intercepted_list)}")
flow = (it.intercepted_list[0] if it.intercepted_list else None)
check("S1 请求体原始字节保存", flow.content == payload, f"{len(flow.content)} vs {len(payload)}")
it._forward()   # GUI 未修改放行（raw_body 直通）
t.join(timeout=30)
r = res_box.get("r")
check("S1 放行后收到响应", r is not None, str(res_box.get("err", "")))
if r is not None:
    meta = r.json()
    check("S1 服务端收到字节 == 原始字节（len）", meta["len"] == len(payload),
          f"server={meta['len']} expect={len(payload)}")
    check("S1 服务端收到字节 == 原始字节（sha256）",
          meta["sha256"] == hashlib.sha256(payload).hexdigest())
    check("S1 历史行状态码 200", flow.status_code == 200, str(flow.status_code))

# ============ S1b/S1c 编辑二进制 body 中的 ASCII（multipart 内改 filename） ============
def s1_case(case, old_name, new_name):
    res_box.clear()
    def do_post():
        try:
            res_box["r"] = via_proxy("POST", "/upload", payload, send_headers)
        except Exception as e:
            res_box["err"] = e
    t = threading.Thread(target=do_post, daemon=True); t.start()
    deadline = time.time() + 20
    while time.time() < deadline and not it.intercepted_list:
        pump(100)
    flow2 = (it.intercepted_list[0] if it.intercepted_list else None)
    it._on_item_selected(it.intercept_table.item(0, 0))
    cur = it.request_edit.toPlainText()
    new_text = cur.replace(old_name, new_name)
    it.request_edit.blockSignals(True)
    it.request_edit.setPlainText(new_text)
    it.request_edit.blockSignals(False)
    it._mark_editor_dirty()   # 真实键入等价
    it._forward()
    t.join(timeout=30)
    r2 = res_box.get("r")
    if r2 is None:
        check(f"{case} 收到响应", False, str(res_box.get("err", "")))
        return
    meta2 = r2.json()
    edited = payload.replace(old_name.encode(), new_name.encode())
    check(f"{case} 字节级保真（sha256）",
          meta2["sha256"] == hashlib.sha256(edited).hexdigest(),
          f"server={meta2['sha256'][:12]} expect={hashlib.sha256(edited).hexdigest()[:12]} len={meta2['len']} expect={len(edited)}")

s1_case("S1b 变长改名(stress.bin->evil.bin)", "stress.bin", "evil.bin")
s1_case("S1c 等长改名(stress.bin->stress2.bin)", "stress.bin", "stress2.bin")

pw.intercept_cb.setChecked(False)
pump(100)

# ============ S2 204 / HEAD 不误报"等待响应" ============
via_proxy("GET", "/nocontent")
pump(600)
via_proxy("HEAD", "/big")
pump(600)
last = h.history[-1]
check("S2 204 响应到达标志", any(f.response_done and f.status_code == 204 for f in h.history),
      f"codes={[f.status_code for f in h.history[-3:]]}")
# 选中 204 行查详情
for row in range(h.history_table.rowCount()):
    if h.history_table.item(row, 4) and h.history_table.item(row, 4).text() == "204":
        h.history_table.selectRow(row); break
pump(50)
check("S2 204 详情不显示等待响应",
      "等待响应" not in h.res_detail.meta_label.text() + h.res_detail.text.toPlainText())
for row in range(h.history_table.rowCount()):
    if h.history_table.item(row, 4) and h.history_table.item(row, 4).text() == "200" \
            and h.history_table.item(row, 2) and h.history_table.item(row, 2).text() == "HEAD":
        h.history_table.selectRow(row); break
pump(50)
check("S2 HEAD 详情不显示等待响应",
      "等待响应" not in h.res_detail.meta_label.text() + h.res_detail.text.toPlainText())

# ============ S3 1000 条大响应灌入 ============
import gc
gc.collect()
try:
    import psutil
    rss0 = psutil.Process().memory_info().rss / 1024 / 1024
except ImportError:
    rss0 = None
t0 = time.time()
for i in range(1000):
    via_proxy("GET", "/big")   # 每条 512KB 响应
elapsed = time.time() - t0
pump(800)
rows = h.history_table.rowCount()
try:
    import psutil
    rss1 = psutil.Process().memory_info().rss / 1024 / 1024
    mem = f"{rss1 - rss0:.0f}MB (RSS {rss0:.0f}->{rss1:.0f})"
except ImportError:
    mem = "psutil 不可用"
print(f"S3 灌入 1000 条 x512KB 响应: {elapsed:.1f}s ({1000/elapsed:.0f} req/s), 表行数={rows}, 内存增量={mem}")
print(f"S3 计数: _history_bytes={getattr(h, '_history_bytes', -1)/1024/1024:.1f}MB "
      f"list={len(h.history)} approx_list_bytes={sum(len(x.content or b'') + len(x.response_content or b'') for x in h.history)/1024/1024:.1f}MB")
check("S3 1000 条全部入表", rows >= 1000, f"rows={rows}")
check("S3 灌入速度 >= 30 req/s", elapsed < 1000/30, f"{elapsed:.1f}s")
# UI 响应性能：过滤一次
t1 = time.time()
h.search_edit.blockSignals(True); h.search_edit.setText("big")
h._on_search_changed("big")
h.search_edit.blockSignals(True); h.search_edit.setText("")
h._on_search_changed("")
h.search_edit.blockSignals(False)
print(f"S3 全量过滤 1000 行耗时 {time.time()-t1:.2f}s")
check("S3 过滤耗时 < 3s", time.time() - t1 < 3)

# ============ S4 5000 条淘汰 ============
from gui.proxy.models import InterceptedFlow
h2 = pw.history_tab
first_id = h2.history[0].id if h2.history else None
# 直接灌假数据到上限以上
for i in range(5000):
    f = InterceptedFlow(f"gen{i}", "GET", f"http://gen/{i}", {"Host": "gen"}, b"x")
    h2.add_request(f)
check("S4 上限 5000 行", h2.history_table.rowCount() == 5000, str(h2.history_table.rowCount()))
# 灌入前已有 1004 条真实流量，灌 5000 条后最初记录必被淘汰；最新记录保留
check("S4 最旧记录被淘汰/最新保留",
      h2.history[0].id != first_id and h2.history[-1].id == "gen4999",
      f"first={h2.history[0].id} last={h2.history[-1].id}")

# ============ S5 详情在 5000 行下的选中延迟 ============
h2.history_table.selectRow(4999)
pump(50)
dt0 = time.time()
for r in range(4980, 5000):
    h2.history_table.selectRow(r)
    app.processEvents()
dt = time.time() - dt0
print(f"S5 连续切换 20 行详情耗时 {dt:.2f}s")
check("S5 详情切换流畅 (<2s/20 行)", dt < 2)

pw._toggle_proxy()   # GUI 路径停止
pump(1200)
srv.shutdown()
print("\n==== STRESS RESULT:", "ALL PASS" if not fails else f"{len(fails)} FAIL: {fails}")
sys.exit(1 if fails else 0)
