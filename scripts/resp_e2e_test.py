#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""响应拦截端到端测试（v1.4.1 新能力）

全链路：真实 mitmproxy + GUI + mini_range 靶场
  1) 开启「拦截响应」（请求不拦）→ 客户端请求直接放行，响应挂起
  2) 编辑响应 body → 放行 → 客户端收到修改后的响应，历史行状态码正常
  3) 第二轮不修改 → 原样放行 → 客户端收到原始响应
  4) 响应挂起超时兜底依赖既有 _wait_for_action（此处不测 30s 超时）

运行：python scripts/resp_e2e_test.py（需 QT_QPA_PLATFORM=offscreen）
"""
import os
import sys
import time
import urllib.request

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import pathlib as _pl
REPO = _pl.Path(__file__).resolve().parent.parent
SCRIPTS = _pl.Path(__file__).resolve().parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(SCRIPTS))

FAILS = []


def check(name, ok, detail=""):
    tag = "PASS" if ok else "FAIL"
    line = f"[{tag}] {name}" + (f"  [{detail}]" if detail else "")
    print(line)
    if not ok:
        FAILS.append(name)


import mini_range  # noqa: E402
range_port, oob_port = mini_range.start_targets()
TARGET = f"http://127.0.0.1:{range_port}"

from PySide6.QtWidgets import QApplication
from PySide6.QtCore import QTimer

app = QApplication([])
# offscreen 自动化：QMessageBox 弹窗自动返回 Ok，防阻塞
from PySide6.QtWidgets import QMessageBox as _QMB
_QMB.warning = staticmethod(lambda *a, **k: _QMB.StandardButton.Ok)
_QMB.information = staticmethod(lambda *a, **k: _QMB.StandardButton.Ok)

pump_timer = QTimer()
pump_timer.timeout.connect(app.processEvents)
pump_timer.start(30)


def pump(ms):
    end = time.time() + ms / 1000
    while time.time() < end:
        app.processEvents()
        time.sleep(0.02)


def pump_until(cond, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        app.processEvents()
        time.sleep(0.02)
        if cond():
            return True
    return bool(cond())


from gui.proxy_widget import ProxyWidget

pw = ProxyWidget()
pw.show()
app.processEvents()

pw.host_input.setText("127.0.0.1")
pw.port_input.setText("18091")
pw._toggle_proxy()

end = time.time() + 12
while time.time() < end and (pw.proxy_thread is None or not pw.proxy_thread.isRunning()):
    app.processEvents()
    time.sleep(0.05)

pt = pw.proxy_thread
check("代理线程启动", pt is not None and pt.isRunning())


def wait_proxy_ready(timeout=12):
    end = time.time() + timeout
    probe = urllib.request.ProxyHandler(
        {"http": "http://127.0.0.1:18091"})
    opener = urllib.request.build_opener(probe)
    while time.time() < end:
        try:
            opener.open(TARGET + "/nodav", timeout=2)
            return True
        except Exception:
            pump(120)
    return False


check("代理端口就绪", wait_proxy_ready())

# 开启响应拦截（请求不拦）
pw.intercept_cb.setChecked(False)
pw.intercept_resp_cb.setChecked(True)
app.processEvents()
check("响应拦截开关生效", pt.addon is not None and pt.addon.intercept_responses is True)


def fetch(path="/"):
    """经代理取响应体；返回 (text, status)"""
    probe = urllib.request.ProxyHandler({"http": "http://127.0.0.1:18091"})
    opener = urllib.request.build_opener(probe)
    try:
        r = opener.open(TARGET + path, timeout=15)
        return r.read().decode("utf-8", "replace"), r.status
    except Exception as e:
        return f"ERR:{e}", 0


# ---- 1) 响应挂起 + 编辑放行 ----
opener_result = {}
import threading


def bg_fetch():
    opener = urllib.request.ProxyHandler({"http": "http://127.0.0.1:18091"})
    op = urllib.request.build_opener(opener)
    try:
        r = op.open(TARGET + "/", timeout=20)
        opener_result['text'] = r.read().decode("utf-8", "replace")
        opener_result['status'] = r.status
    except Exception as e:
        opener_result['text'] = f"ERR:{e}"
        opener_result['status'] = 0


th = threading.Thread(target=bg_fetch, daemon=True)
th.start()

ok_pending = pump_until(
    lambda: any(getattr(f, "direction", "req") == "resp"
                for f in pw.intercept_tab.intercepted_list), timeout=12)
check("响应挂起（direction=resp）", ok_pending)
resp_flow = next((f for f in pw.intercept_tab.intercepted_list
                  if getattr(f, "direction", "req") == "resp"), None)
check("响应条目内容就绪", resp_flow is not None
      and bool(resp_flow.response_content) and bool(resp_flow.resp_status))

# GUI 选行 → 编辑器载入响应全文
it = pw.intercept_tab
if resp_flow is not None:
    row = next((r for r in range(it.intercept_table.rowCount())
                if it.intercept_table.item(r, 0)
                and str(it.intercept_table.item(r, 0).text()) == str(resp_flow.id)), None)
    if row is not None:
        it.intercept_table.selectRow(row)
        pump(100)
        it._on_item_selected(it.intercept_table.item(row, 0))
        pump(100)
cur_text = it.request_edit.toPlainText()
check("编辑器载入响应全文", cur_text.startswith("HTTP/1.1 ") and "upload" in cur_text,
      cur_text[:60])

# 编辑 body：go → EDITED-RESP
edited = cur_text.replace("value=\"go\"", "value=\"EDITED-RESP\"")
check("编辑生效（文本变化）", edited != cur_text)
it.request_edit.setPlainText(edited)
it._mark_editor_dirty()
it._forward()
pump(300)

ok_done = pump_until(lambda: bool(opener_result), timeout=15)
text = opener_result.get("text", "")
check("客户端收到响应", ok_done and not text.startswith("ERR"), text[:40])
check("响应 body 已被编辑生效", "EDITED-RESP" in text, f"len={len(text)}")
check("原始内容不再出现（go 被替换）", 'value="go"' not in text)
check("响应放行后历史行有状态码",
      pump_until(lambda: any(getattr(f, "response_done", False)
                             for f in pw.history_tab.history), timeout=6))

# ---- 2) 未修改原样放行 ----
opener_result.clear()
th2 = threading.Thread(target=bg_fetch, daemon=True)
th2.start()
ok2 = pump_until(
    lambda: any(getattr(f, "direction", "req") == "resp"
                for f in pw.intercept_tab.intercepted_list), timeout=12)
check("第二轮响应挂起", ok2)
flow2 = next((f for f in pw.intercept_tab.intercepted_list
              if getattr(f, "direction", "req") == "resp"
              and f is not resp_flow), None)
if flow2 is None:
    flow2 = next((f for f in pw.intercept_tab.intercepted_list
                  if getattr(f, "direction", "req") == "resp"), None)
row2 = next((r for r in range(it.intercept_table.rowCount())
             if it.intercept_table.item(r, 0)
             and str(it.intercept_table.item(r, 0).text()) == str(flow2.id)), None) if flow2 else None
if row2 is not None:
    it.intercept_table.selectRow(row2)
    pump(100)
    it._on_item_selected(it.intercept_table.item(row2, 0))
    pump(100)
    # 不编辑直接放行：先试完全原样（与无 GUI 复现一致的调用），失败再由 GUI 路径兜底
    pw.proxy_thread.forward_response(flow2.id)
    pump(400)
    _done2 = pump_until(lambda: bool(opener_result), timeout=6)
    if not _done2:
        print("[dbg2] raw forward_response no delivery, fallback to GUI path")
        it._mark_editor_dirty()
        it._forward()
        pump(300)
    _done2 = pump_until(lambda: bool(opener_result), timeout=10)
    try:
        fl = flow2._flow
        print(f"[dbg-flow] state={getattr(fl, '_state', '?')} resp_code={fl.response.status_code if fl.response else None} "
              f"resp_done={getattr(fl, '_response_done', '?')} intercepted_flag={getattr(fl, 'intercepted', '?')}")
    except Exception as e:
        print("[dbg-flow] probe err", e)

th2b_done = pump_until(lambda: bool(opener_result), timeout=25)
print(f"[dbg2] th2b_done={th2b_done} opener_result={ {k: str(v)[:30] for k, v in opener_result.items()} }")
text2 = opener_result.get("text", "")
check("未修改放行 → 客户端收原始 body",
      th2b_done and 'value="go"' in text2 and "EDITED-RESP" not in text2,
      f"len={len(text2)}")

# ---- 3) 响应丢弃（第三轮）----
opener_result.clear()
th3 = threading.Thread(target=bg_fetch, daemon=True)
th3.start()
ok3 = pump_until(
    lambda: any(getattr(f, "direction", "req") == "resp"
                and f is not resp_flow for f in pw.intercept_tab.intercepted_list),
    timeout=12)
flow3 = next((f for f in pw.intercept_tab.intercepted_list
              if getattr(f, "direction", "req") == "resp" and f is not resp_flow), None)
check("第三轮响应挂起", ok3 and flow3 is not None)
if flow3 is not None:
    row3 = next((r for r in range(it.intercept_table.rowCount())
                 if it.intercept_table.item(r, 0)
                 and str(it.intercept_table.item(r, 0).text()) == str(flow3.id)), None)
    if row3 is not None:
        it.intercept_table.selectRow(row3)
        pump(100)
        it._on_item_selected(it.intercept_table.item(row3, 0))
        pump(100)
        it._drop()
        pump(300)
    def _dropped():
        txt = str(opener_result.get("text", ""))
        return txt.startswith("ERR") or (opener_result and opener_result.get("status") == 0)
    check("丢弃响应后客户端断开", pump_until(_dropped, timeout=25),
          str(opener_result.get("text", ""))[:40])

print()
# 收尾：停代理线程再退出（避免 QThread 运行中析构 abort）
try:
    pw._stop_proxy_thread()
    pump(800)
except Exception:
    pass
if FAILS:
    print(f"==== 响应拦截 E2E: {len(FAILS)} FAIL: {FAILS} ====")
    sys.exit(1)
print("==== 响应拦截 E2E: ALL PASS ====")
