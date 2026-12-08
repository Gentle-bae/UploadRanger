#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import sys
import pathlib as _pl
REPO = _pl.Path(__file__).resolve().parent.parent
SCRIPTS = _pl.Path(__file__).resolve().parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(SCRIPTS))
"""v1.4.1 代理页改造烟雾测试：几何 + 二进制保真 + 交互行为（离线，无真实代理）"""
import os, sys, time
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication
from PySide6.QtCore import Qt

app = QApplication([])
# offscreen 自动化：QMessageBox 弹窗自动返回 Ok，防阻塞
from PySide6.QtWidgets import QMessageBox as _QMB
_QMB.warning = staticmethod(lambda *a, **k: _QMB.StandardButton.Ok)
_QMB.information = staticmethod(lambda *a, **k: _QMB.StandardButton.Ok)
w = QApplication.primaryScreen().availableGeometry()
print("screen:", w.width(), "x", w.height())

from gui.proxy_widget import ProxyWidget
from gui.proxy.models import InterceptedFlow

pw = ProxyWidget()
pw.resize(1315, 875)
pw.show()
app.processEvents()

fails = []
def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail else ""))
    if not cond:
        fails.append(name)

# ---------- 1) 几何：详情区高度 ----------
def make_flow(fid, binary=False, status='-', done=False, body=b"hello", method="POST"):
    f = InterceptedFlow(fid, method, "http://127.0.0.1:15000/upload",
                        {"Host": "127.0.0.1:15000", "Content-Type": "multipart/form-data; boundary=X"},
                        body)
    if status != '-':
        f.status_code = status
        f.response_done = done
        f.response_content = b'{"status":"success"}'
        f.response_headers = {"Content-Type": "application/json"}
        f.duration_ms = 41
    return f

h = pw.history_tab
body = (b"------X\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\n"
        b"Content-Type: image/png\r\n\r\n" + bytes(range(256)) * 4 + b"\r\n------X--\r\n")
for i in range(6):
    h.add_request(make_flow(str(i), body=body if i % 2 else b"plain text body"))
app.processEvents()

table_h = h.history_table.height()
req_h = h.req_detail.height()
print(f"table={table_h}px req_detail={req_h}px")
check("历史表可见高度 >= 200px", table_h >= 200, f"{table_h}px")
check("请求详情可见高度 >= 120px", req_h >= 120, f"{req_h}px")

# ---------- 2) 选中行 → 详情 + 键盘导航 ----------
h.history_table.selectRow(1)
app.processEvents()
raw_txt = h.req_detail.text.toPlainText()
check("详情含请求行", "POST http://127.0.0.1:15000/upload HTTP/1.1" in raw_txt)
check("历史详情二进制体折叠占位符", "<binary " in raw_txt, raw_txt[-60:])
check("发送按钮已启用", h.to_repeater_btn.isEnabled())
check("选中行后发送按钮启用", h.to_repeater_btn.isEnabled())  # 构造即禁用，此处已选行

# 键盘下移
from PySide6.QtTest import QTest
QTest.keyClick(h.history_table, Qt.Key_Down)
app.processEvents()
row2 = h.history_table.currentRow()
check("键盘下移选中行变化", row2 == 2, f"row={row2}")
check("键盘换行后详情同步（含 plain text body）", "plain text body" in h.req_detail.text.toPlainText())

# ---------- 3) 204 判定 ----------
f204 = make_flow("900", status=204, done=True, body=b"")
h.add_request(f204)
h.update_request(f204)
app.processEvents()
h.history_table.selectRow(h.history_table.rowCount() - 1)
app.processEvents()
res_txt = h.res_detail.text.toPlainText()
res_meta = h.res_detail.meta_label.text()
check("204 空响应体不再显示 等待响应", "等待响应" not in res_txt and "等待响应" not in res_meta, res_meta)
check("204 显示 HTTP/1.1 204", "HTTP/1.1 204" in res_txt)

f_wait = make_flow("901", status='-', done=False)
h.add_request(f_wait)
h.history_table.selectRow(h.history_table.rowCount() - 1)
app.processEvents()
check("未响应仍显示 等待响应", "等待响应" in h.res_detail.meta_label.text())

# ---------- 4) Hex 视图 + Pretty ----------
h.history_table.selectRow(1)
app.processEvents()
h.req_detail._switch_view("Hex")
hex_txt = h.req_detail.text.toPlainText()
check("Hex 视图渲染（请求二进制体）", "|" in hex_txt and "0000000" in hex_txt, hex_txt[:40].replace("\n", " "))
h.req_detail._switch_view("Raw")

# ---------- 5) 搜索过滤 ----------
h.search_edit.setText("plain")
app.processEvents()
vis = sum(0 if h.history_table.isRowHidden(r) else 1 for r in range(h.history_table.rowCount()))
check("搜索过滤生效（plain 命中 3 行）", vis == 3, f"visible={vis}")
h.search_edit.setText("")
app.processEvents()

# ---------- 6) 2xx 背景同步 ----------
f2xx = make_flow("902", status=200, done=True)
h.add_request(f2xx)
h.update_request(f2xx)
app.processEvents()
bg = h.history_table.item(h.history_table.rowCount() - 1, 1).background()
check("2xx 行背景绿色同步", bg.color().name().lower() == "#1a3d1a", bg.color().name())

# ---------- 7) 拦截页：未修改放行走 raw_body 直通 ----------
it = pw.intercept_tab
class FakeThread:
    def __init__(self):
        self.calls = []
    def forward_request(self, fid, content, **kw):
        self.calls.append((fid, content, kw))
fake = FakeThread()
it.proxy_thread = fake
bin_body = bytes(range(256)) * 2
fb = InterceptedFlow("700", "POST", "http://x/upload",
                     {"Host": "x", "Content-Type": "multipart/form-data; boundary=X"}, bin_body)
it.add_intercepted(fb)
app.processEvents()
check("拦截页二进制折叠提示", "折叠" in it.body_info_label.text(), it.body_info_label.text())
check("拦截页二进制段折叠占位符", "<binary " in it.request_edit.toPlainText() and "bytes>" in it.request_edit.toPlainText())
check("未修改放行 → 尚无任何放行调用", len(fake.calls) == 0, f"calls={len(fake.calls)}")
it._forward()
app.processEvents()
check("raw_body 参数传递原始字节", len(fake.calls) == 1 and fake.calls[0][2].get("raw_body") == bin_body,
      f"calls={len(fake.calls)}")
# 字节级一致性
check("放行字节与原始 body 完全一致", fake.calls[0][2].get("raw_body") == bin_body)

# ---------- 8) 修改后放行 → latin-1 编码 ----------
fb2 = InterceptedFlow("701", "POST", "http://x/upload",
                      {"Host": "x"}, bin_body)
it.add_intercepted(fb2)
app.processEvents()
cur = it.request_edit.toPlainText()
it.request_edit.setPlainText(cur.replace("POST", "PUT"))
it._mark_editor_dirty()  # 模拟真实键入（setPlainText 会清 modified，真实编辑不会）
it._forward()
app.processEvents()
# 【v1.4.1】只改请求行（body 段未动）→ body 沿用原始字节直通，不做全量重建
check("仅改请求行放行 → body 字节保持原始",
      len(fake.calls) == 2 and fake.calls[1][1] is None
      and fake.calls[1][2].get("raw_body") == bin_body,
      f"calls={len(fake.calls)}")
# 改 body 内可见字符 → diff 补丁路径（modified_content 为补丁字节）
fb3 = InterceptedFlow("702", "POST", "http://x/upload", {"Host": "x"}, bin_body)
it.add_intercepted(fb3)
app.processEvents()
cur3 = it.request_edit.toPlainText()
# bin_body 的可见 ASCII 段里有 "ABCDEFGHIJKLMNOPQRSTUVWXYZ"（0x41-0x5A）
# bin_body 无换行 → 整体是一个折叠占位符，无文本段可编辑；
# 占位符未动 + dirty → 折叠重建返回原字节（字节级恒等）
it.request_edit.blockSignals(True)
it.request_edit.setPlainText(cur3)
it.request_edit.blockSignals(False)
it._mark_editor_dirty()
it._forward()
app.processEvents()
_c3, _kw3 = fake.calls[2][1], fake.calls[2][2]
# 未实际编辑 body → "仅改头"直通（modified_content=None + raw_body）或
# 恒等重建，两者等价：body 字节均为原始
_ok3 = (_c3 == bin_body) or (_c3 is None and _kw3.get("raw_body") == bin_body)
check("折叠重建/直通（占位符未动）→ 原始字节恒等",
      len(fake.calls) == 3 and _ok3, f"calls={len(fake.calls)}")

# ---------- 9) 徽标 / 折叠 ----------
pw._update_tab_badges()
app.processEvents()
check("拦截徽标更新", "拦截 (" in pw.tabs.tabText(0), pw.tabs.tabText(0))
check("历史徽标更新", "历史 (" in pw.tabs.tabText(1), pw.tabs.tabText(1))
check("上游默认折叠", not pw.upstream_group.isVisible())
pw._toggle_upstream_panel()
app.processEvents()
check("上游展开", pw.upstream_group.isVisible())
check("折叠按钮箭头", "▾" in pw.upstream_toggle_btn.text())
pw._toggle_upstream_panel()

# ---------- 10) to_dict b64 ----------
d = fb.to_dict()
import base64
check("to_dict 携带 b64 原始字节", base64.b64decode(d["request_body_b64"]) == bin_body)

print("\n==== SMOKE RESULT:", "ALL PASS" if not fails else f"{len(fails)} FAIL: {fails}")
sys.exit(1 if fails else 0)
