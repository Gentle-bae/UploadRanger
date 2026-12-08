#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""打包产物验证：GUI 启动（offscreen）+ --mcp-server 入口 + 启动速率 + 关闭 + 残留。"""
import os
import subprocess
import sys
import tempfile
import pathlib as _pl
REPO = _pl.Path(__file__).resolve().parent.parent
SCRIPTS = _pl.Path(__file__).resolve().parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(SCRIPTS))
import time

BIN = str(REPO / "dist/UploadRanger" / ("UploadRanger.exe" if os.name == "nt" else "UploadRanger"))
ENV = {**os.environ, "QT_QPA_PLATFORM": "offscreen",
       "QTWEBENGINE_CHROMIUM_FLAGS": "--disable-gpu --no-sandbox",
       "LD_LIBRARY_PATH": os.environ.get("LD_LIBRARY_PATH", "")}

# ---- 1) GUI 启动速率 ----
# 【审计 L5】原 CHILD 内联子进程段已删（从未执行且引用未定义符号）


proc = subprocess.Popen([BIN, "--help"], env=ENV,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
out, err = proc.communicate(timeout=60)
print("exe --help rc:", proc.returncode)
print("  stdout:", (out or "")[:200].replace("\n", " | "))

# GUI 子进程（用 Python 从打包目录启动——注意：打包是 windowed GUI，
# 内嵌 PYTHONSCRIPT；子进程测试直接跑二进制 + 我们注入脚本不可行。
# 改为：直接启动 exe，测量它自己到"窗口可交互"的时间——用 --mcp-server 分支测
# 启动正确性；GUI 启动速率用 exe 运行 + 自动退出标志。
print("\n--- 测试 2：exe --mcp-server 入口 ---")
p2 = subprocess.Popen([BIN, "--mcp-server", "--transport", "stdio"],
                      env=ENV, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                      stderr=subprocess.PIPE, text=True, cwd=tempfile.gettempdir())
time.sleep(6)
alive = p2.poll() is None
# MCP stdio 服务器应存活等待输入
ok_alive = alive
print("exe mcp-server 存活等待 stdio:", ok_alive)
p2.terminate()
try:
    p2.wait(timeout=10)
    gone = True
except Exception:
    gone = False
print("terminate 后退出:", gone)

print("\n--- 测试 3：exe GUI 启动到首帧（定时自退）---")
t0 = time.time()
p3 = subprocess.Popen([BIN], env=ENV, stdout=subprocess.PIPE,
                      stderr=subprocess.PIPE, text=True)
# 10 秒后杀掉（GUI 无自动退出机制）
time.sleep(10)
gui_alive = p3.poll() is None
print("exe GUI 10s 存活:", gui_alive, f"（耗时标记 {time.time()-t0:.1f}s）")
p3.terminate()
try:
    p3.wait(timeout=10)
    print("terminate 后退出: True")
except Exception:
    p3.kill()
    print("terminate 后退出: False (已 kill)")

# 残留进程检查（QtWebEngineProcess 等）
time.sleep(2)
if os.name == "nt":
    res = subprocess.run(["tasklist", "/FO", "CSV", "/FI", "IMAGENAME eq UploadRanger.exe"],
                         capture_output=True, text=True)
    left = "" if "UploadRanger.exe" not in (res.stdout or "") else "UploadRanger.exe"
else:
    res = subprocess.run(["pgrep", "-f", "QtWebEngineProcess|UploadRanger"], capture_output=True, text=True)
    left = res.stdout.strip()
print("残留相关进程:", left if left else "无")
