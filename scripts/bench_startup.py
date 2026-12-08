#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""UploadRanger 启动/内存基准：import 分解 → 窗口构建 → show → RSS。

offscreen 运行：
  QT_QPA_PLATFORM=offscreen python3 scripts/bench_startup.py
  QT_QPA_PLATFORM=offscreen python3 scripts/bench_startup.py --runs 7

--runs N：对"窗口构建→show"段跑 N 轮（每轮销毁重建 MainWindow），
打印各轮耗时与中位数；默认 N=1。
"""
import os
try:
    import resource
except ImportError:  # Windows 没有 resource 模块
    resource = None
import subprocess
import sys
import pathlib as _pl
REPO = _pl.Path(__file__).resolve().parent.parent
SCRIPTS = _pl.Path(__file__).resolve().parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(SCRIPTS))
import time

SRC = str(REPO)
sys.path.insert(0, SRC)
os.chdir(SRC)
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("LD_LIBRARY_PATH", "/tmp/qtlibs/usr/lib/x86_64-linux-gnu")

T0 = time.perf_counter()


def mark(label):
    print(f"[{time.perf_counter() - T0:8.3f}s] {label}")


# ---- 阶段 1：第三方/重型 import 分解 ----
mark("python start")
import logging  # noqa: E402

mark("stdlib logging")
import shlex  # noqa: E402

mark("stdlib done")

# 用 importtime 汇总 PySide6 / mitmproxy / 其他大户
import io  # noqa: E402

mark("pre PySide6")
import PySide6  # noqa: E402  # noqa: E402

mark("PySide6 pkg")

from PySide6.QtWidgets import QApplication  # noqa: E402

mark("PySide6.QtWidgets")

app = QApplication.instance() or QApplication([sys.argv[0]])
mark("QApplication created")

# ---- 阶段 2：项目 import（等价于 run_gui 前的全部加载）----
from gui.main_window import MainWindow  # noqa: E402

mark("gui.main_window imported (all project modules)")

win = MainWindow()
mark("MainWindow constructed (all tabs, proxy UI, MCP panel)")

win.show()
app.processEvents()
mark("show + first paint")

rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss if resource else None
if rss_kb is not None:
    print(f"\nRSS peak: {rss_kb / 1024:.0f} MB (Linux ru_maxrss=KB)")
else:
    print("\nRSS peak: N/A (Windows 无 resource 模块)")
print(f"total elapsed: {time.perf_counter() - T0:.3f}s")

# ---- 阶段 3：importtime 报告（独立子进程，输出大户）----
p = subprocess.run(
    [sys.executable, "-X", "importtime", "-c",
     "import sys; sys.path.insert(0,str(REPO));"
     "from gui.main_window import MainWindow"],
    capture_output=True, text=True, env={**os.environ, "PYTHONIOENCODING": "utf-8"},
    timeout=120,
)
rows = []
for line in p.stderr.splitlines():
    if not line.startswith("import time:"):
        continue
    body = line[len("import time:"):].strip()
    parts = body.split("|")
    if len(parts) != 3:
        continue
    try:
        self_us, cum_us, name = int(parts[0]), int(parts[1]), parts[2].strip()
    except ValueError:
        continue
    rows.append((cum_us, name))
rows.sort(reverse=True)
print("\n--- importtime top 15 (cumulative) ---")
seen = set()
shown = 0
for cum, name in rows:
    top = name.split(".")[0]
    if top in seen:
        continue
    seen.add(top)
    print(f"{cum / 1000:9.1f} ms  {name}")
    shown += 1
    if shown >= 15:
        break


# ---- 可选：--runs N 多轮窗口构建 + 中位数（【审计 M2】README 承诺落地）----
if "--runs" in sys.argv:
    import statistics as _st
    try:
        _n = int(sys.argv[sys.argv.index("--runs") + 1])
    except (IndexError, ValueError):
        _n = 1
    _n = max(1, _n)
    _times = []
    for _i in range(_n):
        _t0 = time.perf_counter()
        from gui.main_window import MainWindow as _MW
        _w = _MW()
        _w.show()
        app.processEvents()
        _times.append(time.perf_counter() - _t0)
        _w.close()
        _w.deleteLater()
        app.processEvents()
        app.sendPostedEvents(None, __import__("PySide6.QtCore", fromlist=["QEvent"]).QEvent.DeferredDelete)
        import gc as _gc2
        _gc2.collect()
        mark(f"--runs 轮次 {_i + 1}/{_n}: {_times[-1] * 1000:.0f}ms")
    print(f"窗口构建+show 中位数（{_n} 轮）: {_st.median(_times) * 1000:.0f}ms")
