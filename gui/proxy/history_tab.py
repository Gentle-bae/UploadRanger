#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ProxyHistoryTab - 流量历史面板

v1.4.1 代理页改造：
- 主分割器重构：上=历史表，下=请求|响应横向详情（此前详情区仅 63px 高，几乎不可读）
- 详情查看器：Raw / Pretty(JSON) / Hex 三视图 + 复制原始包；请求/响应均为字节级数据
- 表格 8 列：ID/时间/方法/URL/状态码/长度/耗时/拦截（耗时与长度来自 addon 实测）
- 常驻搜索行 + 既有规则过滤系统叠加生效
- 键盘上下选行详情同步（itemSelectionChanged）
- 204/HEAD 空响应体不再误报"等待响应"（response_done 标志）
- 响应到达后整行 2xx 背景同步更新
- 右键菜单：复制原始请求/响应、保存到文件（此前只能复制表格行文字）
"""

import base64
import os

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QTextEdit, QLineEdit,
    QPushButton, QComboBox, QLabel, QTableWidget, QTableWidgetItem,
    QHeaderView, QSplitter, QGroupBox, QCheckBox, QPlainTextEdit,
    QMenu, QDialog, QDialogButtonBox, QTextEdit as QDialogTextEdit,
    QApplication, QFileDialog, QMessageBox
)
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QFont

from gui.themes.dark_theme import COLORS
from gui.syntax_highlighter import HTTPHighlighter
from gui.encoding_utils import (detect_text_encoding, strict_detect_encoding,
                      is_binary_content, fold_binary_lines)
from core.config_manager import ConfigManager
from .models import InterceptedFlow
from .proxy_thread import ProxyThread

# 历史列表容量上限：超限淘汰最旧行，防止记录（含响应体 bytes）无限累积
MAX_HISTORY = 5000
# 【v1.4.1】全局 body 存储字节上限：单条 2MB × 5000 条的理论峰值 10GB 不可接受，
# 超限时按"最老优先"淘汰整条记录（含请求/响应体），把常驻内存控制在 ~512MB。
MAX_TOTAL_BODY_BYTES = 512 * 1024 * 1024


def _human_size(n) -> str:
    """字节数人性化显示"""
    try:
        n = int(n)
    except (TypeError, ValueError):
        return "-"
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / 1024 / 1024:.2f} MB"


def _hexdump(data: bytes, limit: int = 64 * 1024) -> str:
    """简易 hexdump：偏移 + 16 字节十六进制 + ASCII 列"""
    out = []
    data = data[:limit]
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        pad = " ".join(["  "] * (16 - len(chunk)))
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append(f"{off:08x}  {hexpart}{pad}  |{asc}|")
    if len(data) > limit:
        out.append(f"...（仅显示前 {limit // 1024}KB，总 {len(data)} 字节）")
    return "\n".join(out)


class MessageDetailView(QWidget):
    """【v1.4.1】消息详情查看器：Raw / Pretty / Hex 三视图 + 复制原始包

    比复用 ResponseViewerWidget 轻量（无 WebEngine 依赖，代理页逐条切换开销低）；
    Raw/Pretty/Hex 覆盖代理排查的主需求，"复制原始"按钮复制字节级原文。
    """

    def __init__(self, title: str, is_request: bool = True, parent=None):
        super().__init__(parent)
        self._raw_bytes = b""
        self._headers_text = ""
        self._status_line = ""
        self._is_request = is_request

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(4)

        bar = QHBoxLayout()
        self.title_label = QLabel(title)
        self.title_label.setStyleSheet(
            f"font-weight: bold; color: {COLORS['accent']}; font-size: 12px;")
        bar.addWidget(self.title_label)
        self.meta_label = QLabel("")
        self.meta_label.setStyleSheet(
            f"color: {COLORS['text_secondary']}; font-size: 11px;")
        bar.addWidget(self.meta_label)
        bar.addStretch()

        self._views = ["Raw", "Pretty", "Hex"]
        self._view_btns = {}
        for i, name in enumerate(self._views):
            btn = QPushButton(name)
            btn.setCheckable(True)
            btn.setChecked(i == 0)
            btn.setFixedHeight(24)
            btn.setStyleSheet(f"""
                QPushButton {{
                    background-color: {COLORS['bg_tertiary']};
                    color: {COLORS['text_secondary']};
                    border: 1px solid {COLORS['border']};
                    padding: 1px 10px;
                    border-radius: 3px;
                    font-size: 11px;
                }}
                QPushButton:checked {{
                    background-color: {COLORS['accent']};
                    color: white;
                    border-color: {COLORS['accent']};
                }}
            """)
            btn.clicked.connect(lambda _=False, n=name: self._switch_view(n))
            self._view_btns[name] = btn
            bar.addWidget(btn)

        copy_btn = QPushButton("复制原始")
        copy_btn.setFixedHeight(24)
        copy_btn.setToolTip("复制完整原文（含头与体，字节级）")
        copy_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLORS['bg_tertiary']};
                color: {COLORS['text_primary']};
                border: 1px solid {COLORS['border']};
                padding: 1px 10px;
                border-radius: 3px;
                font-size: 11px;
            }}
            QPushButton:hover {{ border-color: {COLORS['accent']}; }}
        """)
        copy_btn.clicked.connect(self._copy_raw)
        bar.addWidget(copy_btn)
        lay.addLayout(bar)

        self.text = QPlainTextEdit()
        self.text.setReadOnly(True)
        self.text.setFont(QFont("Consolas", 9))
        self.text.setStyleSheet(f"""
            QPlainTextEdit {{
                background-color: {COLORS['bg_secondary']};
                color: {COLORS['text_primary']};
                border: 1px solid {COLORS['border']};
            }}
        """)
        self.highlighter = HTTPHighlighter(self.text.document(),
                                           is_request=is_request)
        lay.addWidget(self.text, 1)

        self._current_view = "Raw"

    # ------------------------------------------------------------------
    def set_message(self, headers_text: str, body: bytes, meta: str = "",
                    status_line: str = ""):
        """设置要展示的消息。headers_text 已含请求行/状态行；meta 是辅助信息。"""
        self._headers_text = headers_text
        self._raw_bytes = body or b""
        self._status_line = status_line
        _m_has_null = b"\x00" in self._raw_bytes[:1024] if self._raw_bytes else False
        if meta and self._raw_bytes and not _m_has_null and \
                strict_detect_encoding(self._raw_bytes) is None \
                and is_binary_content("", self._raw_bytes):
            meta += "  · 二进制段已折叠（切 Hex 查看原始字节）"
        self.meta_label.setText(meta or "")
        self._render()

    def _render(self):
        body = self._raw_bytes
        if self._current_view == "Hex":
            self.text.setPlainText(_hexdump(body) if body else "(无内容)")
            return
        # 【v1.4.1】编码探测（GBK/GB18030 等，与 ResponseViewerWidget 同源）；
        # 二进制体按行折叠为 <binary N bytes> 占位（ASCII 结构行原样保留），
        # 不再把 latin-1 乱码整包灌进查看器。
        full = self._headers_text
        if body:
            _has_null = b"\x00" in body[:1024]
            _strict_enc = None if _has_null else strict_detect_encoding(body)
            if _strict_enc is None and is_binary_content("", body):
                disp, _segs = fold_binary_lines(body)
                full += "\n" + disp
                if self._current_view == "Pretty":
                    full = self._headers_text + "\n" + disp + "\n（二进制体无 Pretty 视图，可切 Hex 查看）"
            else:
                body_text = detect_text_encoding(body)[0]
                full += "\n" + body_text
                if self._current_view == "Pretty":
                    pretty = self._try_pretty(body_text)
                    if pretty is not None:
                        full = self._headers_text + "\n" + pretty
                    else:
                        full = self._headers_text + "\n" + body_text + "\n（非 JSON，无 Pretty 视图）"
        self.text.setPlainText(full or "(空)")

    @staticmethod
    def _try_pretty(text: str):
        t = text.strip()
        if not t:
            return None
        import json
        try:
            obj = json.loads(t)
            return json.dumps(obj, ensure_ascii=False, indent=2)
        except Exception:
            return None

    def _switch_view(self, name: str):
        self._current_view = name
        for n, btn in self._view_btns.items():
            btn.setChecked(n == name)
        self._render()

    def _copy_raw(self):
        """复制字节级原文：文本按探测编码复制；二进制体复制折叠视图"""
        _c_has_null = b"\x00" in self._raw_bytes[:1024] if self._raw_bytes else False
        if self._raw_bytes and not _c_has_null and \
                strict_detect_encoding(self._raw_bytes) is None \
                and is_binary_content("", self._raw_bytes):
            body_text, _ = fold_binary_lines(self._raw_bytes)
        elif self._raw_bytes:
            body_text, _ = detect_text_encoding(self._raw_bytes)
        else:
            body_text = ""
        full = self._headers_text + ("\n" + body_text if self._raw_bytes else "")
        QApplication.clipboard().setText(full)


class ProxyHistoryTab(QWidget):
    """代理历史标签页"""

    send_to_repeater = Signal(object)
    send_to_intruder = Signal(object)
    send_to_scanner = Signal(object)

    def __init__(self, proxy_thread: 'ProxyThread' = None, config_manager: ConfigManager = None):
        super().__init__()
        self.proxy_thread = proxy_thread
        self.config_manager = config_manager
        self.history = []
        self._history_bytes = 0  # 【v1.4.1】当前历史 body 字节总量（请求+响应）

        # 【修复】初始化过滤规则
        self.filter_rules = ""
        # 【v1.4.1】常驻搜索关键字（与规则过滤叠加）
        self.search_text = ""

        self.init_ui()

    def init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 6, 10, 6)
        layout.setSpacing(6)

        # 工具栏：清空 / 搜索 / 过滤 / 统计 / 发送按钮
        toolbar = QHBoxLayout()
        toolbar.setSpacing(8)

        clear_btn = QPushButton("清空")
        clear_btn.setFixedHeight(28)
        clear_btn.setToolTip("清空历史记录")
        clear_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLORS['bg_tertiary']};
                color: {COLORS['text_primary']};
                border: 1px solid {COLORS['border']};
                padding: 3px 12px;
                border-radius: 4px;
            }}
            QPushButton:hover {{
                background-color: {COLORS['border']};
            }}
        """)
        clear_btn.clicked.connect(self.clear_history)
        toolbar.addWidget(clear_btn)

        # 【v1.4.1】常驻搜索行（此前只有弹窗式规则过滤，快速排查不便）
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("搜索 URL / Host / 参数…")
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.setFixedHeight(28)
        self.search_edit.setStyleSheet(f"""
            QLineEdit {{
                background-color: {COLORS['bg_secondary']};
                color: {COLORS['text_primary']};
                border: 1px solid {COLORS['border']};
                padding: 3px 10px;
                border-radius: 4px;
            }}
            QLineEdit:focus {{ border-color: {COLORS['accent']}; }}
        """)
        self.search_edit.textChanged.connect(self._on_search_changed)
        toolbar.addWidget(self.search_edit, 1)

        self.filter_config_btn = QPushButton("高级过滤…")
        self.filter_config_btn.setFixedHeight(28)
        self.filter_config_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLORS['bg_tertiary']};
                color: {COLORS['text_primary']};
                border: 1px solid {COLORS['border']};
                padding: 3px 12px;
                border-radius: 4px;
            }}
            QPushButton:hover {{
                background-color: {COLORS['border']};
            }}
        """)
        self.filter_config_btn.clicked.connect(self._open_filter_dialog)
        toolbar.addWidget(self.filter_config_btn)

        self.filter_stats_label = QLabel("已显示 0 / 总计 0 条")
        self.filter_stats_label.setStyleSheet(f"color: {COLORS['text_secondary']}; font-size: 11px;")
        toolbar.addWidget(self.filter_stats_label)

        self.to_repeater_btn = QPushButton("发送到 Repeater")
        self.to_repeater_btn.setFixedHeight(28)
        self.to_repeater_btn.setEnabled(False)  # 【v1.4.1】未选中时禁用
        self.to_repeater_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLORS['accent']};
                color: white;
                border: none;
                padding: 3px 14px;
                border-radius: 4px;
            }}
            QPushButton:hover {{ background-color: {COLORS['accent_hover']}; }}
            QPushButton:disabled {{ color: #777; background-color: {COLORS['bg_tertiary']}; }}
        """)
        self.to_repeater_btn.clicked.connect(self._send_to_repeater)
        toolbar.addWidget(self.to_repeater_btn)

        self.to_intruder_btn = QPushButton("发送到 Intruder")
        self.to_intruder_btn.setFixedHeight(28)
        self.to_intruder_btn.setEnabled(False)  # 【v1.4.1】未选中时禁用
        self.to_intruder_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLORS['warning']};
                color: white;
                border: none;
                padding: 3px 14px;
                border-radius: 4px;
            }}
            QPushButton:hover {{ background-color: #d97706; }}
            QPushButton:disabled {{ color: #777; background-color: {COLORS['bg_tertiary']}; }}
        """)
        self.to_intruder_btn.clicked.connect(self._send_to_intruder)
        toolbar.addWidget(self.to_intruder_btn)

        layout.addLayout(toolbar)

        # 【v1.4.1】主分割器：上=历史表，下=请求|响应横向详情
        # 此前表格与详情各自独立抢高度（详情只剩 63px），现在同处一个可拖动分割器。
        main_splitter = QSplitter(Qt.Vertical)
        main_splitter.setHandleWidth(6)
        main_splitter.setStyleSheet(f"""
            QSplitter::handle {{ background-color: {COLORS['border']}; }}
            QSplitter::handle:hover {{ background-color: {COLORS['accent']}; }}
        """)

        # ---- 历史列表（8 列） ----
        self.history_table = QTableWidget()
        self.history_table.setColumnCount(8)
        self.history_table.setHorizontalHeaderLabels(
            ["ID", "时间", "方法", "URL", "状态码", "长度", "耗时", "拦截"])
        self.history_table.setColumnWidth(0, 52)
        self.history_table.setColumnWidth(1, 88)  # HH:MM:SS 完整显示
        self.history_table.setColumnWidth(2, 62)
        self.history_table.setColumnWidth(4, 68)
        self.history_table.setColumnWidth(5, 78)
        self.history_table.setColumnWidth(6, 72)
        self.history_table.setColumnWidth(7, 50)

        header = self.history_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.Fixed)
        header.setSectionResizeMode(1, QHeaderView.Fixed)
        header.setSectionResizeMode(2, QHeaderView.Fixed)
        header.setSectionResizeMode(3, QHeaderView.Stretch)
        header.setSectionResizeMode(4, QHeaderView.Fixed)
        header.setSectionResizeMode(5, QHeaderView.Fixed)
        header.setSectionResizeMode(6, QHeaderView.Fixed)
        header.setSectionResizeMode(7, QHeaderView.Fixed)

        self.history_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.history_table.setAlternatingRowColors(True)
        self.history_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.history_table.itemClicked.connect(self._on_item_selected)
        # 【v1.4.1】键盘上下选行时详情同步（此前只绑 itemClicked）
        self.history_table.itemSelectionChanged.connect(self._sync_selection)
        # 启用右键菜单
        self.history_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.history_table.customContextMenuRequested.connect(self._on_context_menu)

        self.history_table.verticalHeader().setDefaultSectionSize(26)
        self.history_table.setStyleSheet(f"""
            QTableWidget {{
                background-color: {COLORS['bg_secondary']};
                color: {COLORS['text_primary']};
                border: 1px solid {COLORS['border']};
                gridline-color: {COLORS['border']};
            }}
            QTableWidget::item {{
                padding: 3px 8px;
                border: none;
            }}
            QTableWidget::item:selected {{
                background-color: {COLORS['accent']};
                color: white;
                border: none;
                outline: none;
            }}
            QTableWidget::item:focus {{
                border: none;
                outline: none;
            }}
            QHeaderView::section {{
                background-color: {COLORS['bg_tertiary']};
                color: {COLORS['text_primary']};
                padding: 6px;
                border: none;
                border-right: 1px solid {COLORS['border']};
                border-bottom: 1px solid {COLORS['border']};
                font-weight: bold;
            }}
        """)

        main_splitter.addWidget(self.history_table)

        # ---- 详情区：请求 | 响应 横向分割 ----
        detail_splitter = QSplitter(Qt.Horizontal)
        detail_splitter.setHandleWidth(6)
        detail_splitter.setStyleSheet(f"""
            QSplitter::handle {{ background-color: {COLORS['border']}; }}
            QSplitter::handle:hover {{ background-color: {COLORS['accent']}; }}
        """)

        self.req_detail = MessageDetailView("请求", is_request=True)
        detail_splitter.addWidget(self.req_detail)

        self.res_detail = MessageDetailView("响应", is_request=False)
        detail_splitter.addWidget(self.res_detail)

        detail_splitter.setSizes([500, 500])
        detail_splitter.setMinimumHeight(180)  # 【v1.4.1】详情最小高度，保证可读

        main_splitter.addWidget(detail_splitter)
        main_splitter.setStretchFactor(0, 5)
        main_splitter.setStretchFactor(1, 4)
        main_splitter.setSizes([380, 330])

        layout.addWidget(main_splitter, 1)

    # ------------------------------------------------------------------
    @staticmethod
    def _stored_bytes(rec: InterceptedFlow) -> int:
        return len(getattr(rec, "content", None) or b"") + \
            len(getattr(rec, "response_content", None) or b"")

    def _evict_one(self):
        """淘汰最老一条历史（行号与计数保持对齐）"""
        if not self.history:
            return
        evicted = self.history.pop(0)
        _b = self._stored_bytes(evicted)
        self._history_bytes -= _b
        self.history_table.removeRow(0)

    def add_request(self, intercepted: InterceptedFlow):
        """【修复】添加请求到历史 - 自动应用过滤规则"""
        # 【修复】达到容量上限时淘汰最旧记录，保持 self.history 与表格行号对齐
        # 【v1.4.1】字节维度淘汰：条数上限 + 全局 body 字节上限双重约束
        while len(self.history) >= MAX_HISTORY or (
                self._history_bytes + self._stored_bytes(intercepted)
                > MAX_TOTAL_BODY_BYTES and self.history):
            self._evict_one()

        self.history.append(intercepted)
        self._history_bytes += self._stored_bytes(intercepted)
        # 【v1.4.1】记录 add 时已计入的响应体长度：addon 在 emit 前就会把
        # response_content 填到对象上，queued 信号按序处理时 update_request
        # 可能晚于赋值——按"增量"计数才能保证总量守恒（避免双倍计数）
        intercepted._resp_counted = len(getattr(intercepted, "response_content", None) or b"")

        row = self.history_table.rowCount()
        self.history_table.insertRow(row)

        id_item = QTableWidgetItem(str(intercepted.id))
        id_item.setData(Qt.UserRole, intercepted)
        self.history_table.setItem(row, 0, id_item)

        self.history_table.setItem(row, 1, QTableWidgetItem(intercepted.timestamp))
        self.history_table.setItem(row, 2, QTableWidgetItem(intercepted.method))

        # 【v1.4.1】显示层截断放宽到 120 字符，全文始终在 tooltip 与 UserRole
        url_item = QTableWidgetItem(
            intercepted.url[:120] + ("…" if len(intercepted.url) > 120 else ""))
        url_item.setToolTip(intercepted.url)
        url_item.setData(Qt.UserRole, intercepted.url)
        self.history_table.setItem(row, 3, url_item)

        status_item = QTableWidgetItem(str(intercepted.status_code))
        self.history_table.setItem(row, 4, status_item)

        # 【v1.4.1】长度列（初始=请求体大小；响应到达后由 update_request 更新）
        self.history_table.setItem(row, 5, QTableWidgetItem(
            _human_size(len(intercepted.content or b""))))
        self.history_table.setItem(row, 6, QTableWidgetItem("-"))

        intercept_item = QTableWidgetItem("是" if intercepted.intercepted else "否")
        self.history_table.setItem(row, 7, intercept_item)

        self.history_table.scrollToBottom()

        # 【修复】自动对新行应用过滤规则（含常驻搜索）
        self._apply_filter_to_row(row, intercepted)

        # 更新过滤统计
        self._update_filter_stats()

    def _row_should_hide(self, intercepted: InterceptedFlow) -> bool:
        """【v1.4.1】行的隐藏判定 = 用户规则过滤 ∪ 常驻搜索，统一入口。"""
        if self._matches_user_rules(intercepted):
            return True
        kw = self.search_text.strip().lower()
        if kw:
            hay = " ".join([
                intercepted.url,
                intercepted.host,
                intercepted.method,
            ]).lower()
            if intercepted.content:
                hay += " " + intercepted.content.decode("utf-8", errors="ignore").lower()
            if kw not in hay:
                return True
        return False

    def _matches_user_rules(self, intercepted: InterceptedFlow) -> bool:
        """解析既有排除规则，命中返回 True（应隐藏）"""
        filter_text = getattr(self, 'filter_rules', '').strip()
        if not filter_text:
            return False

        user_excluded_domains = []
        user_excluded_paths = []
        user_excluded_methods = []
        user_excluded_body = []

        lines = filter_text.split('\n')
        for line in lines:
            line = line.strip()
            if not line or line.startswith('#') or line.startswith('//'):
                continue
            line_lower = line.lower()
            if line_lower.startswith('domain:'):
                val = line.split(':', 1)[-1].strip().strip('"\'')
                if val:
                    user_excluded_domains.append(val.lower())
            elif line_lower.startswith('path:'):
                val = line.split(':', 1)[-1].strip().strip('"\'')
                if val:
                    user_excluded_paths.append(val.lower())
            elif line_lower.startswith('method:'):
                val = line.split(':', 1)[-1].strip().strip('"\'')
                if val:
                    user_excluded_methods.append(val.upper())
            elif line_lower.startswith('body:'):
                val = line.split(':', 1)[-1].strip().strip('"\'')
                if val:
                    user_excluded_body.append(val.lower())
            else:
                if line.startswith('.'):
                    user_excluded_paths.append(line.lower())
                elif line.startswith('/'):
                    user_excluded_paths.append(line.lower())
                elif line.upper() in ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'HEAD', 'PATCH']:
                    user_excluded_methods.append(line.upper())
                elif '.' in line:
                    user_excluded_domains.append(line.lower())
                else:
                    user_excluded_body.append(line.lower())

        url = intercepted.url.lower()
        method = intercepted.method.upper()
        host = intercepted.host.lower()
        path = url.split('?')[0] if '?' in url else url
        body = intercepted.content.decode('utf-8', errors='ignore').lower() if intercepted.content else ''

        for domain in user_excluded_domains:
            if domain in host:
                return True
        for p in user_excluded_paths:
            if p in path or p in url:
                return True
        for m in user_excluded_methods:
            if m == method:
                return True
        if body:
            for b in user_excluded_body:
                if b in body:
                    return True
        return False

    def _apply_filter_to_row(self, row: int, intercepted: InterceptedFlow):
        """对指定行应用过滤规则（含搜索）"""
        self.history_table.setRowHidden(row, self._row_should_hide(intercepted))

    def _on_search_changed(self, text: str):
        """【v1.4.1】搜索关键字变化 → 全量重过滤"""
        self.search_text = text
        self._do_apply_filter()

    def update_request(self, intercepted: InterceptedFlow):
        """更新请求状态 - 响应到达后同步状态码/长度/耗时/整行背景"""
        # 【v1.4.1】响应体到齐后补计字节（add_request 时只计请求体）；
        # 补计后若超全局上限，按"最老优先"淘汰（淘汰循环不越过刚到齐的本条）
        # 【审计 L6】记录若已被淘汰（不在 history 列表），补计会产生幽灵字节
        # 使后续提前淘汰——仅当仍在列表中才补计
        if str(intercepted.id) in {str(r.id) for r in self.history}:
            _resp_len = len(getattr(intercepted, "response_content", None) or b"")
            _counted = getattr(intercepted, "_resp_counted", 0)
            self._history_bytes += max(0, _resp_len - _counted)
            intercepted._resp_counted = _resp_len
        while self.history and self._history_bytes > MAX_TOTAL_BODY_BYTES \
                and self.history[0] is not intercepted:
            self._evict_one()
        for row in range(self.history_table.rowCount()):
            id_item = self.history_table.item(row, 0)
            if id_item and str(id_item.text()) == str(intercepted.id):
                # 更新状态码
                status_code = intercepted.status_code
                is_2xx = False
                try:
                    code = int(status_code)
                    if 200 <= code < 300:
                        is_2xx = True
                except (TypeError, ValueError):
                    pass
                status_item = QTableWidgetItem(str(status_code))
                if status_code not in ('-', '无响应', 0, '0'):
                    try:
                        code = int(status_code)
                        if 200 <= code < 300:
                            status_item.setForeground(QColor(COLORS['success']))
                        elif 300 <= code < 400:
                            status_item.setForeground(QColor(COLORS['warning']))
                        elif code >= 400:
                            status_item.setForeground(QColor(COLORS['danger']))
                    except (TypeError, ValueError):
                        pass
                self.history_table.setItem(row, 4, status_item)

                # 【v1.4.1】长度/耗时列更新
                self.history_table.setItem(row, 5, QTableWidgetItem(
                    _human_size(len(intercepted.response_content or b""))))
                dur = intercepted.duration_ms
                self.history_table.setItem(row, 6, QTableWidgetItem(
                    f"{dur} ms" if dur is not None else "-"))

                # 【v1.4.1】2xx 背景整行同步（此前只在新增时设置，响应回来后不更新）
                for col in range(self.history_table.columnCount()):
                    cell = self.history_table.item(row, col)
                    if cell:
                        if is_2xx:
                            cell.setBackground(QColor("#1a3d1a"))
                        else:
                            cell.setBackground(QColor("#00000000"))

                # 【关键修复】更新存储的数据，包含响应信息
                id_item.setData(Qt.UserRole, intercepted)
                # 如果当前选中的是这一行，更新详情显示
                if self.history_table.currentRow() == row:
                    self._show_request_detail(intercepted)
                break

    def clear_history(self):
        """【修复】清除历史 - 添加统计更新"""
        self.history.clear()
        self._history_bytes = 0
        self.history_table.setRowCount(0)
        self.req_detail.set_message("", b"")
        self.res_detail.set_message("", b"")
        # 【修复】更新统计标签
        self._update_filter_stats()

    def _sync_selection(self):
        """【v1.4.1】选行变化（含键盘上下键）时同步详情与按钮状态"""
        row = self.history_table.currentRow()
        if 0 <= row < len(self.history):
            self._on_item_selected(self.history_table.item(row, 0))
        self._update_send_buttons()

    def _on_item_selected(self, item):
        """选中历史项"""
        row = item.row() if item is not None else self.history_table.currentRow()
        if 0 <= row < len(self.history):
            req = self.history[row]
            self._show_request_detail(req)
        self._update_send_buttons()

    def _update_send_buttons(self):
        has = 0 <= self.history_table.currentRow() < len(self.history)
        self.to_repeater_btn.setEnabled(has)
        self.to_intruder_btn.setEnabled(has)

    def _show_request_detail(self, req: InterceptedFlow):
        """显示请求详情

        【v1.4.1】用 MessageDetailView 展示（Raw/Pretty/Hex + 复制原始）；
        204/HEAD 空响应体不再误报"等待响应"（用 response_done 判定）。
        """
        req_headers = f"{req.method} {req.url} HTTP/1.1\n"
        for k, v in req.headers.items():
            req_headers += f"{k}: {v}\n"
        req_meta = f"{req.method}  {len(req.content or b'')} B" + (
            "  · 已截断存储" if req.body_truncated else "")
        self.req_detail.set_message(req_headers, req.content or b"", req_meta)

        if not req.response_done:
            self.res_detail.set_message("", b"", "等待响应…")
            return

        res_headers = f"HTTP/1.1 {req.status_code}\n"
        for k, v in req.response_headers.items():
            res_headers += f"{k}: {v}\n"
        dur = f"{req.duration_ms} ms" if req.duration_ms is not None else "-"
        res_meta = f"{req.status_code}  {len(req.response_content or b'')} B  {dur}" + (
            "  · 已截断存储" if req.body_truncated else "")
        self.res_detail.set_message(res_headers, req.response_content or b"",
                                    res_meta)

    def _current_flow(self) -> InterceptedFlow:
        row = self.history_table.currentRow()
        if 0 <= row < len(self.history):
            return self.history[row]
        return None

    def _on_context_menu(self, pos):
        """右键菜单：行复制 / 原始包复制 / 保存到文件 / 发送到模块"""
        row = self.history_table.indexAt(pos).row()
        if row >= 0:
            self.history_table.selectRow(row)

        menu = QMenu(self)
        copy_action = menu.addAction("复制选中行")
        copy_action.setEnabled(row >= 0)
        copy_action.triggered.connect(self._copy_selected_row)
        copy_req_action = menu.addAction("复制原始请求")
        copy_req_action.setEnabled(row >= 0)
        copy_req_action.triggered.connect(self._copy_raw_request)
        copy_res_action = menu.addAction("复制原始响应")
        copy_res_action.setEnabled(row >= 0)
        copy_res_action.triggered.connect(self._copy_raw_response)
        menu.addSeparator()
        save_req_action = menu.addAction("请求保存到文件…")
        save_req_action.setEnabled(row >= 0)
        save_req_action.triggered.connect(self._save_raw_request)
        save_res_action = menu.addAction("响应保存到文件…")
        save_res_action.setEnabled(row >= 0)
        save_res_action.triggered.connect(self._save_raw_response)
        menu.addSeparator()

        send_rep_action = menu.addAction("发送到 Repeater")
        send_int_action = menu.addAction("发送到 Intruder")
        send_scan_action = menu.addAction("发送到扫描器")
        menu.addSeparator()
        clear_action = menu.addAction("清空历史记录")
        send_rep_action.setEnabled(row >= 0)
        send_int_action.setEnabled(row >= 0)
        send_scan_action.setEnabled(row >= 0)

        action = menu.exec(self.history_table.mapToGlobal(pos))

        if action == send_rep_action:
            self._send_to_repeater()
        elif action == send_int_action:
            self._send_to_intruder()
        elif action == send_scan_action:
            self._send_to_scanner()
        elif action == clear_action:
            self.clear_history()
        elif action == copy_req_action:
            self._copy_raw_request()
        elif action == copy_res_action:
            self._copy_raw_response()
        elif action == save_req_action:
            self._save_raw_request()
        elif action == save_res_action:
            self._save_raw_response()

    # ------------------------------------------------------------------
    @staticmethod
    def _flow_raw_text(req: InterceptedFlow, response: bool = False) -> str:
        """构造字节级原文文本（二进制体 latin-1 无损展示）"""
        if response:
            head = f"HTTP/1.1 {req.status_code}\n"
            for k, v in req.response_headers.items():
                head += f"{k}: {v}\n"
            body = req.response_content or b""
        else:
            head = f"{req.method} {req.url} HTTP/1.1\n"
            for k, v in req.headers.items():
                head += f"{k}: {v}\n"
            body = req.content or b""
        if body and b"\x00" not in body[:1024] and \
                strict_detect_encoding(body) is None and is_binary_content("", body):
            body_text, _ = fold_binary_lines(body)
        elif body:
            body_text, _ = detect_text_encoding(body)
        else:
            body_text = ""
        return head + ("\n" + body_text if body else "")

    def _copy_raw_request(self):
        req = self._current_flow()
        if req:
            QApplication.clipboard().setText(self._flow_raw_text(req, response=False))

    def _copy_raw_response(self):
        req = self._current_flow()
        if req:
            QApplication.clipboard().setText(self._flow_raw_text(req, response=True))

    def _save_raw_request(self):
        req = self._current_flow()
        if not req:
            return
        path, _ = QFileDialog.getSaveFileName(self, "保存原始请求",
                                              os.path.expanduser("~/request.txt"))
        if path:
            try:
                with open(path, "wb") as f:
                    f.write(req.content or b"")
            except OSError as e:
                QMessageBox.warning(self, "保存失败", str(e))

    def _save_raw_response(self):
        req = self._current_flow()
        if not req:
            return
        path, _ = QFileDialog.getSaveFileName(self, "保存原始响应",
                                              os.path.expanduser("~/response.bin"))
        if path:
            try:
                with open(path, "wb") as f:
                    f.write(req.response_content or b"")
            except OSError as e:
                QMessageBox.warning(self, "保存失败", str(e))

    def _copy_selected_row(self):
        row = self.history_table.currentRow()
        if row < 0:
            return
        text = "\t".join((self.history_table.item(row, c).text() if self.history_table.item(row, c) else "") for c in range(self.history_table.columnCount()))
        QApplication.clipboard().setText(text)

    def _send_to_repeater(self):
        """发送到Repeater"""
        row = self.history_table.currentRow()
        if row >= 0 and row < len(self.history):
            req = self.history[row]
            self.send_to_repeater.emit(req.to_dict())

    def _send_to_intruder(self):
        """发送到Intruder"""
        row = self.history_table.currentRow()
        if row >= 0 and row < len(self.history):
            req = self.history[row]
            self.send_to_intruder.emit(req.to_dict())

    def _send_to_scanner(self):
        row = self.history_table.currentRow()
        if 0 <= row < len(self.history):
            self.send_to_scanner.emit(self.history[row].to_dict())

    def _open_filter_dialog(self):
        """【新增】打开过滤配置对话框"""
        dialog = QDialog(self)
        dialog.setWindowTitle("配置过滤规则")
        dialog.setMinimumWidth(450)
        dialog.setMinimumHeight(400)

        layout = QVBoxLayout(dialog)
        layout.setSpacing(15)

        # 说明标签
        help_label = QLabel("每行一个排除条件，支持以下格式:\n"
                            "• 域名: freebuf.com, jd.com\n"
                            "• 路径: .css, .js, .png, /api/\n"
                            "• 方法: GET, POST\n"
                            "• Body内容: 任意字符串")
        help_label.setStyleSheet(f"color: {COLORS['text_secondary']}; font-size: 12px;")
        layout.addWidget(help_label)

        # 过滤规则输入框
        filter_edit = QDialogTextEdit()
        filter_edit.setPlainText(self.filter_rules)
        filter_edit.setPlaceholderText("# 每行一个排除条件\n"
                                       "# 域名排除\n"
                                       "freebuf.com\n"
                                       "jd.com\n\n"
                                       "# 路径排除\n"
                                       ".css\n"
                                       ".js\n"
                                       ".png")
        filter_edit.setStyleSheet(f"""
            QTextEdit {{
                background-color: {COLORS['bg_secondary']};
                color: {COLORS['text_primary']};
                border: 1px solid {COLORS['border']};
                padding: 10px;
                border-radius: 4px;
                font-family: Consolas, monospace;
                font-size: 12px;
            }}
        """)
        layout.addWidget(filter_edit)

        # 按钮
        btn_box = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        btn_box.accepted.connect(dialog.accept)
        btn_box.rejected.connect(dialog.reject)

        btn_box.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLORS['accent']};
                color: white;
                border: none;
                padding: 8px 20px;
                border-radius: 4px;
                min-width: 80px;
            }}
            QPushButton:hover {{
                background-color: {COLORS['accent_hover']};
            }}
        """)
        layout.addWidget(btn_box)

        dialog.setStyleSheet(f"""
            QDialog {{
                background-color: {COLORS['bg_primary']};
            }}
        """)

        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.filter_rules = filter_edit.toPlainText()
            self._do_apply_filter()
            self._save_filter_config()

    def _save_filter_config(self):
        """【修复】保存过滤配置"""
        if self.config_manager:
            self.config_manager.set_filter_config(
                True,  # 过滤始终启用
                getattr(self, 'filter_rules', '')
            )
            self.config_manager.save()

    def _apply_filter(self):
        """【修复】应用过滤 - 直接执行，不使用防抖"""
        self._do_apply_filter()

    def _do_apply_filter(self):
        """【修复】实际执行过滤逻辑（规则 ∪ 搜索）"""
        for row in range(self.history_table.rowCount()):
            id_item = self.history_table.item(row, 0)
            if not id_item:
                continue
            intercepted = id_item.data(Qt.UserRole)
            if not intercepted:
                continue
            self.history_table.setRowHidden(row, self._row_should_hide(intercepted))

        # 更新过滤统计
        self._update_filter_stats()

        # 保存配置
        self._save_filter_config()

    def _update_filter_stats(self):
        """【修复】更新过滤统计信息"""
        total = self.history_table.rowCount()
        visible = 0
        for row in range(total):
            if not self.history_table.isRowHidden(row):
                visible += 1

        self.filter_stats_label.setText(f"已显示 {visible} / 总计 {total} 条")

        has_filters = bool(getattr(self, 'filter_rules', '').strip()) or bool(self.search_text.strip())
        if has_filters and visible < total:
            self.filter_stats_label.setStyleSheet(f"color: {COLORS['accent']}; font-size: 11px;")
        else:
            self.filter_stats_label.setStyleSheet(f"color: {COLORS['text_secondary']}; font-size: 11px;")

    def load_filter_config(self):
        """【修复】加载过滤配置"""
        if not self.config_manager:
            return

        filter_config = self.config_manager.get_filter_config()
        self.filter_rules = filter_config.get('rules', '')

        # 应用过滤
        self._do_apply_filter()
