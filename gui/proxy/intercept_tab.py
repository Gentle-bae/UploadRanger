#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ProxyInterceptTab - 拦截面板"""

from PySide6.QtWidgets import (
    QMessageBox,
    QWidget, QVBoxLayout, QHBoxLayout, QTextEdit,
    QPushButton, QLabel, QTableWidget, QTableWidgetItem,
    QHeaderView, QSplitter, QGroupBox, QCheckBox, QPlainTextEdit,
    QMenu, QApplication
)
from PySide6.QtCore import Qt, Signal, QTimer
from PySide6.QtGui import QColor, QFont

from gui.themes.dark_theme import COLORS
from gui.syntax_highlighter import HTTPHighlighter
from .models import InterceptedFlow
from .models import INTERCEPT_TIMEOUT
from gui.encoding_utils import (
    detect_text_encoding, strict_detect_encoding, is_binary_content,
    fold_binary_lines, rebuild_from_folded)  # 【v1.4.1】拦截倒计时展示用
from .proxy_thread import ProxyThread

# 拦截列表容量上限：超限淘汰最旧行，保持 self.intercepted_list 与表格行号对齐
MAX_INTERCEPTS = 5000

class ProxyInterceptTab(QWidget):
    """代理拦截标签页"""
    
    send_to_repeater = Signal(object)
    send_to_intruder = Signal(object)
    send_to_scanner = Signal(object)
    
    def __init__(self, proxy_thread: 'ProxyThread' = None):
        super().__init__()
        self.proxy_thread = proxy_thread
        self.intercepted_list = []
        self.current_flow_id = None
        # 【v1.4.1 二进制保真】编辑器加载基线：放行时与基线比较，未修改则直接沿用
        # 拦截时的原始字节（raw_body 通道），二进制包不再被 UTF-8 解码/编码悄悄改坏。
        self._loaded_full_text = None      # 编辑器加载时的完整文本（含请求行/头/body）
        self._current_raw_body = None      # 当前选中条目的原始请求体 bytes
        self._current_body_is_binary = False  # body 是否为二进制体（折叠展示）
        self._selected_at = None           # 选中时间戳（拦截倒计时用）
        self._editor_dirty = False         # 编辑器脏标志（textChanged 置位；加载时清零）
        self._editor_body_baseline = ""    # 编辑器归一化后的 body 段基线（加载时快照）
        self._body_segments = None         # 折叠分段（fold_binary_lines），二进制 body 用
        self._current_body_encoding = "utf-8"  # 文本 body 的探测编码（编辑后回写用）
        self.init_ui()
        self._countdown_timer = QTimer(self)
        self._countdown_timer.timeout.connect(self._update_countdown)
        self._countdown_timer.start(1000)
        self.request_edit.textChanged.connect(self._mark_editor_dirty)
    
    def init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(10)
        
        # 拦截控制栏
        control_layout = QHBoxLayout()
        
        self.forward_btn = QPushButton("放行 (Forward)")
        self.forward_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLORS['success']};
                color: white;
                border: none;
                padding: 8px 20px;
                border-radius: 4px;
                font-weight: bold;
            }}
            QPushButton:hover {{
                background-color: #059669;
            }}
            QPushButton:disabled {{
                background-color: {COLORS['bg_tertiary']};
                color: {COLORS['text_secondary']};
            }}
        """)
        self.forward_btn.setEnabled(False)
        self.forward_btn.clicked.connect(self._forward)
        control_layout.addWidget(self.forward_btn)
        
        self.drop_btn = QPushButton("丢弃 (Drop)")
        self.drop_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLORS['danger']};
                color: white;
                border: none;
                padding: 8px 20px;
                border-radius: 4px;
                font-weight: bold;
            }}
            QPushButton:hover {{
                background-color: #dc2626;
            }}
            QPushButton:disabled {{
                background-color: {COLORS['bg_tertiary']};
                color: {COLORS['text_secondary']};
            }}
        """)
        self.drop_btn.setEnabled(False)
        self.drop_btn.clicked.connect(self._drop)
        control_layout.addWidget(self.drop_btn)
        
        # 【新增】放行全部按钮
        self.forward_all_btn = QPushButton("放行全部")
        self.forward_all_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLORS['info']};
                color: white;
                border: none;
                padding: 8px 20px;
                border-radius: 4px;
                font-weight: bold;
            }}
            QPushButton:hover {{
                background-color: #0284c7;
            }}
            QPushButton:disabled {{
                background-color: {COLORS['bg_tertiary']};
                color: {COLORS['text_secondary']};
            }}
        """)
        self.forward_all_btn.setEnabled(False)
        self.forward_all_btn.clicked.connect(self._forward_all)
        control_layout.addWidget(self.forward_all_btn)
        
        control_layout.addStretch()
        
        # 【新增】发送到模块按钮
        send_layout = QHBoxLayout()
        send_layout.setSpacing(8)
        
        self.to_repeater_btn = QPushButton("发送到 Repeater")
        self.to_repeater_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLORS['accent']};
                color: white;
                border: none;
                padding: 8px 16px;
                border-radius: 4px;
            }}
            QPushButton:hover {{
                background-color: {COLORS['accent_hover']};
            }}
        """)
        self.to_repeater_btn.clicked.connect(self._send_to_repeater)
        self.to_repeater_btn.setEnabled(False)  # 【v1.4.1】未选中时禁用
        send_layout.addWidget(self.to_repeater_btn)
        
        self.to_intruder_btn = QPushButton("发送到 Intruder")
        self.to_intruder_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLORS['warning']};
                color: white;
                border: none;
                padding: 8px 16px;
                border-radius: 4px;
            }}
            QPushButton:hover {{
                background-color: #d97706;
            }}
        """)
        self.to_intruder_btn.clicked.connect(self._send_to_intruder)
        self.to_intruder_btn.setEnabled(False)  # 【v1.4.1】未选中时禁用
        send_layout.addWidget(self.to_intruder_btn)
        
        control_layout.addLayout(send_layout)
        
        layout.addLayout(control_layout)
        
        # 分割器
        splitter = QSplitter(Qt.Vertical)
        splitter.setHandleWidth(6)
        splitter.setStyleSheet(f"""
            QSplitter::handle {{
                background-color: {COLORS['border']};
            }}
            QSplitter::handle:hover {{
                background-color: {COLORS['accent']};
            }}
        """)
        
        # 拦截列表
        list_widget = QWidget()
        list_layout = QVBoxLayout(list_widget)
        list_layout.setContentsMargins(0, 0, 0, 0)
        
        list_label = QLabel("拦截列表")
        list_label.setStyleSheet(f"font-weight: bold; color: {COLORS['accent']}; font-size: 14px;")
        list_layout.addWidget(list_label)
        
        self.intercept_table = QTableWidget()
        self.intercept_table.setColumnCount(4)
        self.intercept_table.setHorizontalHeaderLabels(["ID", "时间", "方法", "URL"])
        self.intercept_table.setColumnWidth(0, 50)
        self.intercept_table.setColumnWidth(1, 88)  # HH:MM:SS 完整显示
        self.intercept_table.setColumnWidth(2, 60)
        
        header = self.intercept_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.Fixed)
        header.setSectionResizeMode(1, QHeaderView.Fixed)
        header.setSectionResizeMode(2, QHeaderView.Fixed)
        header.setSectionResizeMode(3, QHeaderView.Stretch)
        
        self.intercept_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.intercept_table.setAlternatingRowColors(True)
        self.intercept_table.setEditTriggers(QTableWidget.NoEditTriggers)  # 【修复】禁用编辑，防止双击进入编辑模式
        self.intercept_table.itemClicked.connect(self._on_item_selected)
        # 【v1.4.1】键盘上下选行时详情同步（此前只绑 itemClicked，键盘换行详情不刷新）
        self.intercept_table.itemSelectionChanged.connect(self._sync_selection)
        # 启用右键菜单
        self.intercept_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.intercept_table.customContextMenuRequested.connect(self._on_context_menu)
        
        # 【修复】添加行高和选中样式优化 - 移除选中边框避免覆盖URL
        self.intercept_table.verticalHeader().setDefaultSectionSize(28)
        self.intercept_table.setStyleSheet(f"""
            QTableWidget {{
                background-color: {COLORS['bg_secondary']};
                color: {COLORS['text_primary']};
                border: 1px solid {COLORS['border']};
                gridline-color: {COLORS['border']};
            }}
            QTableWidget::item {{
                padding: 4px 8px;
                border: none;
            }}
            QTableWidget::item:selected {{
                background-color: {COLORS['accent']};
                color: white;
                border: none;
                outline: none;
            }}
            QHeaderView::section {{
                background-color: {COLORS['bg_tertiary']};
                color: {COLORS['text_primary']};
                padding: 8px;
                border: none;
                border-right: 1px solid {COLORS['border']};
                border-bottom: 1px solid {COLORS['border']};
                font-weight: bold;
            }}
        """)
        
        list_layout.addWidget(self.intercept_table)
        
        splitter.addWidget(list_widget)
        
        # 请求详情（可编辑）
        detail_widget = QWidget()
        detail_layout = QVBoxLayout(detail_widget)
        detail_layout.setContentsMargins(0, 0, 0, 0)
        
        detail_label = QLabel("请求详情 (可编辑后放行)")
        detail_label.setStyleSheet(f"font-weight: bold; color: {COLORS['accent']}; font-size: 14px;")
        detail_layout.addWidget(detail_label)
        
        # 【v1.4.1】body 形态提示 + 拦截倒计时（此前 30s 自动放行在 UI 上完全不可见）
        self.body_info_label = QLabel("")
        self.body_info_label.setStyleSheet(
            f"color: {COLORS['warning']}; font-size: 11px; padding: 1px 2px;")
        detail_layout.addWidget(self.body_info_label)

        self.request_edit = QPlainTextEdit()
        self.request_edit.setFont(QFont("Consolas", 10))
        self.highlighter = HTTPHighlighter(self.request_edit.document(), is_request=True)
        detail_layout.addWidget(self.request_edit)
        
        splitter.addWidget(detail_widget)
        
        splitter.setSizes([200, 400])
        
        layout.addWidget(splitter)
    
    def add_intercepted(self, intercepted: InterceptedFlow):
        """添加拦截请求；【v1.4.1】响应挂起复用同一条目（方向列标 ↓）"""
        if getattr(intercepted, "direction", "req") == "resp":
            self._mark_row_as_response(intercepted)
            return
        # 【修复】达到容量上限时淘汰最旧记录，保持 self.intercepted_list 与表格行号对齐
        if len(self.intercepted_list) >= MAX_INTERCEPTS:
            self.intercepted_list.pop(0)
            self.intercept_table.removeRow(0)

        self.intercepted_list.append(intercepted)
        
        row = self.intercept_table.rowCount()
        self.intercept_table.insertRow(row)
        
        id_item = QTableWidgetItem(str(intercepted.id))
        id_item.setData(Qt.UserRole, intercepted)
        self.intercept_table.setItem(row, 0, id_item)
        
        self.intercept_table.setItem(row, 1, QTableWidgetItem(intercepted.timestamp))
        self.intercept_table.setItem(row, 2, QTableWidgetItem(intercepted.method))
        
        url_item = QTableWidgetItem(intercepted.url[:120] + ("…" if len(intercepted.url) > 120 else ""))
        url_item.setToolTip(intercepted.url)
        url_item.setData(Qt.UserRole, intercepted.url)  # 全文存 UserRole，复制/发送不受显示截断影响
        self.intercept_table.setItem(row, 3, url_item)
        
        # 自动选中
        self.intercept_table.selectRow(row)
        self._on_item_selected(self.intercept_table.item(row, 0))
        
        # 【新增】启用放行全部按钮
        self.forward_all_btn.setEnabled(True)
    
    def _mark_row_as_response(self, intercepted: InterceptedFlow):
        """【v1.4.1】响应挂起：更新既有行为响应态（方法列 ↓ 前缀），并刷新详情

        请求未被拦截（无既有行）或行已被清理时，以 "↓ " 前缀新增行——
        direction 保持 "resp"，放行走响应路径。
        """
        for row in range(self.intercept_table.rowCount()):
            it = self.intercept_table.item(row, 0)
            if it and str(it.text()) == str(intercepted.id):
                if intercepted not in self.intercepted_list:
                    self.intercepted_list.append(intercepted)
                self.intercept_table.setItem(
                    row, 2, QTableWidgetItem("↓ " + intercepted.method))
                cur = self.intercept_table.item(self.intercept_table.currentRow(), 0)
                if cur is not None and str(cur.text()) == str(intercepted.id):
                    self._on_item_selected(cur)
                return
        # 无既有行（请求未拦截 / 行已清理）：新增响应行（保持 direction=resp）
        # 【审计 L3】与 add_intercepted 同一容量上限，防止响应行无限增长
        while len(self.intercepted_list) >= MAX_INTERCEPTS:
            self.intercepted_list.pop(0)
            self.intercept_table.removeRow(0)
        if intercepted not in self.intercepted_list:
            self.intercepted_list.append(intercepted)
        row = self.intercept_table.rowCount()
        self.intercept_table.insertRow(row)
        id_item = QTableWidgetItem(str(intercepted.id))
        id_item.setData(Qt.UserRole, intercepted)
        self.intercept_table.setItem(row, 0, id_item)
        self.intercept_table.setItem(row, 1, QTableWidgetItem(intercepted.timestamp))
        self.intercept_table.setItem(row, 2, QTableWidgetItem("↓ " + intercepted.method))
        url_item = QTableWidgetItem(intercepted.url[:120] + ("…" if len(intercepted.url) > 120 else ""))
        url_item.setData(Qt.UserRole, intercepted.url)
        self.intercept_table.setItem(row, 3, url_item)
        self.intercept_table.scrollToBottom()

    def _sync_selection(self):
        """【v1.4.1】选行变化（含键盘上下键）时同步详情与按钮状态"""
        row = self.intercept_table.currentRow()
        if 0 <= row < len(self.intercepted_list):
            self._on_item_selected(self.intercept_table.item(row, 0))

    def _on_item_selected(self, item):
        """选中拦截项

        【v1.4.1 二进制保真】body 优先按严格 UTF-8 解码；失败（二进制体，如
        multipart 文件段）按行折叠为 <binary N bytes> 占位展示（ASCII 结构行原样
        保留），并提示"未修改放行将保留原始字节"。加载文本记入 _loaded_full_text 基线。
        """
        row = item.row() if item is not None else self.intercept_table.currentRow()
        if 0 <= row < len(self.intercepted_list):
            intercepted = self.intercepted_list[row]
            self.current_flow_id = intercepted.id
            import time as _time
            self._selected_at = _time.time()

            # 【v1.4.1 响应拦截】响应挂起条目：编辑器载入响应全文
            #（状态行 + 响应头 + body 折叠/编码探测）
            if getattr(intercepted, "direction", "req") == "resp":
                import time as _time
                self._selected_at = _time.time()
                resp_body = intercepted.response_content or b''
                self._body_segments = None
                self._current_body_encoding = 'utf-8'
                body_is_binary = False
                if resp_body:
                    _has_null = b"\x00" in resp_body[:1024]
                    _strict = None if _has_null else strict_detect_encoding(resp_body)
                    if _strict is None and is_binary_content("", resp_body):
                        body_is_binary = True
                        resp_body_text, self._body_segments = fold_binary_lines(resp_body)
                    else:
                        resp_body_text = detect_text_encoding(resp_body)[0]
                        self._current_body_encoding = _strict or 'utf-8'
                else:
                    resp_body_text = ''
                resp_text = f"HTTP/1.1 {intercepted.resp_status or '200 OK'}\n"
                # 【审计 M5】多值头逐条展开显示（同名多行），放行按行保真重建
                for k, v in (intercepted.response_headers_multi
                             or list(intercepted.response_headers.items())):
                    resp_text += f"{k}: {v}\n"
                if resp_body:
                    resp_text += "\n" + resp_body_text
                self.current_flow_id = intercepted.id
                self._loaded_full_text = resp_text
                self._current_raw_body = resp_body or None
                self._current_body_is_binary = body_is_binary
                self.request_edit.blockSignals(True)
                self.request_edit.setPlainText(resp_text)
                self.request_edit.blockSignals(False)
                self._editor_dirty = False
                _full = self.request_edit.toPlainText()
                _parts = _full.split("\n\n", 1)
                self._editor_body_baseline = _parts[1] if len(_parts) == 2 else ""
                tips = ["响应挂起 · 可编辑状态行/头/body 后放行"]
                if resp_body and body_is_binary:
                    tips.append("二进制响应体已按行折叠（占位行不可编辑）· 未修改放行保留原始字节")
                if intercepted.body_truncated:
                    tips.append("响应超过 2MB 存储上限，仅保留前 2MB（放行时自动取完整字节）")
                self.body_info_label.setText("  ·  ".join(tips))
                # 【审计 L4】与请求分支一致：已放行/超时放行的条目禁用操作按钮
                _rel = getattr(intercepted, "released", False)
                self.forward_btn.setEnabled(not _rel)
                self.drop_btn.setEnabled(not _rel)
                return

            body_is_binary = False
            body_text = ''
            self._body_segments = None
            self._current_body_encoding = 'utf-8'
            if intercepted.content:
                # 【v1.4.1】整体严格编码探测优先：UTF-8/GBK/GB18030 等文本
                # （含中文行）直接按探测编码显示与回写；全部失败（含 null/
                # 魔数/高占比非打印的纯二进制）才按行折叠
                _c = intercepted.content
                # 含 0x00 的体必然是二进制（GBK/UTF-8/big5 等合法文本不含 null；
                # GBK 可能"碰巧"合法解码部分二进制序列，null 优先）
                _has_null = b"\x00" in _c[:1024]
                _strict_enc = None if _has_null else strict_detect_encoding(_c)
                if _strict_enc is None and is_binary_content("", intercepted.content):
                    # 【v1.4.1 折叠】真二进制体：ASCII 结构行原样保留，连续二进制行
                    # 折叠为 <binary N bytes> 占位（不把 latin-1 乱码灌进编辑框）
                    body_is_binary = True
                    body_text, self._body_segments = fold_binary_lines(intercepted.content)
                else:
                    body_text = detect_text_encoding(intercepted.content)[0]
                    self._current_body_encoding = _strict_enc or 'utf-8'

            req_text = f"{intercepted.method} {intercepted.url} HTTP/1.1\n"
            for k, v in (intercepted.headers_multi
                         or list(intercepted.headers.items())):  # 【审计 M5】多值头逐条展开
                req_text += f"{k}: {v}\n"
            if intercepted.content:
                req_text += "\n" + body_text

            self._loaded_full_text = req_text
            self._current_raw_body = intercepted.content or None
            self._current_body_is_binary = body_is_binary
            # 【v1.4.1】"未修改"判定用自维护脏标志（textChanged 置位），不用
            # document().isModified()：setPlainText 会把 modified 清零，且控制字符
            # 归一化使文本比较失效。加载期间屏蔽信号避免误置脏。
            self.request_edit.blockSignals(True)
            self.request_edit.setPlainText(req_text)
            self.request_edit.blockSignals(False)
            self._editor_dirty = False
            # 【v1.4.1】body 段基线取编辑器读回文本（与后续编辑同源、同归一化），
            # 放行时比较可判断"用户是否真的改了 body"。
            _full = self.request_edit.toPlainText()
            _parts = _full.split("\n\n", 1)
            self._editor_body_baseline = _parts[1] if len(_parts) == 2 else ""
            tips = []
            if body_is_binary:
                tips.append("二进制体已按行折叠（<binary N bytes> 占位行不可编辑）· 未修改放行保留原始字节")
            if intercepted.body_truncated:
                tips.append("内容超过 2MB 存储上限，仅保留前 2MB（放行时自动取完整原始字节）")
            if intercepted.modified:
                tips.append("已修改")
            self.body_info_label.setText("  ·  ".join(tips))

            has_sel = self.current_flow_id is not None
            self.to_repeater_btn.setEnabled(has_sel)
            self.to_intruder_btn.setEnabled(has_sel)
            if not intercepted.released:
                self.forward_btn.setEnabled(True)
                self.drop_btn.setEnabled(True)
            else:
                self.forward_btn.setEnabled(False)
                self.drop_btn.setEnabled(False)
    
    def _on_context_menu(self, pos):
        """右键菜单"""
        row = self.intercept_table.indexAt(pos).row()
        if row >= 0:
            self.intercept_table.selectRow(row)
            item = self.intercept_table.item(row, 0)
            if item:
                self._on_item_selected(item)
        
        menu = QMenu(self)
        copy_action = menu.addAction("复制选中行")
        copy_action.setEnabled(row >= 0)
        copy_action.triggered.connect(self._copy_selected_row)
        menu.addSeparator()
        
        send_rep_action = menu.addAction("发送到 Repeater")
        send_int_action = menu.addAction("发送到 Intruder")
        send_scan_action = menu.addAction("发送到扫描器")
        menu.addSeparator()
        forward_action = menu.addAction("放行 (Forward)")
        drop_action = menu.addAction("丢弃 (Drop)")
        send_rep_action.setEnabled(row >= 0)
        send_int_action.setEnabled(row >= 0)
        send_scan_action.setEnabled(row >= 0)
        forward_action.setEnabled(row >= 0)
        drop_action.setEnabled(row >= 0)
        
        action = menu.exec(self.intercept_table.mapToGlobal(pos))
        
        if action == send_rep_action:
            self._send_to_repeater()
        elif action == send_int_action:
            self._send_to_intruder()
        elif action == send_scan_action:
            self._send_to_scanner()
        elif action == forward_action:
            self._forward()
        elif action == drop_action:
            self._drop()

    def _copy_selected_row(self):
        row = self.intercept_table.currentRow()
        if row < 0:
            return
        text = "\t".join((self.intercept_table.item(row, c).text() if self.intercept_table.item(row, c) else "") for c in range(self.intercept_table.columnCount()))
        QApplication.clipboard().setText(text)
    
    def _send_to_repeater(self):
        """发送到 Repeater"""
        row = self.intercept_table.currentRow()
        if row >= 0 and row < len(self.intercepted_list):
            req = self.intercepted_list[row]
            self.send_to_repeater.emit(req.to_dict())
    
    def _send_to_intruder(self):
        """发送到 Intruder"""
        row = self.intercept_table.currentRow()
        if row >= 0 and row < len(self.intercepted_list):
            req = self.intercepted_list[row]
            self.send_to_intruder.emit(req.to_dict())

    def _send_to_scanner(self):
        row = self.intercept_table.currentRow()
        if 0 <= row < len(self.intercepted_list):
            self.send_to_scanner.emit(self.intercepted_list[row].to_dict())
    
    def _forward(self):
        """放行请求 - 【修复】解析编辑器完整请求文本并整体重建（编辑器为完整请求文本，含请求行与头）

        解析结果（method、path、headers dict、body bytes）经 forward_request 传给
        addon.handle_action 全量重建 flow.request，用户对头/路径的修改不再被静默丢弃。
        注意：Qt 文本框会把 CRLF 归一为 \\n，body 重建时转回 \\r\\n 保持 HTTP 语义。
        """
        if self.current_flow_id and self.proxy_thread:
            modified_text = self.request_edit.toPlainText()

            # 【v1.4.1 响应拦截】响应挂起条目走响应放行路径
            _cur = next((f for f in self.intercepted_list
                         if f.id == self.current_flow_id), None)
            if _cur is not None and getattr(_cur, "direction", "req") == "resp":
                self._forward_response_edited(_cur, modified_text)
                return

            # 【v1.4.1 二进制保真】编辑器文本与加载基线一致（未修改）→ 直接沿用
            # 拦截时的原始字节放行，不经文本解析/重建（multipart 等二进制字节级不变）。
            if (self._current_raw_body is not None
                    and not self._editor_dirty):
                # 【v1.4.1】未修改：沿原始字节放行；截断存储时取 flow 内完整字节
                self.proxy_thread.forward_request(
                    self.current_flow_id, None,
                    raw_body=self._full_request_body())
                self._after_forward_gui_update()
                return

            method = None
            path = None
            headers = None
            modified_content = None

            try:
                lines = modified_text.split('\n')
                if lines and lines[0].strip():
                    # 第一行：METHOD 路径 HTTP/1.1（路径可能是完整 URL，addon 侧归一）
                    parts = lines[0].strip().split()
                    if len(parts) >= 2:
                        method = parts[0].upper()
                        path = parts[1]

                    # 后续头行解析为 (k, v) 列表
                    # 【审计 M5】同名多行保留（Set-Cookie 多值保真），addon 按列表重建
                    headers = []
                    body_start = len(lines)
                    for i, line in enumerate(lines[1:], 1):
                        if line.strip() == '':
                            body_start = i + 1
                            break
                        if ':' in line:
                            k, _, v = line.partition(':')
                            headers.append((k.strip(), v.strip()))

                    # 空行之后为 body 段；无空行表示纯头请求，不触碰原 content
                    if body_start < len(lines):
                        body_text = '\n'.join(lines[body_start:])
                        # 编辑器文本为 \n，重建时转回 \r\n
                        _body_bytes_txt = (body_text
                                           .replace('\r\n', '\n')
                                           .replace('\n', '\r\n'))
                        try:
                            # 【v1.4.1】按探测编码回写（GBK/GB18030 等），保持原编码语义
                            modified_content = _body_bytes_txt.encode(
                                self._current_body_encoding or 'utf-8')
                        except UnicodeEncodeError:
                            modified_content = _body_bytes_txt.encode('utf-8', errors='replace')
            except Exception:
                # 解析失败时退回旧行为：仅透传原 content，不重建
                method = None
                path = None
                headers = None
                modified_content = None

            # 【v1.4.1 二进制保真·只改头场景】二进制 body 且编辑后的 body 段与
            # 加载基线一致（body_text 与基线同为编辑器归一化文本，可直接比较）：
            # 头/路径按编辑器重建，body 沿用原始字节——multipart 只改文件名等
            # 场景下文件段字节级不变（QPlainTextEdit 会归一化控制字符，
            # 全量重建二进制 body 必然漂移，此路径绕开重建）。
            if (self._current_body_is_binary
                    and self._current_raw_body is not None
                    and method is not None
                    and getattr(self, '_editor_body_baseline', None) is not None):
                _new_parts = modified_text.split('\n\n', 1)
                _new_body = _new_parts[1] if len(_new_parts) == 2 else ""
                if _new_body == self._editor_body_baseline:
                    # 只改了请求行/头：body 沿用原始字节（截断时取完整字节）
                    self.proxy_thread.forward_request(
                        self.current_flow_id, None,
                        method=method, path=path, headers=headers,
                        raw_body=self._full_request_body())
                    self._after_forward_gui_update()
                    return
                if self._body_segments is not None:
                    # body 段有改动：按折叠分段重建——占位行必须原样（二进制段
                    # 不可编辑），文本行（如 multipart 的 filename 行）改动生效，
                    # 其余字节原样保留。
                    _rebuilt = rebuild_from_folded(_new_body, self._body_segments)
                    if _rebuilt is not None:
                        modified_content = _rebuilt
                    else:
                        # 占位符被改动或行数变化：不重建 body（避免发出坏包），
                        # 头/路径修改仍生效，body 用完整原始字节
                        QMessageBox.warning(
                            self, "二进制段受保护",
                            "二进制段（<binary N bytes> 占位行）不可编辑，或行数被改动。\n"
                            "本次放行仅应用请求行/头的修改，body 保持原始字节。")
                        self.proxy_thread.forward_request(
                            self.current_flow_id, None,
                            method=method, path=path, headers=headers,
                            raw_body=self._full_request_body())
                        self._after_forward_gui_update()
                        return

            self.proxy_thread.forward_request(
                self.current_flow_id, modified_content,
                method=method, path=path, headers=headers,
            )
            self._after_forward_gui_update()

    def _forward_response_edited(self, intercepted: InterceptedFlow,
                                 modified_text: str):
        """【v1.4.1】放行被编辑/未编辑的挂起响应

        编辑器文本 = 状态行 + 响应头 + body（与请求编辑器同套折叠/编码机制）。
        body 未修改：resp_body=None → addon 用 flow.response 原始字节；
        body 修改：二进制体走 rebuild_from_folded 重建（占位行不可编辑），
        文本体按探测编码回写。头/状态行变化总是生效。
        """
        parts = modified_text.split("\n\n", 1)
        head_text = parts[0]
        body_txt = parts[1] if len(parts) == 2 else ""

        status_line = ""
        headers = []  # 【审计 M5】(k, v) 列表：同名多行保留（Set-Cookie 多值保真）
        lines = head_text.split("\n")
        first = lines[0].strip() if lines else ""
        if first.startswith("HTTP/"):
            status_line = first[5:].strip()
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    headers.append((k.strip(), v.strip()))
        else:
            # 缺状态行：整段当头（容忍用户删掉首行）
            status_line = None
            for ln in lines:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    headers.append((k.strip(), v.strip()))

        # body：判定是否修改
        resp_body = None
        if self._editor_dirty and body_txt != self._editor_body_baseline:
            if self._body_segments is not None:
                rebuilt = rebuild_from_folded(body_txt, self._body_segments)
                if rebuilt is None:
                    QMessageBox.warning(
                        self, "二进制段受保护",
                        "二进制段（<binary N bytes> 占位行）不可编辑，或行数被改动。\n"
                        "本次放行仅应用状态行/头的修改，body 保持原始字节。")
                else:
                    resp_body = rebuilt
            else:
                try:
                    resp_body = body_txt.encode(self._current_body_encoding or 'utf-8')
                except UnicodeEncodeError:
                    resp_body = body_txt.encode('utf-8', errors='replace')

        self.proxy_thread.forward_response(
            intercepted.id,
            resp_status=status_line,
            resp_headers=headers or None,
            resp_body=resp_body,
        )
        self._after_forward_gui_update()

    def _after_forward_gui_update(self):
        """【v1.4.1】放行后的 GUI 侧更新（移除行/自动选中下一条/按钮状态），
        供普通放行与未修改直通两条路径共用；含条目已消失（超时放行）的竞态兜底。"""
        # 从列表中移除并获取当前行号
        removed_row = -1
        for i, intercepted in enumerate(self.intercepted_list):
            if intercepted.id == self.current_flow_id:
                intercepted.released = True
                removed_row = i
                self.intercept_table.removeRow(i)
                self.intercepted_list.pop(i)
                break

        # 【竞态修复】current_flow_id 不在列表（如该条已被超时自动放行移除）时
        # 不应停留原状让用户反复点击静默失效——直接清空编辑区并禁用按钮。
        if removed_row < 0:
            self.request_edit.blockSignals(True)
            self.request_edit.clear()
            self.request_edit.blockSignals(False)
            self._editor_dirty = False
            self._loaded_full_text = None
            self._current_raw_body = None
            self.current_flow_id = None
            self.forward_btn.setEnabled(False)
            self.drop_btn.setEnabled(False)
            self.forward_all_btn.setEnabled(
                any(not f.released for f in self.intercepted_list))
            return

        # 【关键修复】自动选择下一个请求
        if self.intercepted_list:
            # 选择下一个请求（如果存在）
            next_row = min(removed_row, len(self.intercepted_list) - 1)
            if next_row >= 0:
                self.intercept_table.selectRow(next_row)
                self._on_item_selected(self.intercept_table.item(next_row, 0))
        else:
            # 没有更多请求，清空编辑区
            self.request_edit.blockSignals(True)
            self.request_edit.clear()
            self.request_edit.blockSignals(False)
            self._editor_dirty = False
            self._loaded_full_text = None
            self._current_raw_body = None
            self.body_info_label.setText("")
            self.current_flow_id = None
            self.forward_btn.setEnabled(False)
            self.drop_btn.setEnabled(False)
            self.forward_all_btn.setEnabled(False)
        self.to_repeater_btn.setEnabled(self.current_flow_id is not None)
        self.to_intruder_btn.setEnabled(self.current_flow_id is not None)

    def _full_request_body(self):
        """【v1.4.1】放行用的完整请求体。

        intercepted.content 在存储时受 MAX_BODY_STORE(2MB) 截断，直接放行会发出
        截断坏包；mitmproxy flow 对象仍持有完整原始字节，优先取用。
        """
        if self.current_flow_id:
            for f in self.intercepted_list:
                if f.id == self.current_flow_id:
                    flow = getattr(f, "_flow", None)
                    if flow is not None:
                        try:
                            full = flow.request.content
                            if full is not None:
                                return full
                        except Exception:
                            pass
                    break
        return self._current_raw_body

    def _mark_editor_dirty(self):
        """【v1.4.1】编辑器内容变化（用户输入）→ 标脏，放行时走重建路径"""
        self._editor_dirty = True

    def _update_countdown(self):
        """【v1.4.1】拦截倒计时：距自动放行的剩余秒数显示在提示条。"""
        if not self.intercepted_list or self._selected_at is None or self.current_flow_id is None:
            return
        import time as _time
        remain = int(INTERCEPT_TIMEOUT - (_time.time() - self._selected_at))
        cur = None
        for f in self.intercepted_list:
            if f.id == self.current_flow_id:
                cur = f
                break
        if cur is None or cur.released:
            return
        base = self.body_info_label.text()
        if "  ·  自动放行倒计时" in base:
            base = base.split("  ·  自动放行倒计时")[0]
        if remain > 0:
            self.body_info_label.setText(
                base + (f"  ·  自动放行倒计时 {remain}s" if base else f"自动放行倒计时 {remain}s"))

    def _drop(self):
        """丢弃请求 - 【修复】自动选择下一个请求"""
        if self.current_flow_id and self.proxy_thread:
            # 【v1.4.1 响应拦截】响应挂起条目丢弃响应
            _cur = next((f for f in self.intercepted_list
                         if f.id == self.current_flow_id), None)
            if _cur is not None and getattr(_cur, "direction", "req") == "resp":
                self.proxy_thread.drop_response(self.current_flow_id)
            else:
                self.proxy_thread.drop_request(self.current_flow_id)

            # 从列表中移除并获取当前行号
            removed_row = -1
            for i, intercepted in enumerate(self.intercepted_list):
                if intercepted.id == self.current_flow_id:
                    intercepted.dropped = True
                    intercepted.released = True
                    removed_row = i
                    self.intercept_table.removeRow(i)
                    self.intercepted_list.pop(i)
                    break

            # 【竞态修复】条目已不在列表（超时移除）时清空编辑区并禁用按钮。
            if removed_row < 0:
                self.request_edit.clear()
                self._loaded_full_text = None
                self._current_raw_body = None
                self.current_flow_id = None
                self.forward_btn.setEnabled(False)
                self.drop_btn.setEnabled(False)
                self.forward_all_btn.setEnabled(
                    any(not f.released for f in self.intercepted_list))
                return

            # 【关键修复】自动选择下一个请求
            if self.intercepted_list:
                # 选择下一个请求（如果存在）
                next_row = min(removed_row, len(self.intercepted_list) - 1)
                if next_row >= 0:
                    self.intercept_table.selectRow(next_row)
                    self._on_item_selected(self.intercept_table.item(next_row, 0))
            else:
                # 没有更多请求，清空编辑区
                self.request_edit.clear()
                self.current_flow_id = None
                self.forward_btn.setEnabled(False)
                self.drop_btn.setEnabled(False)
                self.forward_all_btn.setEnabled(False)
    
    def _forward_all(self):
        """【优化】放行所有拦截的请求 - 使用批量异步处理"""
        if not self.proxy_thread:
            return
        
        # 复制列表避免遍历时修改
        flows_to_forward = [f for f in self.intercepted_list if not f.released]
        
        if not flows_to_forward:
            return
        
        # 【关键修复】批量放行所有请求，立即设置 released 标志
        for intercepted in flows_to_forward:
            intercepted.released = True  # 立即标记为已释放，避免重复处理
            # 【v1.4.1】响应挂起条目原样放行响应；请求条目按原始内容放行
            if getattr(intercepted, "direction", "req") == "resp":
                self.proxy_thread.forward_response(intercepted.id)
            else:
                self.proxy_thread.forward_request(intercepted.id, None)
        
        # 【关键修复】延迟清理表格，给异步事件一些时间处理
        from PySide6.QtCore import QTimer
        QTimer.singleShot(100, self._clean_forwarded_flows)
    
    def _clean_forwarded_flows(self):
        """【修复】清理已放行的流量 - 正确获取对象并比较ID"""
        # 获取所有已释放的流量ID集合
        released_ids = {f.id for f in self.intercepted_list if f.released}
        
        if not released_ids:
            return
        
        # 从后向前删除，避免索引错乱
        rows_to_remove = []
        for row in range(self.intercept_table.rowCount() - 1, -1, -1):
            item = self.intercept_table.item(row, 0)
            if item:
                # 【修复】Qt.UserRole 存储的是 InterceptedFlow 对象，不是ID字符串
                flow_obj = item.data(Qt.UserRole)
                if flow_obj and hasattr(flow_obj, 'id') and flow_obj.id in released_ids:
                    rows_to_remove.append(row)
        
        # 删除标记的行
        for row in rows_to_remove:
            self.intercept_table.removeRow(row)
        
        # 【修复】更新列表 - 只保留未释放的
        self.intercepted_list = [f for f in self.intercepted_list if not f.released]
        
        # 清空编辑区
        self.request_edit.clear()
        self.current_flow_id = None
        self.forward_btn.setEnabled(False)
        self.drop_btn.setEnabled(False)
        
        # 【修复】只有当还有未释放的请求时才禁用放行全部按钮
        has_unreleased = any(not f.released for f in self.intercepted_list)
        self.forward_all_btn.setEnabled(has_unreleased)
    
    def remove_intercepted_flow(self, flow_id: str):
        """【新增】移除指定拦截行 - addon 拦截超时自动放行时经 flow_timeout 信号通知调用

        若被移除的是当前选中项，自动选中下一个（与 _forward 的处理一致）；
        移除非当前项时不打扰用户当前的选择。
        """
        removed_row = -1
        for i, intercepted in enumerate(self.intercepted_list):
            if intercepted.id == flow_id:
                intercepted.released = True
                removed_row = i
                self.intercept_table.removeRow(i)
                self.intercepted_list.pop(i)
                break

        if removed_row < 0 or self.current_flow_id != flow_id:
            return

        if self.intercepted_list:
            next_row = min(removed_row, len(self.intercepted_list) - 1)
            self.intercept_table.selectRow(next_row)
            self._on_item_selected(self.intercept_table.item(next_row, 0))
        else:
            # 没有更多请求，清空编辑区
            self.request_edit.clear()
            self.current_flow_id = None
            self.forward_btn.setEnabled(False)
            self.drop_btn.setEnabled(False)
            self.forward_all_btn.setEnabled(False)

    def clear_intercepted(self):
        """【新增】清空所有拦截的请求"""
        # 丢弃所有未释放的请求
        for intercepted in self.intercepted_list:
            if not intercepted.released and self.proxy_thread:
                self.proxy_thread.drop_request(intercepted.id)
        
        # 清空列表和表格
        self.intercepted_list.clear()
        self.intercept_table.setRowCount(0)
        self.request_edit.clear()
        self.current_flow_id = None
        self.forward_btn.setEnabled(False)
        self.drop_btn.setEnabled(False)
        self.forward_all_btn.setEnabled(False)
