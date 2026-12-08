#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
主窗口 - UploadRanger GUI主界面 v1.3.0
整合upload_forge功能，添加请求/响应查看、Repeater和Intruder功能
"""

import sys
import os
import asyncio
import re
import json
import ssl
from datetime import datetime
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError
from threading import Thread

from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
    QLabel, QLineEdit, QPushButton, QTabWidget, QFormLayout,
    QTextEdit, QProgressBar, QTableWidget, QTableWidgetItem,
    QHeaderView, QGroupBox, QCheckBox, QSpinBox, QSplitter,
    QFileDialog, QComboBox, QMessageBox, QPlainTextEdit, QDialog, QInputDialog,
    QMenu, QFrame, QScrollArea, QListWidget, QListWidgetItem,
    QRadioButton, QButtonGroup,
)
from PySide6.QtCore import Qt, QSize, QTimer, QObject, Signal
from PySide6.QtGui import QKeySequence
from PySide6.QtGui import QColor, QFont, QIcon, QAction
import webbrowser

from .themes.dark_theme import apply_dark_theme, COLORS
from .traffic_viewer import TrafficViewer
# 【v1.4.1 懒加载】ProxyWidget（含 mitmproxy 链 import）延迟到首次切到
# 代理页/首次访问 proxy_widget 属性时加载，缩短主窗口启动时间
from .repeater_widget import RepeaterWidget
from .intruder_widget import IntruderWidget
from .syntax_highlighter import HTTPHighlighter, WebShellHighlighter
from .wizard_widget import QuickScanWizard
from .mcp_widget import MCPPanel


# 导入核心模块

# 【新增】成功状态背景色常量
SUCCESS_BG_COLOR = "#1a3d1a"  # 深绿色背景
VULN_BG_COLOR = "#3d1a3d"    # 深紫色背景（漏洞）


def _mask_secret(value: str) -> str:
    """敏感凭据脱敏：仅保留首字符，其余以 *** 代替（日志常被截图分享）。"""
    value = str(value or "")
    if not value:
        return "***"
    return value[0] + "***"

# 导入核心模块
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import VERSION as CURRENT_VERSION
from core.async_scanner import get_builtin_async_payload_count
from core.async_scanner_worker import AsyncScannerWorker
from core.form_parser import FormParser
from payloads.webshells import WebShellGenerator
from payloads.bypass_payloads import BypassPayloadGenerator
from payloads.polyglots import PolyglotGenerator
from core.models import VulnerabilityFinding, RISK_CRITICAL, RISK_HIGH, RISK_MEDIUM
from core.request_parser import parse_raw_request
from core.magic_bytes import build_magic_content, detect_signature, signatures_for_ui

GITHUB_API_URL = "https://api.github.com/repos/Gentle-bae/UploadRanger/releases/latest"
GITHUB_REPO_URL = "https://github.com/Gentle-bae/UploadRanger"


class _UpdateCheckBridge(QObject):
    """工作线程通过信号把结果投递回 GUI 线程（比 QTimer.singleShot 更可靠）。"""

    succeeded = Signal(str, str)
    failed = Signal(str)


class _PageDiscoverBridge(QObject):
    succeeded = Signal(list)
    failed = Signal(str)


class ExtensionSelectorDialog(QDialog):
    """后缀选择对话框"""
    
    # 所有可用后缀定义
    EXTENSION_GROUPS = {
        "PHP": ["php", "phtml", "php3", "php4", "php5", "phar"],
        "ASP": ["asp", "aspx", "cer", "cdx", "asa"],
        "JSP": ["jsp", "jspx", "jspf", "jspa"],
        "Python": ["py", "py3", "pypi"],
        "Perl": ["pl", "pm"],
        "CGI": ["cgi", "fcgi"],
        "Other": ["jhtml", "shtml", "htm", "html", "svg"],
        # 操作系统级后缀
        "Win系统": ["exe", "dll", "bat", "cmd", "vbs", "ps1", "hta", "scr", "cpl"],
        "Linux": ["sh", "bash", "elf", "so"],
        # 配置文件（安全模式为纯文本）
        "配置": ["htaccess", "user.ini", "ini"],
        # Office文档
        "文档": ["docm", "xlsm", "pptm", "pdf", "rtf", "csv"],
        # 【删除】压缩包已移除（zip、rar、tar、gz、bz2、7z）
    }
    
    def __init__(self, parent=None, initial_exts=None):
        super().__init__(parent)
        self.setWindowTitle("选择测试后缀")
        self.setMinimumWidth(450)
        self.setMinimumHeight(400)
        
        # 默认全选
        if initial_exts is None:
            initial_exts = set()
            for exts in self.EXTENSION_GROUPS.values():
                initial_exts.update(exts)
        
        self.selected_exts = set(initial_exts)
        
        self._setup_ui()
    
    def _setup_ui(self):
        layout = QVBoxLayout(self)
        
        # 说明标签
        info_label = QLabel("选择要测试的文件后缀。已确认成功的后缀将自动跳过。")
        info_label.setStyleSheet("color: #aaa; font-size: 12px;")
        layout.addWidget(info_label)
        
        # 快速操作按钮
        btn_row = QHBoxLayout()
        select_all_btn = QPushButton("全选")
        select_all_btn.setFixedWidth(100)  # 修复按钮显示不全
        select_all_btn.clicked.connect(self._select_all)
        deselect_all_btn = QPushButton("取消全选")
        deselect_all_btn.setFixedWidth(100)  # 修复按钮显示不全
        deselect_all_btn.clicked.connect(self._deselect_all)
        btn_row.addWidget(select_all_btn)
        btn_row.addWidget(deselect_all_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)
        
        # 滚动区域
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll_widget = QWidget()
        scroll_layout = QVBoxLayout(scroll_widget)
        
        # 按语言分组显示
        self.group_widgets = {}
        for group_name, exts in self.EXTENSION_GROUPS.items():
            group_box = QGroupBox(group_name)
            group_layout = QVBoxLayout(group_box)
            
            # 全选/反选按钮
            header_row = QHBoxLayout()
            group_select_all = QPushButton("全选")
            group_select_all.setFixedWidth(80)  # 修复按钮显示不全
            group_select_all.clicked.connect(lambda checked, g=group_name: self._group_select(g))
            header_row.addWidget(group_select_all)
            header_row.addStretch()
            group_layout.addLayout(header_row)
            
            # 后缀复选框网格
            self.group_widgets[group_name] = []
            row_layout = QHBoxLayout()
            row_count = 0
            for ext in exts:
                cb = QCheckBox(ext)
                cb.setChecked(ext in self.selected_exts)
                cb.stateChanged.connect(self._on_ext_changed)
                self.group_widgets[group_name].append(cb)
                row_layout.addWidget(cb)
                row_count += 1
                if row_count >= 4:
                    row_layout.addStretch()
                    group_layout.addLayout(row_layout)
                    row_layout = QHBoxLayout()
                    row_count = 0
            if row_count > 0:
                row_layout.addStretch()
                group_layout.addLayout(row_layout)
            
            scroll_layout.addWidget(group_box)
        
        scroll.setWidget(scroll_widget)
        layout.addWidget(scroll)
        
        # 底部统计和按钮
        bottom_row = QHBoxLayout()
        self.count_label = QLabel()
        self.count_label.setStyleSheet("color: #4fc3f7; font-weight: bold;")
        bottom_row.addWidget(self.count_label)
        bottom_row.addStretch()
        
        ok_btn = QPushButton("确定")
        ok_btn.setFixedWidth(70)
        ok_btn.setDefault(True)
        ok_btn.clicked.connect(self.accept)
        cancel_btn = QPushButton("取消")
        cancel_btn.setFixedWidth(70)
        cancel_btn.clicked.connect(self.reject)
        bottom_row.addWidget(ok_btn)
        bottom_row.addWidget(cancel_btn)
        layout.addLayout(bottom_row)
        
        self._update_count()
    
    def _select_all(self):
        for cbs in self.group_widgets.values():
            for cb in cbs:
                cb.setChecked(True)
    
    def _deselect_all(self):
        for cbs in self.group_widgets.values():
            for cb in cbs:
                cb.setChecked(False)
    
    def _group_select(self, group_name):
        """组内全选"""
        cbs = self.group_widgets.get(group_name, [])
        all_checked = all(cb.isChecked() for cb in cbs)
        for cb in cbs:
            cb.setChecked(not all_checked)
    
    def _on_ext_changed(self):
        self.selected_exts = self.get_selected_extensions()
        self._update_count()
    
    def _update_count(self):
        count = len(self.get_selected_extensions())
        self.count_label.setText(f"已选择 {count} 个后缀")
    
    def get_selected_extensions(self):
        """获取选择的后缀列表"""
        selected = []
        for cbs in self.group_widgets.values():
            for cb in cbs:
                if cb.isChecked():
                    selected.append(cb.text())
        return selected
    
    def get_selected_with_dot(self):
        """获取带点的后缀列表"""
        return ["." + ext for ext in self.get_selected_extensions()]


class WebShellSettingsDialog(QDialog):
    """WebShell设置对话框"""
    
    def __init__(self, parent=None, password="UploadRanger", shell_type="基础eval"):
        super().__init__(parent)
        self.setWindowTitle("WebShell 设置")
        self.setMinimumWidth(350)
        
        self.password = password
        self.shell_type = shell_type
        
        self._setup_ui()
    
    def _setup_ui(self):
        layout = QVBoxLayout(self)
        
        # 说明
        info_label = QLabel("设置渗透测试模式下上传的WebShell参数")
        info_label.setStyleSheet("color: #ff6b6b; font-size: 12px;")
        info_label.setWordWrap(True)
        layout.addWidget(info_label)
        
        # 密码设置
        pwd_layout = QHBoxLayout()
        pwd_layout.addWidget(QLabel("连接密码:"))
        self.password_input = QLineEdit()
        self.password_input.setText(self.password)
        self.password_input.setPlaceholderText("留空使用默认密码")
        self.password_input.setStyleSheet("""
            QLineEdit {
                background-color: #2d2d2d;
                border: 1px solid #444;
                border-radius: 3px;
                padding: 4px 8px;
                color: #00ff00;
            }
        """)
        pwd_layout.addWidget(self.password_input)
        layout.addLayout(pwd_layout)
        
        # Shell类型
        type_layout = QHBoxLayout()
        type_layout.addWidget(QLabel("Shell类型:"))
        self.type_combo = QComboBox()
        self.type_combo.addItems(["基础eval", "Base64免杀", "冰蝎兼容", "蚁剑兼容"])
        if self.shell_type in ["基础eval", "Base64免杀", "冰蝎兼容", "蚁剑兼容"]:
            self.type_combo.setCurrentText(self.shell_type)
        type_layout.addWidget(self.type_combo)
        type_layout.addStretch()
        layout.addLayout(type_layout)
        
        # 类型说明
        type_hint = QLabel("基础eval: 最简单可靠的WebShell\nBase64免杀: 绕过基础检测\n冰蝎兼容: 冰蝎客户端连接\n蚁剑兼容: 蚁剑客户端连接")
        type_hint.setStyleSheet("color: #888; font-size: 11px;")
        type_hint.setWordWrap(True)
        layout.addWidget(type_hint)
        
        layout.addStretch()
        
        # 按钮
        btn_layout = QHBoxLayout()
        btn_layout.addStretch()
        ok_btn = QPushButton("确定")
        ok_btn.setDefault(True)
        ok_btn.clicked.connect(self._on_ok)
        cancel_btn = QPushButton("取消")
        cancel_btn.clicked.connect(self.reject)
        btn_layout.addWidget(ok_btn)
        btn_layout.addWidget(cancel_btn)
        layout.addLayout(btn_layout)
    
    def _on_ok(self):
        self.password = self.password_input.text() or "UploadRanger"
        self.shell_type = self.type_combo.currentText()
        self.accept()
    
    def get_config(self):
        """获取配置"""
        return {
            "password": self.password,
            "type": self.shell_type
        }


class CustomPayloadDialog(QDialog):
    """编辑主扫描器使用的自定义上传 Payload。"""

    def __init__(self, parent=None, payloads=None):
        super().__init__(parent)
        self.setWindowTitle("自定义 Payload")
        self.resize(620, 460)
        self._payloads = [dict(p) for p in (payloads or [])]
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.name_input = QLineEdit()
        self.filename_input = QLineEdit("custom.php")
        self.mime_input = QLineEdit("application/octet-stream")
        self.content_input = QPlainTextEdit()
        self.content_input.setPlaceholderText("上传内容（按 UTF-8 编码；二进制请通过 API 传入 bytes）")
        form.addRow("名称:", self.name_input)
        form.addRow("文件名:", self.filename_input)
        form.addRow("Content-Type:", self.mime_input)
        form.addRow("内容:", self.content_input)
        layout.addLayout(form)
        self.list_widget = QListWidget()
        layout.addWidget(self.list_widget)
        for item in self._payloads:
            self._append_list_item(item)
        row = QHBoxLayout()
        add_btn = QPushButton("添加/更新")
        remove_btn = QPushButton("删除选中")
        add_btn.clicked.connect(self._add_payload)
        remove_btn.clicked.connect(self._remove_payload)
        row.addWidget(add_btn)
        row.addWidget(remove_btn)
        row.addStretch()
        layout.addLayout(row)
        buttons = QHBoxLayout()
        buttons.addStretch()
        ok_btn = QPushButton("确定")
        cancel_btn = QPushButton("取消")
        ok_btn.clicked.connect(self.accept)
        cancel_btn.clicked.connect(self.reject)
        buttons.addWidget(ok_btn)
        buttons.addWidget(cancel_btn)
        layout.addLayout(buttons)
        self.list_widget.currentRowChanged.connect(self._load_row)

    def _append_list_item(self, payload):
        self.list_widget.addItem(f"{payload.get('name') or payload.get('filename')}  [{payload.get('filename')}]")

    def _add_payload(self):
        filename = self.filename_input.text().strip() or "custom.bin"
        item = {
            "name": self.name_input.text().strip() or filename,
            "filename": filename,
            "content_type": self.mime_input.text().strip() or "application/octet-stream",
            "content": self.content_input.toPlainText(),
            "enabled": True,
            "priority": 100,
        }
        row = self.list_widget.currentRow()
        if row >= 0:
            self._payloads[row] = item
            self.list_widget.item(row).setText(f"{item['name']}  [{filename}]")
        else:
            self._payloads.append(item)
            self._append_list_item(item)
        self.name_input.clear()
        self.content_input.clear()
        self.list_widget.clearSelection()

    def _remove_payload(self):
        row = self.list_widget.currentRow()
        if row >= 0:
            self.list_widget.takeItem(row)
            self._payloads.pop(row)

    def _load_row(self, row):
        if row < 0 or row >= len(self._payloads):
            return
        item = self._payloads[row]
        self.name_input.setText(str(item.get("name") or ""))
        self.filename_input.setText(str(item.get("filename") or "custom.bin"))
        self.mime_input.setText(str(item.get("content_type") or "application/octet-stream"))
        content = item.get("content", b"")
        self.content_input.setPlainText(content.decode("utf-8", errors="replace") if isinstance(content, bytes) else str(content))

    def get_payloads(self):
        return [dict(p) for p in self._payloads]


class CopyableTableWidget(QTableWidget):
    """支持复制选中行/单元格的通用表格。"""
    def keyPressEvent(self, event):
        if event.matches(QKeySequence.StandardKey.Copy):
            self.copy_selection()
            return
        super().keyPressEvent(event)

    def copy_selection(self):
        ranges = self.selectedRanges()
        if not ranges:
            return
        rows = sorted({row for r in ranges for row in range(r.topRow(), r.bottomRow() + 1)})
        cols = sorted({col for r in ranges for col in range(r.leftColumn(), r.rightColumn() + 1)})
        if self.selectionBehavior() == QTableWidget.SelectionBehavior.SelectRows:
            cols = list(range(self.columnCount()))
        text = "\n".join("\t".join((self.item(row, col).text() if self.item(row, col) else "") for col in cols) for row in rows)
        QApplication.clipboard().setText(text)

    def contextMenuEvent(self, event):
        menu = QMenu(self)
        action = menu.addAction("复制选中内容")
        action.setEnabled(bool(self.selectedRanges()))
        action.triggered.connect(self.copy_selection)
        menu.exec(event.globalPos())


class ResultsTable(CopyableTableWidget):
    """扫描结果表格 - 显示所有测试结果"""
    
    # 信号定义 - 用于发送到Repeater/Intruder/Diff
    send_to_repeater = Signal(dict)
    send_to_intruder = Signal(dict)
    
    def __init__(self):
        super().__init__()
        self.setColumnCount(7)  # 【新增】增加验证状态列
        self.setHorizontalHeaderLabels(["文件名", "类型", "状态码", "状态", "概率", "验证状态", "路径"])
        
        self.setColumnWidth(0, 180)
        self.setColumnWidth(1, 120)
        self.setColumnWidth(2, 60)
        self.setColumnWidth(3, 60)
        self.setColumnWidth(4, 60)
        self.setColumnWidth(5, 80)  # 【新增】验证状态列
        self.setColumnWidth(6, 250)
        
        header = self.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.Fixed)
        header.setSectionResizeMode(1, QHeaderView.Fixed)
        header.setSectionResizeMode(2, QHeaderView.Fixed)
        header.setSectionResizeMode(3, QHeaderView.Fixed)
        header.setSectionResizeMode(4, QHeaderView.Fixed)
        header.setSectionResizeMode(5, QHeaderView.Fixed)  # 【新增】验证状态列
        header.setSectionResizeMode(6, QHeaderView.Stretch)
        
        self.verticalHeader().setVisible(False)
        self.setSelectionBehavior(QTableWidget.SelectRows)
        self.setEditTriggers(QTableWidget.NoEditTriggers)  # 【修复】禁用编辑
        self.setAlternatingRowColors(True)
        
        # 【修复】添加表格样式，移除选中边框
        self.setStyleSheet(f"""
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
        
        # 存储所有结果
        self.results = []
        
        # 【新增】右键菜单
        self.setContextMenuPolicy(Qt.CustomContextMenu)
        self.customContextMenuRequested.connect(self._show_context_menu)
    
    def clear_results(self):
        """清空结果"""
        self.setRowCount(0)
        self.results = []
    
    def add_result(self, result: dict):
        """添加扫描结果"""
        self.results.append(result)
        row = self.rowCount()
        self.insertRow(row)
        
        # 提前获取状态标志（用于后续的颜色设置）
        is_success = result.get('is_success', False)
        is_vulnerability = result.get('is_vulnerability', False)
        
        # === 创建所有 item ===
        
        # 第0列：文件名 - 根据状态设置醒目前景色
        filename_item = QTableWidgetItem(result.get('filename', 'Unknown'))
        filename_item.setData(Qt.UserRole, result)
        if is_vulnerability:
            filename_item.setForeground(QColor("#ffffff"))
            font = filename_item.font()
            font.setBold(True)
            filename_item.setFont(font)
        elif is_success:
            filename_item.setForeground(QColor("#00ff00"))
        
        # 第1列：类型
        type_item = QTableWidgetItem(result.get('payload_type', 'Unknown'))
        
        # 第2列：状态码
        status_code = result.get('status_code', 0)
        status_item = QTableWidgetItem(str(status_code))
        verification_url = result.get('verification_url') or ''
        if verification_url:
            status_item.setToolTip(f"上传直接响应: HTTP {status_code}\n文件验证 URL: {verification_url}\n验证状态: 已通过")
        elif result.get('is_redirect') or 300 <= status_code < 400:
            status_item.setToolTip("上传接口返回重定向；仅凭 3xx 不判定成功，需文件访问验证")
        if 200 <= status_code < 300:
            status_item.setForeground(QColor(COLORS['success']))
        elif 300 <= status_code < 400:
            status_item.setForeground(QColor(COLORS['warning']))
        elif 400 <= status_code < 500:
            status_item.setForeground(QColor(COLORS['danger']))
        elif 500 <= status_code:
            status_item.setForeground(QColor("#ff6b6b"))
        
        # 第3列：状态文本
        verified_upload = bool(
            result.get('verified_upload') or result.get('verified_execution') or result.get('verification_url')
        )
        status_text = "已验证" if verified_upload else ("待验证" if is_success else "失败")
        status_text_item = QTableWidgetItem(status_text)
        reasons = result.get('decision_reasons', []) or []
        if reasons:
            status_text_item.setToolTip("\n".join([f"- {r}" for r in reasons]))
        if is_success:
            status_text_item.setForeground(QColor(COLORS['success']))
        else:
            status_text_item.setForeground(QColor(COLORS['text_secondary']))
        
        # 第4列：概率
        prob = result.get('success_probability', 0)
        prob_item = QTableWidgetItem(f"{prob}%")
        if prob >= 70:
            prob_item.setForeground(QColor(COLORS['success']))
        elif prob >= 40:
            prob_item.setForeground(QColor(COLORS['warning']))
        else:
            prob_item.setForeground(QColor(COLORS['danger']))
        confidence_level = result.get('confidence_level', 'low')
        prob_item.setToolTip(f"置信度: {confidence_level}")
        
        # 【新增】第5列：验证状态
        verification = result.get('verification', {}) or {}
        verify_status = verification.get('status', 'N/A')
        verify_verified = bool(verification.get('verified', False) or verified_upload)
        
        if verify_verified:
            verify_text = "已验证"
            verify_color = COLORS['success']
        elif verify_status == 'error':
            verify_text = "错误"
            verify_color = COLORS['danger']
        elif verify_status == 'no_path':
            verify_text = "无路径"
            verify_color = COLORS['text_secondary']
        else:
            verify_text = "未验证"
            verify_color = COLORS['text_secondary']
        
        verify_item = QTableWidgetItem(verify_text)
        verify_item.setForeground(QColor(verify_color))
        
        # 添加验证详情tooltip
        verify_tooltip = f"状态: {verify_status}\n"
        if verification.get('execution_confirmed'):
            verify_tooltip += "执行: 已确认执行\n"
            verify_tooltip += f"输出: {verification.get('execution_output', 'N/A')[:50]}"
        if verification.get('error'):
            verify_tooltip += f"错误: {verification.get('error')}"
        attempts = result.get('verification_attempts', []) or []
        if attempts:
            verify_tooltip += "\n验证尝试:"
            for attempt in attempts[:5]:
                status = attempt.get('status_code', 'ERR')
                evidence = "字节匹配" if attempt.get('content_match') else (
                    "标记匹配" if attempt.get('marker_match') else "未匹配"
                )
                verify_tooltip += f"\n{status} {attempt.get('url', '')} ({evidence})"
        verify_item.setToolTip(verify_tooltip)
        
        # 第6列：路径
        path = result.get('path_leaked') or ''
        path_item = QTableWidgetItem(path)
        path_item.setToolTip(path)
        
        # === 先添加所有 item 到表格 ===
        self.setItem(row, 0, filename_item)
        self.setItem(row, 1, type_item)
        self.setItem(row, 2, status_item)
        self.setItem(row, 3, status_text_item)
        self.setItem(row, 4, prob_item)
        self.setItem(row, 5, verify_item)  # 【新增】验证状态
        self.setItem(row, 6, path_item)
        
        # === 统一设置整行背景色（现在所有 item 都已存在） ===
        # 【修复】禁用交替行颜色，避免覆盖我们的自定义背景色
        self.setAlternatingRowColors(False)
        
        if is_vulnerability:
            bg_color = QColor(VULN_BG_COLOR)
            for col in range(self.columnCount()):
                self.item(row, col).setBackground(bg_color)
        elif is_success:
            bg_color = QColor(SUCCESS_BG_COLOR)
            for col in range(self.columnCount()):
                self.item(row, col).setBackground(bg_color)
        else:
            # 【修复】为普通行设置默认背景色
            for col in range(self.columnCount()):
                self.item(row, col).setBackground(QColor(COLORS['bg_secondary']))
        
        # 滚动到最新行
        self.scrollToBottom()
    
    def _show_context_menu(self, position):
        """显示右键菜单"""
        menu = QMenu(self)
        copy_action = menu.addAction("复制选中内容")
        copy_action.setEnabled(bool(self.selectedRanges()))
        copy_action.triggered.connect(self.copy_selection)
        menu.addSeparator()
        
        # 注意：扫描结果不提供 Repeater/Intruder 发送，因为请求响应数据不完整
        # 如需测试，请使用 Traffic 标签页中的完整请求
        
        menu.exec(self.viewport().mapToGlobal(position))
    
    def _get_selected_result(self):
        """获取当前选中的结果"""
        selected = self.selectedItems()
        if not selected:
            return None
        row = selected[0].row()
        item = self.item(row, 0)
        if item is None:
            return None
        return item.data(Qt.UserRole)
    
    def _send_result_to_repeater(self):
        """发送结果到Repeater"""
        result = self._get_selected_result()
        if result:
            self.send_to_repeater.emit(result)
    
    def _send_result_to_intruder(self):
        """发送结果到Intruder"""
        result = self._get_selected_result()
        if result:
            self.send_to_intruder.emit(result)


class FindingsTable(CopyableTableWidget):
    """漏洞发现表格"""
    
    def __init__(self):
        super().__init__()
        self.setColumnCount(5)
        self.setHorizontalHeaderLabels(["漏洞名称", "风险等级", "置信度", "Payload", "URL"])
        
        self.setColumnWidth(0, 250)
        self.setColumnWidth(1, 80)
        self.setColumnWidth(2, 80)
        self.setColumnWidth(3, 150)
        
        header = self.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.Stretch)
        header.setSectionResizeMode(4, QHeaderView.Stretch)
        
        self.verticalHeader().setVisible(False)
        self.setSelectionBehavior(QTableWidget.SelectRows)
        self.setEditTriggers(QTableWidget.NoEditTriggers)  # 【修复】禁用编辑
        self.setAlternatingRowColors(True)
        self.setContextMenuPolicy(Qt.DefaultContextMenu)
        
        # 【修复】添加表格样式，移除选中边框
        self.setStyleSheet(f"""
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
    
    def clear_results(self):
        self.setRowCount(0)
    
    def add_finding(self, finding: VulnerabilityFinding):
        row = self.rowCount()
        self.insertRow(row)
        
        # 漏洞名称
        name_item = QTableWidgetItem(finding.name)
        name_item.setData(Qt.UserRole, finding)
        self.setItem(row, 0, name_item)
        
        # 风险等级
        risk_item = QTableWidgetItem(finding.risk_level)
        if finding.risk_level == RISK_CRITICAL:
            risk_item.setForeground(QColor("#ff4757"))
        elif finding.risk_level == RISK_HIGH:
            risk_item.setForeground(QColor(COLORS['danger']))
        elif finding.risk_level == RISK_MEDIUM:
            risk_item.setForeground(QColor(COLORS['warning']))
        self.setItem(row, 1, risk_item)
        
        # 置信度
        self.setItem(row, 2, QTableWidgetItem(finding.confidence))
        
        # Payload
        payload_item = QTableWidgetItem(finding.payload)
        payload_item.setToolTip(finding.payload)
        self.setItem(row, 3, payload_item)
        
        # URL
        url_item = QTableWidgetItem(finding.url)
        url_item.setToolTip(finding.url)
        self.setItem(row, 4, url_item)
        
        self.scrollToBottom()


class DetailViewer(QPlainTextEdit):
    """带语法高亮的详情查看器"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFont(QFont("Consolas", 10))
        self.setReadOnly(True)
        self.setStyleSheet(f"""
            QPlainTextEdit {{
                background-color: {COLORS['bg_secondary']};
                color: {COLORS['text_primary']};
                border: 1px solid {COLORS['border']};
                border-radius: 4px;
                padding: 8px;
            }}
        """)
        # 添加语法高亮
        self.highlighter = HTTPHighlighter(self.document(), is_request=False)


class PayloadEditor(QPlainTextEdit):
    """Payload编辑器 - 支持WebShell语法高亮"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFont(QFont("Consolas", 10))
        self.setStyleSheet(f"""
            QPlainTextEdit {{
                background-color: {COLORS['bg_secondary']};
                color: {COLORS['text_primary']};
                border: 1px solid {COLORS['border']};
                border-radius: 4px;
                padding: 8px;
            }}
        """)
        # 添加语法高亮
        self.highlighter = WebShellHighlighter(self.document())


class MainWindow(QMainWindow):
    """主窗口类"""
    
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"UploadRanger - 文件上传漏洞测试工具 {CURRENT_VERSION}")
        self.resize(1315, 875)
        self.setMinimumSize(1200, 700)
        
        # 加载图标
        self._load_icon()
        
        # 初始化组件
        self.worker = None
        self._scan_proxy_config = None  # 本次扫描使用的上游代理（ProxyConfig），供日志/复核
        self._scan_stop_requested = False
        self._scan_progress_current = 0
        self._scan_progress_total = 0
        self._scan_resume_index = 0
        self._scan_resume_order_sig = ""  # 续扫顺序签名（防指纹变化导致索引错位）
        self._resume_requested = False
        self.shell_generator = WebShellGenerator()
        self.bypass_generator = BypassPayloadGenerator()
        self.polyglot_generator = PolyglotGenerator()
        
        # 【新增】WebShell配置（渗透测试模式用）
        self._webshell_config = {
            "password": "UploadRanger",
            "type": "基础eval"
        }
        
        # 【新增】Diff对比功能 - 基准响应存储
        self.baseline_response = None
        
        # 【修复】主题应用移入实例化:此前只在 run_gui() 调用 apply_dark_theme,
        # 任何绕过 run_gui 的实例化(测试/嵌入/二次实例化)都是无主题灰色界面,
        # 造成"我启动是灰色、用户 bat 启动是紫色"的分裂假象。setStyleSheet 幂等。
        apply_dark_theme(QApplication.instance())
        self._create_ui()
        # 深色标题栏只应用一次的标记(showEvent 里使用)
        self._dark_titlebar_applied = False

        # 【修复 P2】一次性资源只建一次：此前放在 showEvent 里，每次显示窗口
        # （最小化恢复/切虚拟桌面都会触发）都会新建 bridge/定时器并重复赋值
        # closeEvent，parent=self 的对象常驻累积。
        self._update_bridge = _UpdateCheckBridge(self)
        self._update_bridge.succeeded.connect(self._on_update_check_succeeded)
        self._update_bridge.failed.connect(self._on_update_check_failed)
        self._update_watchdog = QTimer(self)
        self._update_watchdog.setSingleShot(True)
        self._update_watchdog.timeout.connect(self._on_update_check_timeout)

        self._discover_bridge = _PageDiscoverBridge(self)
        self._discover_bridge.succeeded.connect(self._on_discover_uploads_succeeded)
        self._discover_bridge.failed.connect(self._on_discover_uploads_failed)

        # 关闭事件走统一入口（原为实例属性赋值，改在 __init__ 一次性绑定）
        self.closeEvent = self._on_close_event

    def showEvent(self, event):
        """窗口显示后把系统标题栏切为深色(浅色系统下白标题栏与深色界面割裂,grab 截图不可见)"""
        super().showEvent(event)
        if not self._dark_titlebar_applied:
            try:
                from .themes.dark_theme import enable_dark_title_bar
                if enable_dark_title_bar(self):
                    self._dark_titlebar_applied = True
            except Exception:
                pass
    
    def _load_icon(self):
        """加载应用图标（源码目录 / PyInstaller _internal / exe 同级三路回退）"""
        candidates = []
        # 1) 源码树: 项目根/assets
        candidates.append(os.path.join(os.path.dirname(os.path.dirname(__file__)), "assets"))
        # 2) PyInstaller 打包: 模块位于 _internal 下,资源同样收集到 _internal/assets
        if getattr(sys, "frozen", False):
            meipass = getattr(sys, "_MEIPASS", None)
            if meipass:
                candidates.append(os.path.join(meipass, "assets"))
            candidates.append(os.path.join(os.path.dirname(sys.executable), "assets"))
        # 3) exe 同级目录(build_exe.py 保留的同级资源副本)
        candidates.append(os.path.join(os.getcwd(), "assets"))
        for assets_dir in candidates:
            for filename in ("icon.ico", "icon.png"):
                icon_path = os.path.join(assets_dir, filename)
                if os.path.exists(icon_path):
                    icon = QIcon(icon_path)
                    if not icon.isNull():
                        self.setWindowIcon(icon)
                        QApplication.instance().setWindowIcon(icon)  # 全局兜底(对话框等)
                        return

    def _on_close_event(self, event):
        """窗口关闭前停止所有后台线程 - 修复卡顿问题"""
        # 【修复】先断开标签页切换信号，避免关闭时触发不必要的回调
        try:
            if hasattr(self, 'tabs') and self.tabs:
                self.tabs.currentChanged.disconnect(self._on_tab_changed)
        except Exception:
            pass
        
        self._log("正在关闭应用程序，停止所有后台线程...")
        
        try:
            # 1. 停止扫描worker线程 - 【修复】协作式停止，绝不 terminate：
            #    terminate 会绕过 finally 块，asyncio 事件循环不关闭、RawHTTPClient socket 泄露
            if hasattr(self, 'worker') and self.worker:
                if self.worker.isRunning():
                    self._log("正在停止扫描worker线程...")
                    self.worker.stop()
                    if not self.worker.wait(5000):
                        self._log("停止超时,可能有在途请求")
                    self.worker = None
            
            # 2. 停止代理线程（懒加载：仅在已真实构建时）
            if self._proxy_widget is not None:
                self._log("正在停止代理线程...")
                try:
                    self._proxy_widget.stop_proxy()
                except Exception:
                    pass
            
            # 3. 停止Repeater和Intruder中的worker - 【修复】一律协作式停止
            if hasattr(self, 'mcp_panel') and self.mcp_panel:
                self.mcp_panel.shutdown()

            try:
                if hasattr(self, 'repeater') and self.repeater:
                    for i in range(self.repeater.content_stack.count()):
                        tab = self.repeater.content_stack.widget(i)
                        worker = getattr(tab, 'worker', None)
                        if worker:
                            worker.stop()
                            if not worker.wait(5000):
                                self._log("停止超时,可能有在途请求")
            except Exception:
                pass
            
            try:
                if hasattr(self, 'intruder') and self.intruder:
                    for i in range(self.intruder.content_stack.count()):
                        tab = self.intruder.content_stack.widget(i)
                        worker = getattr(tab, 'worker', None)
                        if worker:
                            worker.stop()
                            if not worker.wait(5000):
                                self._log("停止超时,可能有在途请求")
                    # 关标签时移交到容器的运行中 worker 也要一并停止
                    for worker in list(getattr(self.intruder, '_running_workers', ())):
                        try:
                            worker.stop()
                            if not worker.wait(5000):
                                self._log("停止超时,可能有在途请求")
                        except Exception:
                            pass
            except Exception:
                pass
            
            # 4. 停止任何定时器
            if hasattr(self, '_update_watchdog') and self._update_watchdog:
                self._update_watchdog.stop()
            
            self._log("所有后台线程已停止")
            
        except Exception as e:
            print(f"[MainWindow] 关闭时出错: {e}")
        
        # 【修复】接受关闭事件，强制退出
        event.accept()
        # 【修复】强制退出应用程序
        from PySide6.QtWidgets import QApplication
        QApplication.instance().quit()
    
    def _create_ui(self):
        """创建UI界面"""
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        
        main_layout = QVBoxLayout(central_widget)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)
        
        # 创建标题栏
        self._create_header(main_layout)
        
        # 创建标签页
        self._create_tabs(main_layout)
        
        # 创建状态栏
        self._create_status_bar()
    
    def _create_header(self, parent_layout):
        """创建标题栏"""
        header = QWidget()
        header.setFixedHeight(60)
        header.setStyleSheet(f"background-color: {COLORS['bg_secondary']}; border-bottom: 2px solid {COLORS['accent']};")
        
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(20, 0, 20, 0)
        
        title_label = QLabel("UploadRanger")
        title_label.setStyleSheet(f"font-size: 24px; font-weight: bold; color: {COLORS['accent']};")
        header_layout.addWidget(title_label)
        
        subtitle = QLabel("文件上传漏洞测试工具")
        subtitle.setStyleSheet(f"color: {COLORS['text_secondary']}; margin-left: 10px; font-size: 14px;")
        header_layout.addWidget(subtitle)
        
        header_layout.addStretch()
        
        header_wiz = QPushButton("扫描向导")
        header_wiz.setFixedHeight(32)
        header_wiz.setToolTip("打开快速向导，填写上传 URL 与参数（与扫描页「快速向导」相同）")
        header_wiz.setCursor(Qt.PointingHandCursor)
        header_wiz.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLORS['bg_tertiary']};
                color: {COLORS['text_primary']};
                border: 1px solid {COLORS['border']};
                border-radius: 4px;
                padding: 4px 12px;
            }}
            QPushButton:hover {{
                background-color: {COLORS['accent']};
                color: white;
            }}
        """)
        header_wiz.clicked.connect(self._open_scan_wizard)
        header_layout.addWidget(header_wiz)
        
        # 检查更新按钮
        self.check_update_btn = QPushButton("检查更新")
        self.check_update_btn.setFixedHeight(32)
        self.check_update_btn.setToolTip("检查GitHub最新版本")
        self.check_update_btn.setCursor(Qt.PointingHandCursor)
        self.check_update_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLORS['bg_tertiary']};
                color: {COLORS['text_primary']};
                border: 1px solid {COLORS['border']};
                border-radius: 4px;
                padding: 4px 12px;
            }}
            QPushButton:hover {{
                background-color: #4CAF50;
                color: white;
                border-color: #4CAF50;
            }}
        """)
        self.check_update_btn.clicked.connect(self._check_for_updates)
        header_layout.addWidget(self.check_update_btn)
        
        # GitHub按钮
        self.github_btn = QPushButton("GitHub")
        self.github_btn.setFixedHeight(32)
        self.github_btn.setToolTip("访问GitHub项目主页")
        self.github_btn.setCursor(Qt.PointingHandCursor)
        self.github_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLORS['bg_tertiary']};
                color: {COLORS['text_primary']};
                border: 1px solid {COLORS['border']};
                border-radius: 4px;
                padding: 4px 12px;
                font-weight: bold;
            }}
            QPushButton:hover {{
                background-color: {COLORS['accent']};
                color: white;
                border-color: {COLORS['accent']};
            }}
        """)
        self.github_btn.clicked.connect(self._open_github)
        header_layout.addWidget(self.github_btn)
        
        version = QLabel(f"v{CURRENT_VERSION}")
        version.setStyleSheet(f"color: {COLORS['text_secondary']}; margin-right: 15px; margin-left: 10px;")
        header_layout.addWidget(version)
        
        author = QLabel("by bae")
        author.setStyleSheet(f"color: {COLORS['accent']}; font-weight: bold;")
        header_layout.addWidget(author)
        
        parent_layout.addWidget(header)
    
    def reset_tabs(self):
        """重置标签页 - 用于修复标签页消失问题"""
        try:
            # 使用安全的方式记录日志
            reset_msg = "正在重置标签页..."
            print(f"[UploadRanger] {reset_msg}")
            if hasattr(self, 'log_text') and self.log_text:
                self.log_text.append(f"[{datetime.now().strftime('%H:%M:%S')}] {reset_msg}")
            
            current_index = self.tabs.currentIndex()

            # 【修复】重置前先停扫描 worker：否则旧 worker 成孤儿继续发
            # result/traffic 信号，把旧扫描数据灌进重建后的全新表格
            old_worker = getattr(self, 'worker', None)
            if old_worker is not None:
                try:
                    old_worker.stop()
                    if not old_worker.wait(3000):
                        self._log("警告: 重置界面时扫描线程停止超时，可能有在途请求")
                except Exception:
                    pass
                self.worker = None
                self._scan_finished_handled = False
                self.start_btn.setEnabled(True)
                self.stop_btn.setEnabled(False)

            # 【修复】先停止旧组件的后台资源：旧代理线程（mitmproxy）若仍在监听会误导用户，
            # 旧 MCP 面板持有的 QProcess 也要一并回收
            old_proxy = self._proxy_widget
            if old_proxy is not None:
                try:
                    old_proxy.stop_proxy()
                except Exception:
                    pass
            old_mcp = getattr(self, 'mcp_panel', None)
            if old_mcp is not None:
                for method_name in ('shutdown', 'stop_server', 'stop'):
                    stop_fn = getattr(old_mcp, method_name, None)
                    if callable(stop_fn):
                        try:
                            stop_fn()
                        except Exception:
                            pass
                        break
            
            # 清除所有标签页（removeTab 只摘标签，必须 deleteLater 释放整套页面树）
            old_widgets = [self.tabs.widget(i) for i in range(self.tabs.count())]
            while self.tabs.count() > 0:
                self.tabs.removeTab(0)
            for old_widget in old_widgets:
                if old_widget is None:
                    continue
                try:
                    old_widget.deleteLater()
                except Exception:
                    pass
            
            # 重新创建所有标签页（懒加载状态复位；代理页与启动一致延迟构建）
            self._proxy_widget = None
            self._proxy_tab_loaded = False
            self._create_scan_tab()
            self._create_traffic_tab()
            self._create_proxy_placeholder()
            self._create_repeater_tab()
            self._create_intruder_tab()
            self._create_payload_tab()
            self._create_bypass_tab()
            self._create_polyglot_tab()
            self._create_logs_tab()
            self._create_mcp_tab()
            self._create_about_tab()
            
            # 恢复之前的选中状态
            if current_index < self.tabs.count():
                self.tabs.setCurrentIndex(current_index)
            
            success_msg = "标签页重置完成"
            print(f"[UploadRanger] {success_msg}")
            if hasattr(self, 'log_text') and self.log_text:
                self.log_text.append(f"[{datetime.now().strftime('%H:%M:%S')}] {success_msg}")
            
        except Exception as e:
            error_msg = f"重置标签页失败: {str(e)}"
            print(f"[UploadRanger] {error_msg}")
            if hasattr(self, 'log_text') and self.log_text:
                self.log_text.append(f"[{datetime.now().strftime('%H:%M:%S')}] {error_msg}")
            QMessageBox.warning(self, "重置失败", f"标签页重置失败: {str(e)}")
    
    def _check_for_updates(self):
        """检查 GitHub 最新版本（工作线程仅发信号，避免界面永久停在「检查中」）。"""
        if self.check_update_btn.text() == "检查中...":
            return
        self.check_update_btn.setEnabled(False)
        self.check_update_btn.setText("检查中...")
        self._update_watchdog.start(20000)

        bridge = self._update_bridge
        ua_ver = CURRENT_VERSION

        def fetch_version():
            err = None
            latest_version = ""
            download_url = GITHUB_REPO_URL
            try:
                req = Request(
                    GITHUB_API_URL,
                    headers={"User-Agent": f"UploadRanger/{ua_ver}"},
                )
                ctx = ssl.create_default_context()
                with urlopen(req, timeout=12, context=ctx) as response:
                    raw = response.read()
                data = json.loads(raw.decode("utf-8"))
                latest_version = (data.get("tag_name") or "").lstrip("v")
                download_url = data.get("html_url") or GITHUB_REPO_URL
                if not latest_version:
                    err = "GitHub API 未返回有效 tag_name"
            except (URLError, HTTPError, json.JSONDecodeError, OSError, ValueError) as e:
                err = str(e)
            except Exception as e:
                err = str(e)
            if err:
                bridge.failed.emit(err)
            else:
                bridge.succeeded.emit(latest_version, download_url)

        Thread(target=fetch_version, daemon=True).start()

    def _on_update_check_succeeded(self, latest_version: str, download_url: str):
        self._update_watchdog.stop()
        if self.check_update_btn.text() != "检查中...":
            return
        self._show_update_result(latest_version, download_url)

    def _on_update_check_failed(self, error_msg: str):
        self._update_watchdog.stop()
        if self.check_update_btn.text() != "检查中...":
            return
        self._show_update_error(error_msg)

    def _on_update_check_timeout(self):
        if self.check_update_btn.text() != "检查中...":
            return
        self.check_update_btn.setEnabled(True)
        self.check_update_btn.setText("检查更新")
        QMessageBox.warning(
            self,
            "检查更新超时",
            "请求超过 20 秒未完成。\n请检查网络、系统代理或防火墙；若使用抓包代理，请尝试暂时关闭后再检查。",
        )
    
    def _show_update_result(self, latest_version: str, download_url: str):
        """【修复】在主线程安全显示版本更新结果"""
        self.check_update_btn.setEnabled(True)
        self.check_update_btn.setText("检查更新")

        if not (latest_version or "").strip():
            QMessageBox.warning(
                self,
                "检查更新",
                "未能解析远程版本号，请到 GitHub Release 页面手动查看。",
            )
            return
        
        if self._compare_versions(latest_version, CURRENT_VERSION) > 0:
            msg_box = QMessageBox(self)
            msg_box.setWindowTitle("发现新版本")
            msg_box.setIcon(QMessageBox.Information)
            msg_box.setText(f"当前版本: v{CURRENT_VERSION}\n最新版本: v{latest_version}")
            msg_box.setInformativeText("是否前往GitHub下载最新版本？")
            msg_box.setStandardButtons(QMessageBox.Yes | QMessageBox.No)
            msg_box.setDefaultButton(QMessageBox.Yes)
            if msg_box.exec() == QMessageBox.Yes:
                webbrowser.open(download_url)
        else:
            QMessageBox.information(
                self, 
                "已是最新版本", 
                f"当前版本 v{CURRENT_VERSION} 已是最新版本！"
            )
    
    def _show_update_error(self, error_msg: str):
        """【修复】在主线程安全显示版本更新错误"""
        self.check_update_btn.setEnabled(True)
        self.check_update_btn.setText("检查更新")
        QMessageBox.warning(
            self,
            "检查更新失败",
            f"无法检查更新:\n{error_msg}\n\n请检查网络连接后重试。"
        )
    
    def _compare_versions(self, v1: str, v2: str) -> int:
        """
        比较两个版本号
        返回: 1 if v1 > v2, -1 if v1 < v2, 0 if equal
        """
        def parse(v):
            return [int(x) for x in re.findall(r'\d+', v)]
        
        v1_parts = parse(v1)
        v2_parts = parse(v2)
        
        # 补齐长度
        max_len = max(len(v1_parts), len(v2_parts))
        v1_parts += [0] * (max_len - len(v1_parts))
        v2_parts += [0] * (max_len - len(v2_parts))
        
        for p1, p2 in zip(v1_parts, v2_parts):
            if p1 > p2:
                return 1
            elif p1 < p2:
                return -1
        return 0

    def _discover_upload_endpoints(self):
        """拉取页面 HTML，合并表单与 JS 推测的上传端点。"""
        page_url = self.url_input.text().strip()
        if not page_url:
            QMessageBox.information(self, "提示", "请先填写要分析的页面 URL。")
            return
        self.discover_upload_btn.setEnabled(False)
        bridge = self._discover_bridge

        def work():
            try:
                req = Request(
                    page_url,
                    headers={
                        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
                    },
                )
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with urlopen(req, timeout=20, context=ctx) as resp:
                    html = resp.read().decode("utf-8", errors="replace")
                items = FormParser.collect_upload_hints(page_url, html)
                bridge.succeeded.emit(items)
            except Exception as e:
                bridge.failed.emit(str(e))

        Thread(target=work, daemon=True).start()

    def _on_discover_uploads_succeeded(self, items: list):
        self.discover_upload_btn.setEnabled(True)
        if not items:
            QMessageBox.information(
                self,
                "发现上传点",
                "未找到候选上传端点。\n可尝试填写上传页、个人中心头像页或含 <input type=file> 的页面 URL。",
            )
            return
        if len(items) == 1:
            picked = items[0]
            self.url_input.setText(picked.get("url") or "")
            ff = (picked.get("file_field") or "file").strip()
            if ff:
                self.param_input.setCurrentText(ff)
            self._log(f"[发现上传点] {picked.get('label', picked.get('url', ''))}")
            return
        labels = []
        for i, it in enumerate(items):
            lab = it.get("label") or f"候选{i}"
            if lab in labels:
                lab = f"{lab} ({i})"
            labels.append(lab)
        choice, ok = QInputDialog.getItem(
            self,
            "选择上传点",
            "选择一项填入「目标 URL」与「文件参数名」:",
            labels,
            0,
            False,
        )
        if not ok:
            return
        idx = labels.index(choice)
        picked = items[idx]
        self.url_input.setText(picked.get("url") or "")
        ff = (picked.get("file_field") or "file").strip()
        if ff:
            self.param_input.setCurrentText(ff)
        self._log(f"[发现上传点] {picked.get('label', '')}")

    def _on_discover_uploads_failed(self, msg: str):
        self.discover_upload_btn.setEnabled(True)
        QMessageBox.warning(self, "发现上传点失败", msg)
    
    def _open_extension_selector(self):
        """打开后缀选择对话框"""
        # 获取当前选择的后缀
        current_exts = self._selected_extensions
        
        dialog = ExtensionSelectorDialog(self, current_exts)
        if dialog.exec():
            selected = dialog.get_selected_extensions()
            self._selected_extensions = selected if selected else None
            self._update_extension_label()
            self._update_payload_hint()
            # 根据后缀数量动态计算 payload 上限
            ext_count = len(selected) if selected else 0
            suggested_limit = min(ext_count * 50, 1200)  # 每个后缀50个payload，上限1200
            if suggested_limit > 0:
                self.payload_limit_spin.setValue(suggested_limit)
    
    def _update_extension_label(self):
        """更新后缀选择标签"""
        if self._selected_extensions is None:
            self.ext_count_label.setText("已选: 全部")
        else:
            count = len(self._selected_extensions)
            # 显示前3个后缀
            preview = ", ".join(self._selected_extensions[:3])
            if count > 3:
                preview += f" 等{count}个"
            self.ext_count_label.setText(f"已选: {preview}")
    
    def _on_scan_mode_changed(self):
        """测试模式切换处理"""
        is_penetration = self.penetration_test_rb.isChecked()
        
        # 启用/禁用Shell设置按钮
        self.webshell_settings_btn.setEnabled(is_penetration)
        
        # 更新payload提示
        if is_penetration:
            self._log("[渗透测试模式] 将上传WebShell等攻击载荷")
            config = self._webshell_config
            self._log(f"  - WebShell密码: {_mask_secret(config['password'])}")
            self._log(f"  - Shell类型: {config['type']}")
        else:
            self._log("[安全测试模式] 将上传无害内容，仅证明漏洞存在")
    
    def _open_webshell_settings(self):
        """打开WebShell设置对话框"""
        dialog = WebShellSettingsDialog(
            self,
            password=self._webshell_config['password'],
            shell_type=self._webshell_config['type']
        )
        if dialog.exec():
            self._webshell_config = dialog.get_config()
            self._log(f"[Shell设置] 密码: {_mask_secret(self._webshell_config['password'])}, 类型: {self._webshell_config['type']}")
    
    def _get_scan_mode(self):
        """获取当前扫描模式"""
        return "penetration" if self.penetration_test_rb.isChecked() else "security"

    def _get_strategy_mode(self):
        combo = getattr(self, "strategy_mode_combo", None)
        return combo.currentData() if combo is not None else "adaptive"

    def _open_custom_payloads(self):
        dialog = CustomPayloadDialog(self, self._custom_payloads)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self._custom_payloads = dialog.get_payloads()
            self._log(f"[Payload] 已配置 {len(self._custom_payloads)} 个自定义 Payload")
    
    def _get_webshell_config(self):
        """获取WebShell配置"""
        if self.penetration_test_rb.isChecked():
            return {
                "enabled": True,
                "password": self._webshell_config['password'],
                "type": self._webshell_config['type']
            }
        return {"enabled": False}
    
    def _update_payload_hint(self):
        """根据选择的后缀更新payload数量提示"""
        if self._selected_extensions is None:
            self.ext_count_label.setText("全部")
        else:
            count = len(self._selected_extensions)
            self.ext_count_label.setText(f"已选{count}个")
    
    def _get_selected_extensions(self):
        """获取用户选择的后缀列表"""
        if self._selected_extensions is None:
            # 返回所有后缀
            all_exts = []
            for group in ExtensionSelectorDialog.EXTENSION_GROUPS.values():
                all_exts.extend(group)
            return ["." + ext for ext in all_exts]
        return ["." + ext for ext in self._selected_extensions]
    
    def _create_tabs(self, parent_layout):
        """创建标签页"""
        self.tabs = QTabWidget()
        parent_layout.addWidget(self.tabs)
        
        # 扫描标签
        self._create_scan_tab()
        
        # 流量查看标签
        self._create_traffic_tab()
        
        # 代理标签 (放在Repeater和Intruder前面) —— 懒加载：占位页占位，首次切换时构建
        self._create_proxy_placeholder()
        
        # Repeater标签
        self._create_repeater_tab()
        
        # Intruder标签
        self._create_intruder_tab()
        
        # Payload生成器标签
        self._create_payload_tab()
        
        # 绕过技术标签
        self._create_bypass_tab()
        
        # Polyglot标签
        self._create_polyglot_tab()
        
        # 日志标签
        self._create_logs_tab()
        self._create_mcp_tab()
        
        # 关于标签
        self._create_about_tab()
        
        # 确保核心标签页可见
        self._ensure_core_tabs_visible()
        
        # 连接标签页变化信号，用于调试
        self.tabs.currentChanged.connect(self._on_tab_changed)
    
    def _ensure_core_tabs_visible(self):
        """确保核心功能标签页可见"""
        core_tabs = ["扫描", "请求/响应", "代理", "Repeater", "Intruder"]
        visible_tabs = []
        
        for i in range(self.tabs.count()):
            tab_text = self.tabs.tabText(i)
            visible_tabs.append(tab_text)
        
        missing_tabs = [tab for tab in core_tabs if tab not in visible_tabs]
        if missing_tabs:
            warning_msg = f"警告: 缺少标签页: {missing_tabs}"
            print(f"[UploadRanger] {warning_msg}")
            if hasattr(self, 'log_text') and self.log_text:
                self.log_text.append(f"[{datetime.now().strftime('%H:%M:%S')}] {warning_msg}")

    def _create_mcp_tab(self):
        self.mcp_panel = MCPPanel(self)
        self.tabs.addTab(self.mcp_panel, "MCP")
    
    def _on_tab_changed(self, index):
        """标签页切换事件"""
        if index >= 0:
            tab_text = self.tabs.tabText(index)
            # 使用安全的方式记录标签切换
            log_msg = f"切换到标签页: {tab_text}"
            if hasattr(self, 'log_text') and self.log_text:
                self.log_text.append(f"[{datetime.now().strftime('%H:%M:%S')}] {log_msg}")
            else:
                print(f"[UploadRanger] {log_msg}")
    
    def _create_scan_tab(self):
        """创建扫描标签页"""
        scan_tab = QWidget()
        layout = QHBoxLayout(scan_tab)
        layout.setContentsMargins(15, 15, 15, 15)
        layout.setSpacing(15)
        
        # 左侧配置面板
        left_panel = QWidget()
        # 【修复】此前 setMinimumWidth(430)/setMaximumWidth(470) 之后又 setFixedWidth(380)，
        # 固定宽覆盖了下限 → 侧栏实际 380px；Windows(雅黑) 勉强排下，Linux(Noto CJK 字宽大 ~9%)
        # 下「模式/扫描策略/后缀」三行溢出，Shell设置/自定义载荷按钮被右侧面板叠压。
        # 统一固定 460px（4 字按钮 + 计数标签完整排开，Windows 下仅多 30px 侧栏）。
        left_panel.setFixedWidth(460)
        left_layout = QVBoxLayout(left_panel)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(15)
        
        # 目标配置组
        target_group = QGroupBox("目标配置")
        target_layout = QFormLayout(target_group)
        target_layout.setSpacing(10)
        
        url_row = QHBoxLayout()
        self.url_input = QLineEdit()
        self.url_input.setPlaceholderText("http://example.com/upload.php 或含上传控件的页面")
        url_row.addWidget(self.url_input, 1)
        self.discover_upload_btn = QPushButton("发现上传点")
        self.discover_upload_btn.setToolTip(
            "GET 当前 URL 对应页面，解析 HTML 表单与内联 JS 中的可疑上传接口（实验性，需授权测试）"
        )
        self.discover_upload_btn.setCursor(Qt.PointingHandCursor)
        self.discover_upload_btn.clicked.connect(self._discover_upload_endpoints)
        url_row.addWidget(self.discover_upload_btn)
        target_layout.addRow("目标 URL:", url_row)
        
        self.param_input = QComboBox()
        self.param_input.setEditable(True)
        self.param_input.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.param_input.setMinimumWidth(200)
        for _name in (
            "file",
            "upload",
            "file_upload",
            "uploadfile",
            "img",
            "image",
            "pic",
            "picture",
            "photo",
            "attachment",
            "multipartFile",
            "data",
        ):
            self.param_input.addItem(_name)
        self.param_input.setCurrentText("file")
        target_layout.addRow("文件参数名:", self.param_input)
        
        self.upload_dir_input = QLineEdit()
        self.upload_dir_input.setPlaceholderText("http://example.com/uploads/ (可选)")
        target_layout.addRow("上传目录:", self.upload_dir_input)
        
        self.cookie_input = QLineEdit()
        self.cookie_input.setPlaceholderText("session=xxx; token=yyy")
        target_layout.addRow("Cookie:", self.cookie_input)
        
        left_layout.addWidget(target_group)
        
        # 代理配置 - 【简化】一行显示
        proxy_row = QHBoxLayout()
        proxy_row.addWidget(QLabel("代理:"))
        self.use_proxy_cb = QCheckBox("启用")
        self.use_proxy_cb.setToolTip("使用HTTP代理")
        proxy_row.addWidget(self.use_proxy_cb)
        self.proxy_input = QLineEdit()
        self.proxy_input.setPlaceholderText("http://127.0.0.1:8080 或 socks5://user:pass@ip:1080")
        self.proxy_input.setFixedWidth(230)
        proxy_row.addWidget(self.proxy_input)
        proxy_row.addStretch()
        left_layout.addLayout(proxy_row)
        
        # 扫描选项组 - 【优化】紧凑布局
        options_group = QGroupBox("扫描选项")
        options_layout = QVBoxLayout(options_group)
        
        # 第一行：测试模式 + WebShell设置按钮
        mode_row = QHBoxLayout()
        mode_row.addWidget(QLabel("模式:"))
        
        self.scan_mode_group = QButtonGroup()
        self.security_test_rb = QRadioButton("安全")
        self.security_test_rb.setToolTip("上传无害内容，仅证明漏洞存在")
        self.security_test_rb.setChecked(True)
        self.penetration_test_rb = QRadioButton("渗透")
        self.penetration_test_rb.setToolTip("上传WebShell（需授权）")
        
        self.scan_mode_group.addButton(self.security_test_rb, 1)
        self.scan_mode_group.addButton(self.penetration_test_rb, 2)
        
        mode_row.addWidget(self.security_test_rb)
        mode_row.addWidget(self.penetration_test_rb)
        
        # WebShell设置按钮（仅渗透模式可用）
        self.webshell_settings_btn = QPushButton("Shell设置")
        self.webshell_settings_btn.setFixedSize(110, 32)
        self.webshell_settings_btn.setEnabled(False)
        self.webshell_settings_btn.setToolTip("设置WebShell密码和类型")
        self.webshell_settings_btn.clicked.connect(self._open_webshell_settings)
        mode_row.addWidget(self.webshell_settings_btn)
        mode_row.addStretch()
        options_layout.addLayout(mode_row)

        # 策略配置单独成行；不能和模式/Shell 控件挤在同一行。
        strategy_row = QHBoxLayout()
        strategy_row.addWidget(QLabel("扫描策略:"))
        self.strategy_mode_combo = QComboBox()
        self.strategy_mode_combo.addItem("自适应", "adaptive")
        self.strategy_mode_combo.addItem("全量", "full")
        self.strategy_mode_combo.addItem("仅自定义", "manual")
        self.strategy_mode_combo.setToolTip("自适应结合服务器指纹排序；全量保留所有内置 Payload")
        self.strategy_mode_combo.setFixedSize(112, 32)
        self.strategy_mode_combo.setStyleSheet(f"""
            QComboBox {{ background: {COLORS['bg_tertiary']}; border: 1px solid {COLORS['accent']};
                        border-radius: 5px; padding: 3px 8px; color: {COLORS['text_primary']}; }}
            QComboBox::drop-down {{ border: 0; width: 22px; }}
        """)
        strategy_row.addWidget(self.strategy_mode_combo)
        # 【M1】并发档位下拉：三档与 AsyncScanner.CONCURRENCY_TIERS 对齐，
        # 默认 conservative(5)；复用现有 COLORS 配色（不改动主题）。
        self.concurrency_combo = QComboBox()
        self.concurrency_combo.addItem("并发: 保守(5)", 5)
        self.concurrency_combo.addItem("并发: 标准(10)", 10)
        self.concurrency_combo.addItem("并发: 激进(20)", 20)
        self.concurrency_combo.setToolTip(
            "并发池档位（M1）：保守=5 并发+节奏间隔，标准=10，激进=20 无间隔。\n"
            "并发仅提速扫描，不改变 payload 顺序、早停、断点续扫与熔断语义。")
        self.concurrency_combo.setFixedSize(120, 32)
        self.concurrency_combo.setStyleSheet(f"""
            QComboBox {{ background: {COLORS['bg_tertiary']}; border: 1px solid {COLORS['accent']};
                        border-radius: 5px; padding: 3px 8px; color: {COLORS['text_primary']}; }}
            QComboBox::drop-down {{ border: 0; width: 22px; }}
        """)
        strategy_row.addWidget(self.concurrency_combo)
        # 【修复 P2-5b】默认窗口宽度下 112px 放不下"自定义 Payload"，尾字被截
        # （实测截成"自定义 Payloa"）；文案缩短并用 tooltip 保留全称。
        self.custom_payload_btn = QPushButton("自定义载荷")
        self.custom_payload_btn.setToolTip("自定义 Payload（上传测试条目）")
        self.custom_payload_btn.setFixedSize(112, 32)
        self.custom_payload_btn.setStyleSheet(f"""
            QPushButton {{ background: {COLORS['bg_tertiary']}; border: 1px solid {COLORS['border']};
                          border-radius: 5px; padding: 3px 8px; }}
            QPushButton:hover {{ border-color: {COLORS['accent']}; background: {COLORS['bg_secondary']}; }}
        """)
        self.custom_payload_btn.clicked.connect(self._open_custom_payloads)
        strategy_row.addWidget(self.custom_payload_btn)
        strategy_row.addStretch()
        options_layout.addLayout(strategy_row)
        
        # 连接模式切换信号
        self.security_test_rb.toggled.connect(self._on_scan_mode_changed)
        self.penetration_test_rb.toggled.connect(self._on_scan_mode_changed)
        
        # 第二行：超时和Payload上限（单行紧凑）
        config_row = QHBoxLayout()
        config_row.addWidget(QLabel("超时:"))
        self.timeout_spin = QSpinBox()
        self.timeout_spin.setRange(5, 300)
        self.timeout_spin.setValue(30)
        self.timeout_spin.setFixedWidth(70)
        config_row.addWidget(self.timeout_spin)
        
        config_row.addSpacing(10)
        config_row.addWidget(QLabel("Payload上限:"))
        self.payload_limit_spin = QSpinBox()
        self.payload_limit_spin.setRange(10, 2000)
        _lib_n = get_builtin_async_payload_count()
        self.payload_limit_spin.setValue(min(1200, max(60, _lib_n)))
        self.payload_limit_spin.setFixedWidth(90)  # 修复输入框显示不全
        self.payload_limit_spin.setToolTip(
            f"内置词库约 {_lib_n} 条，实际请求数 ≤ min(上限, 词库)"
        )
        config_row.addWidget(self.payload_limit_spin)
        config_row.addStretch()
        options_layout.addLayout(config_row)
        
        # 第三行：选项复选框
        options_row = QHBoxLayout()
        self.use_raw_upload_cb = QCheckBox("Raw上传")
        self.use_raw_upload_cb.setChecked(True)
        self.use_raw_upload_cb.setToolTip("字节级Raw multipart上传（推荐）")
        options_row.addWidget(self.use_raw_upload_cb)
        
        self.use_fingerprint_cb = QCheckBox("指纹过滤")
        self.use_fingerprint_cb.setChecked(True)
        self.use_fingerprint_cb.setToolTip("环境指纹过滤与排序（推荐）")
        options_row.addWidget(self.use_fingerprint_cb)
        
        options_row.addStretch()  # 先stretch，为按钮留出空间
        
        # 后缀选择按钮
        self.ext_select_btn = QPushButton("后缀选择")
        self.ext_select_btn.setFixedWidth(132)  # 修复按钮显示不全（4字+padding 需要>120px）
        self.ext_select_btn.setCursor(Qt.PointingHandCursor)
        self.ext_select_btn.clicked.connect(self._open_extension_selector)
        options_row.addWidget(self.ext_select_btn)
        
        self.ext_count_label = QLabel("全部")
        self.ext_count_label.setStyleSheet(f"color: {COLORS['text_secondary']}; font-size: 12px;")
        options_row.addWidget(self.ext_count_label)
        options_layout.addLayout(options_row)
        
        # 智能优选开关：开启后按环境指纹把匹配语言的 payload 前置
        smart_row = QHBoxLayout()
        self.smart_ext_cb = QCheckBox("智能优选(按指纹自动调整后缀优先级)")
        self.smart_ext_cb.setChecked(True)
        self.smart_ext_cb.setToolTip(
            "开启后按环境指纹把匹配语言的 payload 前置，指纹不可用时保持原顺序"
        )
        smart_row.addWidget(self.smart_ext_cb)
        smart_row.addStretch()
        options_layout.addLayout(smart_row)

        # 【新增】TLS 证书校验开关：默认开启校验（README 安全声明），自签名/
        # 证书链不完整的靶场可显式关闭，避免整轮扫描静默失败（二轮审计 P1）
        tls_row = QHBoxLayout()
        self.verify_ssl_cb = QCheckBox("忽略TLS证书校验(自签名靶场)")
        self.verify_ssl_cb.setChecked(False)
        self.verify_ssl_cb.setToolTip(
            "默认校验 HTTPS 证书。目标使用自签名或证书链不完整的证书时，\n"
            "校验会导致全部请求失败（扫描无结果），勾选后忽略校验重试。"
        )
        tls_row.addWidget(self.verify_ssl_cb)
        tls_row.addStretch()
        options_layout.addLayout(tls_row)
        
        # 初始化后缀选择器
        self._selected_extensions = None  # None表示全选
        self._custom_payloads = []
        
        self._custom_payloads = []
        left_layout.addWidget(options_group)
        
        # 控制按钮
        btn_layout = QHBoxLayout()
        
        self.start_btn = QPushButton("开始扫描")
        self.start_btn.setObjectName("success")
        self.start_btn.setCursor(Qt.PointingHandCursor)
        self.start_btn.setFixedHeight(45)
        self.start_btn.clicked.connect(self._start_scan)
        btn_layout.addWidget(self.start_btn)
        
        self.stop_btn = QPushButton("停止")
        self.stop_btn.setObjectName("danger")
        self.stop_btn.setCursor(Qt.PointingHandCursor)
        self.stop_btn.setFixedHeight(45)
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self._stop_scan)
        btn_layout.addWidget(self.stop_btn)

        self.resume_btn = QPushButton("继续扫描")
        self.resume_btn.setFixedHeight(45)
        self.resume_btn.setEnabled(False)
        self.resume_btn.setToolTip("从上次停止的位置继续，不清空已有结果和流量")
        self.resume_btn.clicked.connect(self._resume_scan)
        btn_layout.addWidget(self.resume_btn)
        
        left_layout.addLayout(btn_layout)
        
        # 进度条
        self.progress_bar = QProgressBar()
        self.progress_bar.setTextVisible(True)
        left_layout.addWidget(self.progress_bar)
        
        self.progress_label = QLabel("就绪")
        self.progress_label.setStyleSheet(f"color: {COLORS['text_secondary']};")
        self.progress_label.setWordWrap(True)
        self.progress_label.setMinimumHeight(24)
        left_layout.addWidget(self.progress_label)

        self.scan_state_label = QLabel("计划: 0 | 已测: 0 | 跳过: 0 | 已验证: 0")
        self.scan_state_label.setWordWrap(True)
        self.scan_state_label.setMinimumHeight(30)
        self.scan_state_label.setStyleSheet(f"color: {COLORS['accent']}; font-size: 12px;")
        left_layout.addWidget(self.scan_state_label)
        
        left_layout.addStretch()
        
        # 右侧结果面板 - 使用垂直分割器
        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)
        right_layout.setContentsMargins(0, 0, 0, 0)
        
        # 垂直分割器
        splitter = QSplitter(Qt.Vertical)
        splitter.setChildrenCollapsible(False)
        
        # 上半部分: 扫描结果表格
        results_widget = QWidget()
        results_layout = QVBoxLayout(results_widget)
        results_layout.setContentsMargins(0, 0, 0, 0)
        
        results_header = QHBoxLayout()
        results_label = QLabel("扫描结果")
        results_label.setStyleSheet(f"font-weight: bold; color: {COLORS['accent']};")
        results_header.addWidget(results_label)
        
        # 【新增】跳转到成功响应按钮
        jump_success_btn = QPushButton("跳转到成功项")
        jump_success_btn.setFixedSize(104, 32)
        jump_success_btn.setToolTip("自动滚动到第一个成功的响应")
        jump_success_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLORS['success']};
                color: white;
                border: none;
                border-radius: 4px;
                padding: 4px 8px;
            }}
            QPushButton:hover {{
                background-color: #4CAF50;
            }}
        """)
        jump_success_btn.clicked.connect(self._jump_to_first_success)
        results_header.addWidget(jump_success_btn)
        
        clear_results_btn = QPushButton("清除")
        clear_results_btn.setFixedSize(104, 32)
        clear_results_btn.clicked.connect(self._clear_results)
        results_header.addWidget(clear_results_btn)
        
        results_layout.addLayout(results_header)
        
        self.results_table = ResultsTable()
        self.results_table.itemClicked.connect(self._on_result_selected)
        # 【修复 P2 详情不一致】详情刷新此前只挂在 itemClicked（鼠标点击）：
        # 用键盘方向键/上下键浏览结果行时右侧详情面板不刷新，内容停留在
        # 上一行——"选中行与详情对不上"。补 currentCellChanged 使键盘导航
        # 同步刷新；行内 guard 防止 selectRow 触发的同行信号造成重复重建。
        self._last_detail_row = -1
        self.results_table.currentCellChanged.connect(self._on_result_row_changed)
        self.results_table.send_to_repeater.connect(self._load_to_repeater)
        self.results_table.send_to_intruder.connect(self._load_to_intruder)
        results_layout.addWidget(self.results_table)
        
        splitter.addWidget(results_widget)
        
        # 下半部分: 漏洞发现和详情
        vulns_widget = QWidget()
        vulns_layout = QVBoxLayout(vulns_widget)
        vulns_layout.setContentsMargins(0, 0, 0, 0)
        
        vulns_header = QHBoxLayout()
        vulns_label = QLabel("漏洞发现")
        vulns_label.setStyleSheet(f"font-weight: bold; color: {COLORS['accent']};")
        vulns_header.addWidget(vulns_label)
        
        clear_vulns_btn = QPushButton("清除")
        clear_vulns_btn.setFixedSize(104, 32)
        clear_vulns_btn.clicked.connect(self._clear_findings)
        vulns_header.addWidget(clear_vulns_btn)

        # 【M5】漏洞表导出报告按钮（html/json/txt，认证材料默认脱敏）
        self.export_report_btn = QPushButton("导出报告")
        self.export_report_btn.setFixedSize(104, 32)
        self.export_report_btn.setToolTip("导出本次扫描报告（含漏洞证据链/流量摘要/参数快照，Cookie 等认证材料自动脱敏）")
        self.export_report_btn.clicked.connect(self._export_report)
        vulns_header.addWidget(self.export_report_btn)
        
        vulns_layout.addLayout(vulns_header)
        
        self.findings_table = FindingsTable()
        self.findings_table.itemClicked.connect(self._on_finding_selected)
        # 【修复 P2 详情不一致】漏洞表同样支持键盘导航刷新详情
        self.findings_table.currentCellChanged.connect(self._on_finding_row_changed)
        vulns_layout.addWidget(self.findings_table)
        
        # 详情区域 - 使用带语法高亮的查看器
        details_group = QGroupBox("详细信息 (带语法高亮)")
        details_layout = QVBoxLayout(details_group)
        
        self.details_text = DetailViewer()
        self.details_text.setMaximumHeight(200)
        details_layout.addWidget(self.details_text)
        
        vulns_layout.addWidget(details_group)
        
        splitter.addWidget(vulns_widget)
        
        # 设置分割器比例
        results_widget.setMinimumHeight(260)
        vulns_widget.setMinimumHeight(330)
        splitter.setSizes([460, 660])
        
        right_layout.addWidget(splitter)
        
        layout.addWidget(left_panel, 0)
        layout.addWidget(right_panel, 1)
        
        self.tabs.addTab(scan_tab, "扫描")
    
    def _create_traffic_tab(self):
        """创建流量查看标签页"""
        self.traffic_viewer = TrafficViewer()
        self.traffic_viewer.send_to_repeater.connect(self._load_to_repeater)
        self.traffic_viewer.send_to_intruder.connect(self._load_to_intruder)
        self.traffic_viewer.send_to_scanner.connect(self._start_scan_from_request)
        self.tabs.addTab(self.traffic_viewer, "请求/响应")
    
    def _create_repeater_tab(self):
        """创建Repeater标签页 - 修复版本"""
        try:
            self.repeater = RepeaterWidget()
            self.repeater.send_to_scanner.connect(self._start_scan_from_request)
            self.repeater.send_to_intruder.connect(self._load_to_intruder)
            self.tabs.addTab(self.repeater, "Repeater")
            # 延迟日志记录，确保不会干扰创建过程
            QTimer.singleShot(100, lambda: self._log("已创建Repeater标签页"))
        except Exception as e:
            error_msg = f"创建Repeater标签页失败: {str(e)}"
            import traceback
            print(f"[MainWindow] {error_msg}")
            print(f"[MainWindow] 详细错误: {traceback.format_exc()}")
            # 创建备用空白标签页
            fallback_widget = QWidget()
            fallback_layout = QVBoxLayout(fallback_widget)
            fallback_layout.addWidget(QLabel(f"Repeater模块加载失败:\n{str(e)}\n\n请检查控制台输出获取详细信息。"))
            self.tabs.addTab(fallback_widget, "Repeater(错误)")
            QTimer.singleShot(100, lambda: self._log(error_msg))
    
    def _create_intruder_tab(self):
        """创建Intruder标签页 - 修复版本"""
        try:
            self.intruder = IntruderWidget()
            self.tabs.addTab(self.intruder, "Intruder")
            # 延迟日志记录，确保不会干扰创建过程
            QTimer.singleShot(100, lambda: self._log("已创建Intruder标签页"))
        except Exception as e:
            error_msg = f"创建Intruder标签页失败: {str(e)}"
            import traceback
            print(f"[MainWindow] {error_msg}")
            print(f"[MainWindow] 详细错误: {traceback.format_exc()}")
            # 创建备用空白标签页
            fallback_widget = QWidget()
            fallback_layout = QVBoxLayout(fallback_widget)
            fallback_layout.addWidget(QLabel(f"Intruder模块加载失败:\n{str(e)}\n\n请检查控制台输出获取详细信息。"))
            self.tabs.addTab(fallback_widget, "Intruder(错误)")
            QTimer.singleShot(100, lambda: self._log(error_msg))
    
    def _create_payload_tab(self):
        """创建Payload生成器标签页"""
        payload_tab = QWidget()
        layout = QVBoxLayout(payload_tab)
        layout.setContentsMargins(15, 15, 15, 15)
        layout.setSpacing(15)
        
        control_layout = QHBoxLayout()
        
        control_layout.addWidget(QLabel("语言:"))
        self.payload_lang_combo = QComboBox()
        self.payload_lang_combo.addItems(["PHP", "ASP", "JSP", "Python", "Perl"])
        self.payload_lang_combo.currentTextChanged.connect(self._update_payload_types)
        control_layout.addWidget(self.payload_lang_combo)
        
        control_layout.addWidget(QLabel("Shell类型:"))
        self.payload_type_combo = QComboBox()
        self.payload_type_combo.setMinimumWidth(200)
        control_layout.addWidget(self.payload_type_combo)
        control_layout.addWidget(QLabel("自定义密码:"))
        self.payload_password = QLineEdit()
        self.payload_password.setPlaceholderText("可选，留空使用随机密码")
        self.payload_password.setEchoMode(QLineEdit.EchoMode.Normal)
        self.payload_password.setMinimumWidth(150)
        control_layout.addWidget(self.payload_password)
        self.payload_password_hint = QLabel("当前: 随机")
        self.payload_password_hint.setObjectName("subtitle")
        control_layout.addWidget(self.payload_password_hint)
        self.payload_password.textChanged.connect(
            lambda value: self.payload_password_hint.setText(
                "当前: " + (value if value else "随机")
            )
        )
        
        control_layout.addStretch()
        
        self.generate_btn = QPushButton("生成")
        self.generate_btn.setObjectName("success")
        self.generate_btn.clicked.connect(self._generate_payload)
        control_layout.addWidget(self.generate_btn)
        
        batch_btn = QPushButton("批量生成")
        batch_btn.clicked.connect(self._batch_generate_payloads)
        control_layout.addWidget(batch_btn)
        
        copy_btn = QPushButton("复制")
        copy_btn.clicked.connect(self._copy_payload)
        control_layout.addWidget(copy_btn)
        
        save_btn = QPushButton("保存")
        save_btn.clicked.connect(self._save_payload)
        control_layout.addWidget(save_btn)
        
        layout.addLayout(control_layout)
        
        self.payload_code = PayloadEditor()
        self.payload_code.setPlaceholderText("选择语言和类型后点击生成...")
        layout.addWidget(self.payload_code)

        self._update_payload_types()
        # 【修复】进页即生成默认 payload（PHP 简单 eval + 随机密码）：
        # 空编辑器让用户以为页面没做完；改语言/类型后点生成可刷新
        self._generate_payload()

        self.tabs.addTab(payload_tab, "Payload生成器")
    
    def _create_bypass_tab(self):
        """创建绕过技术标签页"""
        bypass_tab = QWidget()
        layout = QVBoxLayout(bypass_tab)
        layout.setContentsMargins(15, 15, 15, 15)
        layout.setSpacing(15)
        
        input_layout = QHBoxLayout()
        
        input_layout.addWidget(QLabel("基础文件名:"))
        self.bypass_filename = QLineEdit("shell")
        self.bypass_filename.setFixedWidth(120)
        input_layout.addWidget(self.bypass_filename)
        
        input_layout.addWidget(QLabel("扩展名:"))
        self.bypass_ext = QLineEdit(".php")
        self.bypass_ext.setFixedWidth(80)
        input_layout.addWidget(self.bypass_ext)
        
        generate_btn = QPushButton("生成")
        generate_btn.setObjectName("success")
        generate_btn.clicked.connect(self._generate_bypass)
        input_layout.addWidget(generate_btn)
        
        export_btn = QPushButton("导出字典")
        export_btn.clicked.connect(self._export_bypass)
        input_layout.addWidget(export_btn)
        
        input_layout.addStretch()
        
        layout.addLayout(input_layout)
        
        self.bypass_table = CopyableTableWidget()
        self.bypass_table.setColumnCount(4)
        self.bypass_table.setHorizontalHeaderLabels(["文件名", "技术", "严重程度", "描述"])
        self.bypass_table.setColumnWidth(0, 250)
        self.bypass_table.setColumnWidth(1, 120)
        self.bypass_table.setColumnWidth(2, 80)
        self.bypass_table.horizontalHeader().setStretchLastSection(True)
        self.bypass_table.verticalHeader().setVisible(False)
        self.bypass_table.setAlternatingRowColors(True)
        # 绕过技术表支持单元格、整行和整列选择；之前固定 SelectRows，
        # 导致用户无法一次复制某一列。
        self.bypass_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectItems)
        self.bypass_table.setSelectionMode(QTableWidget.SelectionMode.ExtendedSelection)
        self.bypass_table.horizontalHeader().sectionClicked.connect(
            lambda section: self.bypass_table.selectColumn(section)
        )
        self.bypass_table.verticalHeader().sectionClicked.connect(
            lambda section: self.bypass_table.selectRow(section)
        )
        self.bypass_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        
        # 设置选中样式，防止边框覆盖文字
        self.bypass_table.setStyleSheet(f"""
            QTableWidget {{
                gridline-color: {COLORS['border']};
                outline: none;
            }}
            QTableWidget::item {{
                padding: 6px 10px;
                border: none;
            }}
            QTableWidget::item:selected {{
                background-color: {COLORS['accent']};
                color: white;
                border: none;
            }}
            QTableWidget::item:focus {{
                border: none;
                outline: none;
            }}
            QTableWidget::item:selected:!active {{
                background-color: {COLORS['accent']};
                color: white;
            }}
        """)
        
        # 禁用编辑，避免双击进入编辑模式
        self.bypass_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        
        layout.addWidget(self.bypass_table)

        # 【修复】进页即生成默认字典（shell.php）：39 种绕过技术是页面的核心内容，
        # 空表会让用户以为页面没做完；用户改文件名/扩展名后点生成可刷新。
        self._generate_bypass()

        self.tabs.addTab(bypass_tab, "绕过技术")
    
    def _create_polyglot_tab(self):
        """创建Polyglot标签页"""
        polyglot_tab = QWidget()
        layout = QVBoxLayout(polyglot_tab)
        layout.setContentsMargins(15, 15, 15, 15)
        layout.setSpacing(15)
        
        control_layout = QHBoxLayout()
        
        control_layout.addWidget(QLabel("类型:"))
        self.polyglot_type = QComboBox()
        self.polyglot_type.setMinimumWidth(200)
        
        polyglots = self.polyglot_generator.get_all_polyglots()
        for key, info in polyglots.items():
            self.polyglot_type.addItem(info['name'], key)
        # 【新增】结构注入型（真实底图）：separator 后追加两个自定义底图选项
        self.polyglot_type.insertSeparator(self.polyglot_type.count())
        self.polyglot_type.addItem("PNG结构注入(自定义底图)", "struct_png")
        self.polyglot_type.addItem("JPEG COM注入(自定义底图)", "struct_jpg")
        
        control_layout.addWidget(self.polyglot_type)
        
        control_layout.addWidget(QLabel("PHP代码:"))
        # 【修复】默认代码改为无害探针：phpinfo() 作为一键默认值不合适
        # （信息泄露型内容不该是"生成即得"），echo 探针足够验证解析与执行链路。
        self.polyglot_code = QLineEdit("<?php echo 'UploadRanger'; ?>")
        self.polyglot_code.setMinimumWidth(300)
        control_layout.addWidget(self.polyglot_code)

        # 【新增】自定义底图：选自己的图片 → 结构注入生成图片马（可过后端内容校验）
        self._custom_image_path = ""
        self.custom_image_btn = QPushButton("自定义底图...")
        self.custom_image_btn.setToolTip(
            "选择自己的 PNG/JPG 作为底图，PHP 代码注入其 tEXt/COM 结构段，\n"
            "生成可过后端内容校验（getimagesize 类）的图片马。不选则用内置随机底图。"
        )
        self.custom_image_btn.clicked.connect(self._pick_custom_image)
        control_layout.addWidget(self.custom_image_btn)
        
        control_layout.addStretch()
        
        generate_btn = QPushButton("生成")
        generate_btn.setObjectName("success")
        generate_btn.clicked.connect(self._generate_polyglot)
        control_layout.addWidget(generate_btn)
        
        save_btn = QPushButton("保存")
        save_btn.clicked.connect(self._save_polyglot)
        control_layout.addWidget(save_btn)
        
        layout.addLayout(control_layout)
        
        self.polyglot_info = QLabel("选择类型并点击生成...")
        self.polyglot_info.setStyleSheet(f"color: {COLORS['text_secondary']}; padding: 10px;")
        layout.addWidget(self.polyglot_info)

        # 【新增】生成后立即显示有效性校验状态（完整图片 / 仅前缀 / 文本）
        self.polyglot_validate = QLabel("")
        self.polyglot_validate.setStyleSheet(f"color: {COLORS['text_secondary']}; padding: 2px 4px;")
        layout.addWidget(self.polyglot_validate)

        preview_group = QGroupBox("文件预览 (十六进制 + 图片)")
        preview_layout = QHBoxLayout(preview_group)

        self.polyglot_preview = QTextEdit()
        self.polyglot_preview.setReadOnly(True)
        self.polyglot_preview.setFont(QFont("Consolas", 10))
        preview_layout.addWidget(self.polyglot_preview, 3)

        # 【新增】右侧图片预览：图片马"所见即所得"
        self.polyglot_image = QLabel()
        self.polyglot_image.setAlignment(Qt.AlignCenter)
        self.polyglot_image.setMinimumSize(230, 230)
        self.polyglot_image.setText("生成后显示图片预览")
        self.polyglot_image.setStyleSheet(f"""
            QLabel {{
                background-color: {COLORS['bg_secondary']};
                border: 1px solid {COLORS['border']};
                border-radius: 4px;
                color: {COLORS['text_secondary']};
            }}
        """)
        preview_layout.addWidget(self.polyglot_image, 2)

        layout.addWidget(preview_group)

        magic_group = QGroupBox("文件签名 / Magic Bytes")
        magic_layout = QVBoxLayout(magic_group)
        magic_controls = QHBoxLayout()
        magic_controls.addWidget(QLabel("签名:"))
        self.magic_type = QComboBox()
        for key in signatures_for_ui():
            self.magic_type.addItem(key.upper(), key)
        magic_controls.addWidget(self.magic_type)
        magic_controls.addWidget(QLabel("自定义 Hex:"))
        self.magic_hex = QLineEdit()
        self.magic_hex.setPlaceholderText("可选，例如 89 50 4E 47 0D 0A 1A 0A")
        magic_controls.addWidget(self.magic_hex, 1)
        magic_generate = QPushButton("生成签名内容")
        magic_generate.clicked.connect(self._generate_magic_bytes)
        magic_controls.addWidget(magic_generate)
        magic_layout.addLayout(magic_controls)
        self.magic_payload = QPlainTextEdit()
        self.magic_payload.setPlaceholderText("可选：追加测试内容（UTF-8 文本）")
        self.magic_payload.setMaximumHeight(70)
        magic_layout.addWidget(self.magic_payload)
        self.magic_preview = QPlainTextEdit()
        self.magic_preview.setReadOnly(True)
        self.magic_preview.setFont(QFont("Consolas", 10))
        self.magic_preview.setPlaceholderText("生成后显示 Hex 预览、字节长度和识别结果")
        magic_layout.addWidget(self.magic_preview)
        note = QLabel("说明：魔法字节只影响文件内容开头，不等于服务器接受或执行；最终以响应分析和文件访问验证为准。")
        note.setObjectName("subtitle")
        note.setWordWrap(True)
        magic_layout.addWidget(note)
        layout.addWidget(magic_group)
        
        self.polyglot_data = None
        self.polyglot_ext = None
        
        self.tabs.addTab(polyglot_tab, "Polyglot")

    def _generate_magic_bytes(self):
        """生成并预览统一 Magic Bytes 内容。"""
        try:
            custom = self.magic_hex.text().strip()
            if custom:
                signature = bytes.fromhex(custom.replace(",", " "))
            else:
                signature = signatures_for_ui()[self.magic_type.currentData()]
            payload = self.magic_payload.toPlainText().encode("utf-8")
            data = build_magic_content(signature, payload)
            detected = detect_signature(data)
            detected_text = detected[0].upper() if detected else "未知"
            hex_preview = " ".join(f"{b:02X}" for b in data[:256])
            suffix = " ..." if len(data) > 256 else ""
            self.magic_preview.setPlainText(
                f"长度: {len(data)} bytes\n识别: {detected_text}\nHex:\n{hex_preview}{suffix}"
            )
            self.magic_data = data
        except (ValueError, KeyError) as exc:
            QMessageBox.warning(self, "Magic Bytes", f"输入无效：{exc}")
    
    # 【v1.4.1 懒加载】代理页按需创建：启动时只放占位页，首次切到该页或首次
    # 访问 proxy_widget 属性时才真正构建（外部脚本/模块按属性访问，兼容）。
    @property
    def proxy_widget(self):
        if self._proxy_widget is None:
            self._create_proxy_tab()
        return self._proxy_widget

    def _create_proxy_placeholder(self):
        """启动期用轻量占位页占住「代理」标签位置"""
        self._proxy_widget = None
        self._proxy_tab_loaded = False
        ph = QWidget()
        ph_layout = QVBoxLayout(ph)
        ph_layout.setContentsMargins(15, 15, 15, 15)
        ph_label = QLabel("代理模块加载中…（首次切换到本页时自动加载）")
        ph_label.setAlignment(Qt.AlignCenter)
        ph_label.setStyleSheet(f"color: {COLORS['text_secondary']}; font-size: 13px;")
        ph_layout.addWidget(ph_label)
        self.tabs.addTab(ph, "代理")
        self._proxy_placeholder_widget = ph
        # 【审计 L2】重置标签页会反复执行到这里；连接前先断开防累积
        try:
            self.tabs.currentChanged.disconnect(self._on_tab_changed_lazy)
        except (RuntimeError, TypeError):
            pass
        self.tabs.currentChanged.connect(self._on_tab_changed_lazy)

    def _on_tab_changed_lazy(self, idx: int):
        """【v1.4.1 懒加载】首次切到代理页时替换占位页为真实代理组件"""
        if self._proxy_tab_loaded:
            return
        w = self.tabs.widget(idx)
        if w is self._proxy_placeholder_widget:
            self._create_proxy_tab()

    def _create_proxy_tab(self):
        """创建代理标签页（懒加载入口；重复调用幂等）"""
        if self._proxy_tab_loaded:
            return
        from .proxy_widget import ProxyWidget  # 延迟 import mitmproxy 链
        real = ProxyWidget()
        real.send_to_repeater.connect(self._load_to_repeater)
        real.send_to_intruder.connect(self._load_to_intruder)
        real.send_to_scanner.connect(self._start_scan_from_request)
        idx = self.tabs.indexOf(self._proxy_placeholder_widget) if self._proxy_placeholder_widget else -1
        if idx >= 0:
            self.tabs.removeTab(idx)
            self.tabs.insertTab(idx, real, "代理")
            self._proxy_placeholder_widget.deleteLater()
            self._proxy_placeholder_widget = None
            # 【修复】removeTab 删除占位页后 Qt 会把 currentIndex 挪到邻居
            # （实测首次点"代理"跳到 Repeater），insertTab 不会自动切回。
            # 先置 loaded 再显式切回，保证首次点击就停在代理页；
            # setCurrentIndex 触发的 currentChanged 里 loaded 已为 True，不会重建。
            self._proxy_tab_loaded = True
            self.tabs.setCurrentIndex(idx)
        else:
            self.tabs.addTab(real, "代理")
        self._proxy_widget = real
        self._proxy_tab_loaded = True
    
    def _create_logs_tab(self):
        """创建日志标签页"""
        logs_tab = QWidget()
        layout = QVBoxLayout(logs_tab)
        layout.setContentsMargins(15, 15, 15, 15)
        
        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setFont(QFont("Consolas", 10))
        layout.addWidget(self.log_text)
        
        clear_btn = QPushButton("清除日志")
        clear_btn.clicked.connect(self.log_text.clear)
        layout.addWidget(clear_btn)
        
        self.tabs.addTab(logs_tab, "日志")
        
        # 处理待处理的日志消息
        if hasattr(self, '_pending_logs') and self._pending_logs:
            for pending_message in self._pending_logs:
                self.log_text.append(pending_message)
            self._pending_logs.clear()
    
    def _create_about_tab(self):
        """创建关于页（重设计：清晰层级 + 功能矩阵 + 快速上手 + 信息栏）"""
        about_tab = QWidget()
        outer = QVBoxLayout(about_tab)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea(); scroll.setWidgetResizable(True); scroll.setFrameShape(QFrame.Shape.NoFrame)
        content = QWidget(); page = QVBoxLayout(content); page.setContentsMargins(28, 24, 28, 24); page.setSpacing(16)

        # ---- Hero：品牌 + 版本徽章 + 简介 ----
        hero = QFrame(); hero.setObjectName("aboutHero")
        hero.setStyleSheet(f"""
            #aboutHero {{
                background: qlineargradient(x1:0,y1:0,x2:1,y2:1,
                    stop:0 {COLORS['bg_secondary']}, stop:1 {COLORS['bg_tertiary']});
                border: 1px solid {COLORS['border']}; border-radius: 12px;
            }}
        """)
        hero_l = QHBoxLayout(hero); hero_l.setContentsMargins(28, 22, 28, 22)
        hero_left = QVBoxLayout(); hero_left.setSpacing(6)
        title = QLabel("UploadRanger")
        title.setStyleSheet(f"font-size:32px;font-weight:800;color:{COLORS['accent']};background:transparent;")
        subtitle = QLabel("文件上传安全测试与证据化验证工具")
        subtitle.setStyleSheet(f"font-size:14px;color:{COLORS['text_secondary']};background:transparent;")
        hero_left.addWidget(title); hero_left.addWidget(subtitle)
        hero_l.addLayout(hero_left); hero_l.addStretch()
        ver_chip = QLabel(f"v{CURRENT_VERSION}")
        ver_chip.setStyleSheet(f"""
            font-size:15px;font-weight:800;color:white;background:{COLORS['accent']};
            border-radius:10px;padding:6px 16px;
        """)
        hero_l.addWidget(ver_chip)
        page.addWidget(hero)

        def section(title_text):
            s = QLabel(title_text)
            s.setStyleSheet(f"font-size:14px;font-weight:700;color:{COLORS['text_primary']};padding:4px 2px 0 2px;")
            return s

        # ---- 模块操作指南：每个模块"怎么用"一行写清（替代营销式功能矩阵） ----
        page.addWidget(section("模块操作指南"))
        ops_card = QFrame()
        ops_card.setStyleSheet(f"""
            QFrame {{ background:{COLORS['bg_secondary']}; border:1px solid {COLORS['border']};
                      border-radius:8px; }}
            QFrame QLabel {{ background:transparent; border:none; }}
        """)
        ol = QVBoxLayout(ops_card); ol.setContentsMargins(16, 12, 16, 12); ol.setSpacing(10)
        ops = [
            ("扫描", "填目标 URL → 选模式（默认安全测试）→ 开始扫描；结果看「验证状态」列，详情在下方语法高亮面板"),
            ("代理", "启动代理 → 浏览器代理设为 127.0.0.1:8080 → 抓包列表右键发送到扫描器/Repeater；可配上游代理链入内网"),
            ("Repeater", "粘贴原始请求 → Send → Raw/Render 查看响应；右键可发送到扫描器做完整验证"),
            ("Intruder", "请求中用 §…§ 标记测试位置 → 添加 payload 集合 → 选模式与线程 → 开始攻击"),
            ("Polyglot", "选类型（可自定义底图）→ 填 PHP 探针代码 → 生成 → 保存；绿色徽章=可通过后端内容校验"),
            ("Magic Bytes", "只修改文件内容开头的签名，适用于「仅查文件头」的校验器；是否真漏洞以访问验证为准"),
            ("MCP", "AI 助手经 stdio/SSE 接入后可直接调用扫描/取证/验证，见 MCP 页配置说明"),
        ]
        for mod, txt in ops:
            row = QHBoxLayout(); row.setSpacing(12)
            badge = QLabel(mod)
            badge.setStyleSheet(f"""
                font-size:12px;font-weight:700;color:white;background:{COLORS['accent']};
                border-radius:4px;padding:3px 10px;min-width:64px;qproperty-alignment:AlignCenter;
            """)
            row.addWidget(badge)
            t = QLabel(txt); t.setWordWrap(True)
            t.setStyleSheet(f"font-size:12px;color:{COLORS['text_primary']};")
            row.addWidget(t, 1)
            ol.addLayout(row)
        page.addWidget(ops_card)

        # ---- 快速上手：三步 ----
        page.addWidget(section("快速上手"))
        steps_card = QFrame()
        steps_card.setStyleSheet(f"""
            QFrame {{ background:{COLORS['bg_secondary']}; border:1px solid {COLORS['border']};
                      border-left:3px solid {COLORS['success']}; border-radius:8px; }}
            QFrame QLabel {{ background:transparent; border:none; }}
        """)
        sl = QVBoxLayout(steps_card); sl.setContentsMargins(16, 12, 16, 12); sl.setSpacing(8)
        steps = [
            ("1", "填写目标 URL（或从代理/Repeater 右键发送上传请求）"),
            ("2", "选择扫描模式：安全测试默认无害探针；渗透模式需二次确认"),
            ("3", "开始扫描 → 结果表查看判定层级 → 漏洞表导出证据交付"),
        ]
        for num, txt in steps:
            row = QHBoxLayout()
            n = QLabel(num)
            n.setStyleSheet(f"""
                font-size:12px;font-weight:800;color:white;background:{COLORS['accent']};
                border-radius:9px;min-width:18px;max-height:18px;padding:1px;qproperty-alignment:AlignCenter;
            """)
            row.addWidget(n)
            t = QLabel(txt); t.setStyleSheet(f"font-size:13px;color:{COLORS['text_primary']};")
            row.addWidget(t); row.addStretch()
            sl.addLayout(row)
        page.addWidget(steps_card)

        # ---- 信息栏：作者/仓库/许可 ----
        page.addWidget(section("信息"))
        info_card = QFrame()
        info_card.setStyleSheet(f"""
            QFrame {{ background:{COLORS['bg_secondary']}; border:1px solid {COLORS['border']};
                      border-radius:8px; }}
            QFrame QLabel {{ background:transparent; border:none; }}
        """)
        il = QHBoxLayout(info_card); il.setContentsMargins(16, 12, 16, 12); il.setSpacing(18)
        for txt in (f"版本 v{CURRENT_VERSION}", "作者 bae", "开源项目 · MIT License", "反馈请提 GitHub Issue"):
            l = QLabel(txt); l.setStyleSheet(f"font-size:12px;color:{COLORS['text_secondary']};")
            il.addWidget(l)
        il.addStretch()
        gh = QPushButton("GitHub 仓库")
        gh.setObjectName("success")
        gh.clicked.connect(lambda: webbrowser.open(GITHUB_REPO_URL))
        il.addWidget(gh)
        page.addWidget(info_card)

        # ---- 免责 ----
        warning = QLabel("⚠ 仅用于获得授权的安全测试。请遵守适用法律、合同和测试范围约束。")
        warning.setWordWrap(True); warning.setAlignment(Qt.AlignmentFlag.AlignCenter)
        warning.setStyleSheet(f"color:{COLORS['danger']};font-size:12px;padding:4px;")
        page.addWidget(warning)
        page.addStretch()

        scroll.setWidget(content); outer.addWidget(scroll)
        self.tabs.addTab(about_tab, "关于")
    
    def _create_status_bar(self):
        """创建状态栏"""
        self.status_bar = self.statusBar()
        self.status_bar.showMessage("就绪")
        
        self.stats_label = QLabel("")
        self.status_bar.addPermanentWidget(self.stats_label)
    
    def _log(self, message):
        """添加日志 - 安全版本，处理log_text未初始化的情况"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        log_message = f"[{timestamp}] {message}"
        
        # 如果log_text已初始化，直接写入
        if hasattr(self, 'log_text') and self.log_text:
            self.log_text.append(log_message)
        else:
            # 如果log_text还未初始化，先打印到控制台
            print(f"[UploadRanger] {log_message}")
            # 如果后续log_text初始化了，可以尝试追加
            if hasattr(self, '_pending_logs'):
                self._pending_logs.append(log_message)
            else:
                self._pending_logs = [log_message]
    
    def _open_scan_wizard(self):
        """新手快速向导：填入扫描页并切换到扫描标签"""
        wiz = QuickScanWizard(self)
        if wiz.exec() != QDialog.DialogCode.Accepted:
            return
        def _field_str(name: str, default: str = "") -> str:
            v = wiz.field(name)
            if v is None:
                return default
            return str(v).strip() or default

        url = _field_str("targetUrl")
        param = _field_str("fileParam", "file")
        udir = _field_str("uploadDir")
        strategy = _field_str("strategyMode", "adaptive")
        payload_limit = wiz.field("payloadLimit")
        if url:
            self.url_input.setText(url)
        if param:
            self.param_input.setCurrentText(param)
        self.upload_dir_input.setText(udir)
        strategy_index = self.strategy_mode_combo.findData(strategy)
        if strategy_index >= 0:
            self.strategy_mode_combo.setCurrentIndex(strategy_index)
        try:
            if payload_limit is not None:
                self.payload_limit_spin.setValue(int(payload_limit))
        except (TypeError, ValueError):
            pass
        for i in range(self.tabs.count()):
            if self.tabs.tabText(i) == "扫描":
                self.tabs.setCurrentIndex(i)
                break
        # 自动开始扫描（与用户期望一致，减少一步点击）
        QTimer.singleShot(100, self._safe_start_scan)
    
    def _safe_start_scan(self):
        """安全的扫描启动方法，用于向导完成后的自动扫描 - 修复版本"""
        try:
            self._log("快速向导准备启动扫描...")
            
            # 验证必要参数
            if not self.url_input.text().strip():
                self._log("错误: 快速向导未提供有效的目标URL")
                return
                
            # 确保UI状态正确，避免重复启动
            if hasattr(self, 'worker') and self.worker and self.worker.isRunning():
                self._log("扫描已在进行中，取消向导自动扫描")
                return
                
            # 检查UI状态
            if not self.start_btn.isEnabled():
                self._log("扫描按钮不可用，可能已有扫描在进行")
                return
            
            self._log("向导自动扫描启动中...")
            self._start_scan()
            
        except Exception as e:
            error_msg = f"快速向导自动扫描失败: {str(e)}"
            self._log(error_msg)
            QMessageBox.warning(self, "扫描失败", f"自动扫描启动失败: {str(e)}")
        finally:
            # 确保UI状态正确
            QTimer.singleShot(500, self._check_ui_state)
    
    def _check_ui_state(self):
        """检查并修复UI状态"""
        try:
            if self.worker and self.worker.isRunning():
                # 扫描进行中，确保按钮状态正确
                if self.start_btn.isEnabled():
                    self.start_btn.setEnabled(False)
                if not self.stop_btn.isEnabled():
                    self.stop_btn.setEnabled(True)
            else:
                # 扫描未进行，确保按钮状态正确
                if not self.start_btn.isEnabled() and not (self.worker and self.worker.isRunning()):
                    self.start_btn.setEnabled(True)
                if self.stop_btn.isEnabled() and not (self.worker and self.worker.isRunning()):
                    self.stop_btn.setEnabled(False)
        except Exception:
            pass

    def _start_scan_from_request(self, request_data):
        """从 TrafficViewer/代理/Repeater 接收请求并启动扫描。

        当前先把请求解析结果注入扫描配置，保留兼容的 URL 扫描链；
        RequestTemplate 直传 AsyncScanner 将在 R9 完成后启用。
        """
        try:
            raw = request_data.get("raw_request") if isinstance(request_data, dict) else None
            if not raw:
                data = request_data if isinstance(request_data, dict) else {}
                method = data.get("method", "POST")
                url = data.get("url") or data.get("target_url") or ""
                headers = data.get("request_headers") or data.get("headers") or ""
                if isinstance(headers, dict):
                    headers = "\r\n".join(f"{k}: {v}" for k, v in headers.items())
                # 【v1.4.1 二进制保真】代理转来的请求带 request_body_b64（原始字节），
                # 优先用原始字节构造 raw（multipart part 字节级检测不失真）
                b64 = data.get("request_body_b64")
                if b64:
                    import base64 as _b64mod
                    try:
                        body_bytes = _b64mod.b64decode(b64)
                        raw = (f"{method} {url} HTTP/1.1\r\n{headers}\r\n\r\n"
                               .encode("latin-1", errors="replace") + body_bytes)
                    except Exception:
                        raw = None
                if not raw:
                    body = data.get("request_body") or data.get("body") or ""
                    if isinstance(body, bytes):
                        body = body.decode("latin-1", errors="replace")
                    raw = f"{method} {url} HTTP/1.1\r\n{headers}\r\n\r\n{body}"
            template = parse_raw_request(raw, base_url=self.url_input.text().strip() or None)
            if not template.file_parts:
                raise ValueError("当前请求不是 multipart 文件上传请求；请选择上传接口的 POST 请求，而非 /uploads/ 文件访问验证请求。")
            self._pending_request_template = template
            self.url_input.setText(template.url)
            if template.file_parts:
                self.param_input.setCurrentText(template.file_parts[0].field)
            cookie = next((v for k, v in template.headers.items() if k.lower() == "cookie"), "")
            self.cookie_input.setText(cookie)
            self.upload_dir_input.clear()
            self.tabs.setCurrentWidget(self.tabs.widget(0))
            self._log(f"已从请求导入扫描目标：{template.method} {template.url}")
            self._log(f"识别文件字段：{', '.join(p.field for p in template.file_parts)}")
            self._start_scan()
        except Exception as exc:
            self._log(f"从请求启动扫描失败：{exc}")
            QMessageBox.warning(self, "请求导入失败", str(exc))
    
    def _open_github(self):
        """打开GitHub项目主页"""
        github_url = "https://github.com/Gentle-bae/UploadRanger.git"
        try:
            webbrowser.open(github_url)
            self._log(f"已打开GitHub: {github_url}")
        except Exception as e:
            QMessageBox.information(
                self, 
                "GitHub项目地址", 
                f"请手动访问:\n{github_url}\n\n错误: {str(e)}"
            )
    
    def _start_scan(self):
        """开始扫描"""
        # 【修复 P2】在入口先捕获并复位 resume 意图：_resume_scan 置位后本函数
        # 可能在防重入/无后缀/取消/代理解析失败等多处提前 return，残留会让之后的
        # 普通「开始扫描」被误当 resume（不清结果、resume_from>0）。
        was_resume = bool(getattr(self, '_resume_requested', False))
        self._resume_requested = False
        # 【修复】防重入检查统一下沉到本入口：向导、发送到扫描器、继续扫描共用同一防护，
        # 堵住旧 worker 运行中被覆盖成孤儿的双启动问题
        if getattr(self, 'worker', None) and self.worker.isRunning():
            self._log("扫描已在进行中，请先停止当前扫描再启动新的扫描")
            QMessageBox.warning(self, "扫描进行中", "已有扫描任务在运行，请先停止当前扫描再启动新的扫描。")
            return
        self._scan_finished_handled = False
        url = self.url_input.text().strip()
        # 【修复 P3-2】目标地址不带协议头（如 127.0.0.1:5000/level1）此前照常开扫，
        # 结果行全是 status_code=0，只有日志一行报错。像代理输入框一样自动补 http://
        # 并回填输入框，保证日志/报告/详情口径一致。
        if url and not re.match(r"^https?://", url, re.I):
            url = "http://" + url
            self.url_input.setText(url)
            self._log("目标地址未带协议头，已自动补全 http://")
        # 【M5】新扫描开始：清空导出发现列表，记录参数快照（含脱敏 Cookie）
        # （修复：url 赋值必须在前——此前快照引用了尚未赋值的 url，点击开始扫描即崩溃）
        # 【修复 P1 续扫导出】续扫（resume）不得清空 _export_findings：停止→续扫→
        # 导出的报告此前只含续扫段发现（界面 17 条 vs 报告 7 条的根因）。
        # 漏洞发现列表随 findings_table 一样跨轮累计。
        _resume_now = bool(was_resume and getattr(self, '_scan_resume_index', 0) > 0)
        if not _resume_now:
            self._export_findings = []
            self._scan_tested_cumulative = 0
            self._scan_skipped_cumulative = 0
            self._acc_finding_keys = []  # 【P2-1】全新扫描重置跨段去重键
        self._export_scan_params = {
            "target_url": url,
            "file_param": self.param_input.currentText().strip() or "file",
            "upload_dir": self.upload_dir_input.text().strip() or None,
            "max_payloads": self.payload_limit_spin.value(),
            "timeout": self.timeout_spin.value(),
            "concurrency": self.concurrency_combo.currentData() if getattr(self, "concurrency_combo", None) else 5,
            "scan_mode": self._get_scan_mode() or "security",
            "cookies": (self.cookie_input.text().strip() or None) if hasattr(self, "cookie_input") else None,
        }
        
        if not url:
            self._log("错误: 请输入目标URL")
            return
        
        self._log(f"=== 开始扫描准备 ===")
        self._log(f"目标URL: {url}")
        self._log(f"文件参数: {self.param_input.currentText().strip() or 'file'}")
        self._log(f"Payload上限: {self.payload_limit_spin.value()}")
        self._log(f"超时时间: {self.timeout_spin.value()}秒")
        self._log(f"Raw上传: {'开' if self.use_raw_upload_cb.isChecked() else '关'}")
        self._log(f"环境指纹: {'开' if self.use_fingerprint_cb.isChecked() else '关'}")
        
        # 获取扫描模式配置
        scan_mode = self._get_scan_mode()
        strategy_mode = self._get_strategy_mode()
        webshell_config = self._get_webshell_config()
        self._log(f"测试模式: {'渗透测试' if scan_mode == 'penetration' else '安全测试'}")
        if webshell_config.get("enabled"):
            self._log(f"WebShell配置: 密码={_mask_secret(webshell_config['password'])}, 类型={webshell_config['type']}")
        
        # 获取用户选择的后缀
        selected_exts = self._get_selected_extensions()
        if not selected_exts:
            self._log("错误: 请至少选择一个测试后缀")
            return
        
        # 【修复】渗透模式确认合并为单一对话框：模式说明 + 目标 URL + 可执行后缀 + 风险提示，
        # 不再出现"渗透确认 + 可执行文件确认"两次弹窗
        if scan_mode == "penetration":
            exec_exts = {'exe', 'dll', 'bat', 'cmd', 'vbs', 'ps1', 'hta', 'scr', 'cpl', 'sh', 'bash', 'elf', 'so'}
            selected_exec = [ext for ext in selected_exts if ext.lstrip('.').lower() in exec_exts]
            exec_note = ""
            if selected_exec:
                exec_note = (
                    f"\n将上传以下类型的可执行文件后缀：{', '.join(selected_exec)}\n"
                    "这些文件可能在目标服务器执行，可能触发安全防护或造成系统损害。\n"
                )
            reply = QMessageBox.question(
                self,
                "渗透模式确认",
                f"即将以【渗透测试模式】扫描目标：\n{url}\n"
                f"{exec_note}\n"
                "该模式会上传 WebShell 等攻击载荷（连接密码在日志页已脱敏显示）。\n"
                "请确认你已获得对目标系统的测试授权。是否继续？",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No
            )
            if reply != QMessageBox.Yes:
                # 用户取消扫描
                self._log("[取消] 已取消扫描")
                return
        
        self._log(f"测试后缀: {', '.join(selected_exts)}")
        
        # 收集配置
        # 【修复】代理输入统一走 ProxyConfig 规范化（Issue #8 / P0-3）：
        # 无 scheme 自动补 http://、支持 socks5 与 user:pass 认证，
        # 非法输入显式报错并阻止开扫，杜绝"用户以为在抓包、实际裸发直连"。
        self._scan_proxy_config = None
        proxy_dict = None
        if self.use_proxy_cb.isChecked():
            proxy_text = self.proxy_input.text().strip()
            if proxy_text:
                try:
                    from core.proxy_config import ProxyConfig
                    pc = ProxyConfig.parse(proxy_text)
                except ValueError as e:
                    QMessageBox.warning(
                        self,
                        "代理配置错误",
                        f"代理地址无效：{e}\n\n"
                        "示例：http://127.0.0.1:8080 或 socks5://user:pass@ip:1080"
                    )
                    return
                self._scan_proxy_config = pc
                proxy_dict = pc.for_httpx()
                # 【修复 P1】日志不得带凭据：url 含 user:pass，改用 url_no_auth
                self._log(f"代理: {pc.url_no_auth}")
        
        headers = {}
        
        resuming = bool(was_resume and self._scan_resume_index > 0)
        if not resuming:
            self.results_table.clear_results()
            self.findings_table.clear_results()
            self.details_text.clear()
            self.traffic_viewer.clear_logs()
        self._scan_stop_requested = False
        if not resuming:
            self._scan_progress_current = 0
            self._scan_progress_total = 0
            self._scan_resume_index = 0
        
        # 更新UI
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.resume_btn.setEnabled(False)
        self._scan_finished_handled = False
        
        self._log("正在创建扫描工作线程...")
        
        # 启动工作线程
        self.worker = AsyncScannerWorker(
            target_url=url,
            file_param=self.param_input.currentText().strip() or "file",
            upload_dir=self.upload_dir_input.text().strip() or None,
            proxies=proxy_dict,
            headers=headers,
            cookies=self.cookie_input.text().strip() or None,
            max_payloads=self.payload_limit_spin.value(),
            timeout=self.timeout_spin.value(),
            use_raw_multipart=self.use_raw_upload_cb.isChecked(),
            use_fingerprint=self.use_fingerprint_cb.isChecked(),
            smart_extensions=self.smart_ext_cb.isChecked(),  # 【新增】智能优选（按指纹前置匹配 payload）
            selected_extensions=selected_exts,
            scan_mode=scan_mode,  # 【新增】扫描模式
            webshell_config=webshell_config,  # 【新增】WebShell配置
            request_template=getattr(self, '_pending_request_template', None),
            custom_payloads=self._custom_payloads,
            strategy_mode=strategy_mode,
            concurrency=self.concurrency_combo.currentData() if getattr(self, "concurrency_combo", None) else 5,
            resume_from=self._scan_resume_index if resuming else 0,
            initial_finding_keys=(getattr(self, '_acc_finding_keys', None) or None) if resuming else None,
            resume_order_sig=getattr(self, '_scan_resume_order_sig', '') if resuming else '',
            verify_ssl=not self.verify_ssl_cb.isChecked(),
            # 【修复 P1】续扫续号：新 engine 的流量 id 从上轮最大 id 续起，
            # 防止与流量面板里上一轮的行撞号（颜色/跳转/详情联动错位）
            log_id_base=(max((getattr(l, 'id', 0) for l in self.traffic_viewer.logs), default=0)
                         if resuming else 0),
        )
        self._pending_request_template = None
        
        self._log("连接工作线程信号...")
        
        # 确保信号正确连接（使用队列连接避免线程问题）
        from PySide6.QtCore import Qt
        self.worker.progress.connect(self._log, type=Qt.QueuedConnection)
        self.worker.finding_found.connect(self._on_finding, type=Qt.QueuedConnection)
        self.worker.result_found.connect(self._on_result, type=Qt.QueuedConnection)
        self.worker.traffic_log.connect(self._on_traffic, type=Qt.QueuedConnection)
        self.worker.traffic_update.connect(self._on_traffic_update, type=Qt.QueuedConnection)  # 【新增】
        self.worker.progress_update.connect(self._on_progress, type=Qt.QueuedConnection)
        self.worker.finished.connect(self._on_finished, type=Qt.QueuedConnection)
        
        # 通知worker信号已连接
        if hasattr(self.worker, 'connect_signals_safe'):
            self.worker.connect_signals_safe()
        
        self._log("检查worker状态...")
        self._log(f"worker.isRunning(): {self.worker.isRunning()}")
        self._log(f"worker.target_url: {self.worker.target_url}")
        self._log(f"worker.max_payloads: {self.worker.max_payloads}")
        
        self._log("启动工作线程...")
        self.worker.start()
        self._log("工作线程已启动")
        
        # 延迟检查worker状态
        QTimer.singleShot(1000, self._check_worker_status)
    
    def _check_worker_status(self):
        """检查worker线程状态 - 增强版本"""
        if self.worker:
            is_running = self.worker.isRunning()
            self._log(f"Worker状态检查 - isRunning: {is_running}")
            
            if not is_running:
                self._log("警告: Worker线程似乎停止了")
                # 检查是否异常停止
                if hasattr(self.worker, 'isFinished') and self.worker.isFinished():
                    self._log("Worker已完成（可能是正常完成）")
                else:
                    self._log("Worker异常停止")
                    # 尝试恢复UI状态
                    self._on_finished(None)
            else:
                self._log("Worker正在正常运行")
                # 继续监控
                QTimer.singleShot(2000, self._check_worker_status)
        # 正常 finished 信号独占收尾；遗留定时器不能用 None 覆盖真实 ScanResult。
    
    def _stop_scan(self):
        """停止扫描 - 立即响应不等待（协作式停止，worker 后台自然结束）

        【清理】return 之后的旧兜底代码（wait/清引用/恢复 UI）为不可达死代码，
        已删除——真实收尾统一在 _on_finished。
        """
        self._log("用户请求停止扫描...")

        # 【修复】先禁用停止按钮，防止重复点击
        self.stop_btn.setEnabled(False)
        self._scan_stop_requested = True
        tested = len(self.results_table.results)
        total = self._scan_progress_total or self.payload_limit_spin.value()
        current = self._scan_progress_current or tested
        message = f"正在停止扫描 — 已测试 {tested} 项（进度 {current}/{total}）"
        self.progress_label.setText(message)
        self.status_bar.showMessage(message)
        if self.worker and self.worker.isRunning():
            self.worker.stop()

    def _resume_scan(self):
        """从停止时保存的 Payload 索引继续，保留已有结果和流量。"""
        if self._scan_resume_index <= 0:
            return
        self._resume_requested = True
        self._log(f"从第 {self._scan_resume_index + 1} 个 Payload 继续扫描")
        self._start_scan()
    
    def _on_result(self, result: dict):
        """处理扫描结果 - 实时添加到结果表格"""
        self.results_table.add_result(result)
        tested = len(self.results_table.results)
        skipped = max(0, self._scan_progress_current - tested)
        verified = sum(1 for item in self.results_table.results if item.get('is_vulnerability'))
        self.scan_state_label.setText(
            f"计划: {self._scan_progress_total or '?'} | 已测: {tested} | 跳过: {skipped} | 已验证: {verified}"
        )
    
    def _on_finding(self, finding):
        """处理漏洞发现"""
        # 【M5】维护导出用发现列表（含 OOB 独立证据等全部发现）
        if not hasattr(self, '_export_findings'):
            self._export_findings = []
        self._export_findings.append(finding)
        self.findings_table.add_finding(finding)

    def _export_report(self):
        """【M5】导出扫描报告（html/json/txt，认证材料默认脱敏）。"""
        try:
            from pathlib import Path as _Path
            from core.report_exporter import build_report_payload, export_report
            import config as _cfg
            from datetime import datetime as _dt

            findings = getattr(self, '_export_findings', []) or []
            results = list(getattr(self.results_table, 'results', []) or [])
            if not findings and not results:
                QMessageBox.information(self, "导出报告", "当前没有可导出的扫描结果。")
                return
            fmt_map = {".html": "html", ".json": "json", ".txt": "txt"}
            default_name = f"uploadranger_report_{_dt.now().strftime('%Y%m%d_%H%M%S')}.html"
            # 【修复 P3 导出弹窗】顺序改为先问脱敏、再选保存位置；按钮中文化；
            # 默认"否=原样输出"（与 P2-3 默认原样一致）；记住上次选择。
            _mask = bool(getattr(self, "_last_mask_choice", False))
            _box = QMessageBox(self)
            _box.setWindowTitle("认证材料脱敏")
            _box.setText(
                "报告中是否对 Cookie / Authorization / Token 等认证材料脱敏？\n\n"
                "是 = 脱敏（认证材料打码，适合分享存档）\n"
                "否 = 原样导出（保留完整请求原文，自用取证）")
            _yes = _box.addButton("是（脱敏）", QMessageBox.YesRole)
            _no = _box.addButton("否（原样）", QMessageBox.NoRole)
            _box.setDefaultButton(_no if not _mask else _yes)
            _box.exec()
            _mask = _box.clickedButton() is _yes
            self._last_mask_choice = _mask

            path, _selected = QFileDialog.getSaveFileName(
                self, "导出扫描报告", default_name,
                "HTML (*.html);;JSON (*.json);;TXT (*.txt)")
            if not path:
                return
            fmt = fmt_map.get(_Path(path).suffix.lower(), "html")
            payload = build_report_payload(
                target=self.url_input.text().strip() or "",
                findings=[f.to_dict() if hasattr(f, 'to_dict') else dict(f) for f in findings],
                results=results,
                traffic_history=[
                    {"status_code": getattr(l, 'status_code', 0)}
                    for l in getattr(self.traffic_viewer, 'logs', [])
                ],
                scan_params=getattr(self, '_export_scan_params', {}) or {},
                version=_cfg.VERSION,
                mask=_mask,
            )
            out = export_report(payload, fmt, path)
            self._log(f"[M5] 报告已导出: {out}（认证材料{'已脱敏' if _mask else '原样保留'}）")
            QMessageBox.information(self, "导出报告", f"报告已导出:\n{out}")
        except Exception as exc:
            self._log(f"[M5] 报告导出失败: {exc}")
            QMessageBox.warning(self, "导出报告", f"导出失败: {exc}")
    
    def _on_traffic(self, log):
        """处理流量日志"""
        self.traffic_viewer.add_log(log)
    
    def _on_traffic_update(self, log_id: int, is_success: bool):
        """处理流量日志更新（is_success 状态变化）"""
        self.traffic_viewer.update_log_success(log_id, is_success)
    
    def _on_progress(self, percent, message):
        """处理进度更新 - 增强版本"""
        try:
            match = re.search(r'\((\d+)\s*/\s*(\d+)\)', message or '')
            if match:
                self._scan_progress_current = int(match.group(1))
                self._scan_progress_total = int(match.group(2))
            tested = len(self.results_table.results)
            skipped = max(0, self._scan_progress_current - tested)
            verified = sum(1 for item in self.results_table.results if item.get('is_vulnerability'))
            self.scan_state_label.setText(
                f"计划: {self._scan_progress_total or '?'} | 已测: {tested} | 跳过: {skipped} | 已验证: {verified}"
            )
            self._log(f"进度更新: {percent}% - {message}")
            
            # 确保进度条有最小值显示
            if percent == 0:
                self.progress_bar.setValue(1)  # 显示最小进度，避免看起来卡住
                self.progress_bar.setFormat("初始化中...")  # 显示状态文本
            else:
                self.progress_bar.setValue(percent)
                self.progress_bar.setFormat(f"%p%")  # 显示百分比
            
            self.progress_label.setText(message)
            self.status_bar.showMessage(message)
            # 【修复】本槽由 queued signal 驱动、天然分帧，不再调用 processEvents()——
            # 递归分发事件会在进度处理期间嵌套执行 _on_finished/按钮点击等其它槽，是重入根源
            
        except Exception as e:
            print(f"进度更新异常: {e}")
            # 降级处理，确保UI不崩溃
            try:
                self.progress_bar.setValue(0)
                self.status_bar.showMessage("进度更新错误")
            except:
                pass
    
    def _on_finished(self, result):
        """扫描完成 - 增强版本，处理各种异常情况"""
        if getattr(self, '_scan_finished_handled', False):
            return
        self._scan_finished_handled = True
        self._log("=== 扫描完成处理开始 ===")
        
        # 确保UI状态正确恢复
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        
        # 清理worker引用
        # 【修复 P2】sender 校验：finished 走 QueuedConnection，旧扫描的 finished
        # 派发前若再次开扫，这里会把"新 worker"引用误清 → 防重入失效、新扫描无法停止。
        # 只有 finished 来自当前 worker 才允许清理。
        if self.worker:
            if self.sender() is not None and self.sender() is not self.worker:
                self._log("[提示] 收到过期扫描的 finished 信号，忽略（当前扫描仍在进行）")
                self._scan_finished_handled = False  # 当前扫描结束后仍需正常收尾
                return
            try:
                if self.worker.isRunning():
                    self.worker.wait(1000)  # 等待最多1秒
                self.worker = None
            except Exception as e:
                self._log(f"清理worker时出错: {e}")
        
        # 【修复 P2-1】跨段漏洞去重键累计：本段 scanner 导出的 stats['finding_keys']
        # 存起来，续扫时传给新 scanner（initial_finding_keys），同一目标同一最终后缀
        # 不再在续扫段重复生成 finding（此前漏洞数虚高 24 vs 23 即此因）。
        try:
            _fk = list((getattr(result, 'stats', {}) or {}).get('finding_keys') or [])
            if _fk:
                _acc = set(tuple(k) for k in (getattr(self, '_acc_finding_keys', None) or []))
                _acc.update(tuple(k) for k in _fk)
                self._acc_finding_keys = [list(k) for k in _acc]
        except Exception:
            pass

        # 处理结果统计
        try:
            result_count = len(self.results_table.results)

            # 【修复 P2 计数口径】完成态漏洞数同样用累计口径（与漏洞表/导出一致）；
            # result.findings 只是本轮段内新增。
            vuln_count = len(getattr(self, '_export_findings', []) or [])

            # 【BUG-6修复】区分两种"成功"：
            #   analyzed_success: 分析器判定成功（含分支2，可能无HTTP验证）
            #   verified_success:  已完成文件访问验证的上传；漏洞表会按影响归并，二者不必相等。
            analyzed_success = sum(1 for r in self.results_table.results if r.get('is_success'))
            verified_success = sum(1 for r in self.results_table.results if r.get('is_vulnerability'))

            was_stopped = bool(
                self._scan_stop_requested or
                (result and getattr(result, 'stats', {}).get('stopped'))
            )
            if was_stopped:
                # 【修复 P2 计数口径】stats.payloads_tested 是"本轮段"数（每次
                # scan() 新建 ScanResult 归零），而 planned 是全队列总数——续扫后
                # 出现"已测 9/682、漏洞 7（本轮）"对不上"结果 27、已验证 17（累计）"
                # 的口径分裂。统一为累计口径：GUI 侧维护跨轮累计 tested/skipped。
                tested_seg = getattr(result, 'stats', {}).get('payloads_tested', result_count) if result else result_count
                planned = getattr(result, 'stats', {}).get('payloads_planned', self._scan_progress_total) if result else self._scan_progress_total
                skipped_seg = getattr(result, 'stats', {}).get('payloads_skipped', 0) if result else 0
                tested = int(getattr(self, '_scan_tested_cumulative', 0)) + int(tested_seg)
                skipped = int(getattr(self, '_scan_skipped_cumulative', 0)) + int(skipped_seg)
                self._scan_tested_cumulative = tested
                self._scan_skipped_cumulative = skipped
                vuln_total = len(getattr(self, '_export_findings', []) or [])
                self._scan_resume_index = getattr(result, 'stats', {}).get('next_payload_index', 0) if result else 0
                # 【修复 P1】续扫需带上轮 payload 顺序签名，顺序变化时扫描器回退从头扫
                self._scan_resume_order_sig = getattr(result, 'stats', {}).get('payloads_order_sig', '') if result else ''
                message = (f"扫描已停止 — 累计已测 {tested}/{planned or '?'} 项"
                           f"（本轮新增 {tested_seg}），累计跳过 {skipped} 项，已验证 {verified_success} 项")
                self.status_bar.showMessage(message)
                self.progress_label.setText(message)
                self.stats_label.setText(
                    f"已停止: {tested}/{planned or '?'} | 结果: {result_count} | 已验证: {verified_success} | 漏洞: {vuln_total}"
                )
                self._log(message)
                self._scan_stop_requested = False
                self.resume_btn.setEnabled(bool(self._scan_resume_index and planned and self._scan_resume_index < planned))
                self.scan_state_label.setText(
                    f"计划: {planned or '?'} | 已测: {tested} | 跳过: {skipped} | 已验证: {verified_success}"
                )
                return
            elif result_count == 0:
                self._log("扫描完成，但没有发现任何结果")
                self.status_bar.showMessage("扫描完成 - 未发现上传漏洞")
            else:
                self.status_bar.showMessage(
                    f"扫描完成 - 共测试 {result_count} 个payload，"
                    f"响应判定成功 {analyzed_success} 个，已验证上传 {verified_success} 个，"
                    f"发现 {vuln_count} 个漏洞"
                )

            # 【修复 P3-1】收尾如实显示跳过数（自适应模式计划 1200、实测 81、跳过
            # 1119 时，界面此前停在"跳过: 0"且进度 7-10%），并把进度条推到 100%。
            # 【v1.4.1 补】正常完成路径此前只读 _scan_skipped_cumulative（仅在
            # 停止/续扫路径更新），导致"计划 400 / 实测 30 / 跳过 370、界面 [0]"；
            # 现把本轮 result.stats.payloads_skipped 一并累计。
            _skipped_total = int(getattr(self, '_scan_skipped_cumulative', 0) or 0)
            _skipped_seg = 0
            if result:
                try:
                    _skipped_seg = int((getattr(result, 'stats', {}) or {}).get('payloads_skipped', 0) or 0)
                except (TypeError, ValueError):
                    _skipped_seg = 0
            _skipped_total += _skipped_seg
            self._scan_skipped_cumulative = _skipped_total
            _planned_total = int(getattr(self, '_scan_progress_total', 0) or 0)
            self.progress_bar.setValue(100)
            self.scan_state_label.setText(
                f"计划: {_planned_total or '?'} | 已测: {result_count} | 跳过: {_skipped_total} | "
                f"已验证: {verified_success} | 漏洞: {vuln_count}"
            )
            if _skipped_total:
                self._log(f"扫描收尾：计划 {_planned_total} 个，实测 {result_count} 个，智能跳过 {_skipped_total} 个")

            self.stats_label.setText(
                f"结果: {result_count} | 响应成功: {analyzed_success} | 已验证: {verified_success} | 漏洞: {vuln_count}"
            )
            self._log(
                f"扫描完成！共测试 {result_count} 个payload，"
                f"响应判定成功 {analyzed_success} 个，已验证上传 {verified_success} 个，"
                f"发现 {vuln_count} 个漏洞"
            )
            
        except Exception as e:
            self._log(f"处理扫描结果时出错: {e}")
            self.status_bar.showMessage("扫描完成 - 结果处理出错")
            self.stats_label.setText("结果: 错误")
        
        self._log("=== 扫描完成处理结束 ===")
    
    def _on_result_row_changed(self, row: int, _col: int, _prev_row: int, _prev_col: int):
        """【修复 P2 详情不一致】键盘导航（方向键）同步刷新右侧详情面板。
        与鼠标点击（itemClicked）等价；同行重复信号（selectRow 引发）直接忽略。"""
        if row < 0 or row == getattr(self, "_last_detail_row", -1):
            return
        self._last_detail_row = row
        item = self.results_table.item(row, 0)
        if item is not None:
            self._on_result_selected(item)

    def _on_result_selected(self, item):
        """结果选择事件 - 【修复】添加整行高亮和滚动定位"""
        row = item.row()
        
        # 【修复】选中整行并滚动到该行
        self.results_table.selectRow(row)
        self.results_table.scrollToItem(item, QTableWidget.PositionAtCenter)
        
        result = self.results_table.item(row, 0).data(Qt.UserRole)
        
        if result:
            req_headers = result.get('request_headers', 'N/A')
            res_headers = result.get('response_headers', 'N/A')
            res_body = result.get('response_body', 'N/A')
            
            details = f"""文件名: {result.get('filename', 'N/A')}
类型: {result.get('payload_type', 'N/A')}
描述: {result.get('description', 'N/A')}
状态码: {result.get('status_code', 'N/A')}
是否成功: {'是' if result.get('is_success') else '否'}
成功概率: {result.get('success_probability', 0)}%
路径泄露: {result.get('path_leaked', 'N/A')}
响应长度: {result.get('response_length', 'N/A')} bytes

[请求头]
{req_headers}

[响应头]
{res_headers}

[响应体]
{result.get('response_body', 'N/A')}
"""
            self.details_text.setPlainText(details)
    
    def _on_finding_row_changed(self, row: int, _col: int, _prev_row: int, _prev_col: int):
        """【修复 P2 详情不一致】漏洞表键盘导航同步刷新详情（同行信号忽略）。"""
        if row < 0 or row == getattr(self, "_last_finding_detail_row", -1):
            return
        self._last_finding_detail_row = row
        item = self.findings_table.item(row, 0)
        if item is not None:
            self._on_finding_selected(item)

    def _on_finding_selected(self, item):
        """漏洞选择事件 - 【修复】添加整行高亮和滚动定位"""
        row = item.row()
        
        # 【修复】选中整行并滚动到该行
        self.findings_table.selectRow(row)
        self.findings_table.scrollToItem(item, QTableWidget.PositionAtCenter)
        
        finding = self.findings_table.item(row, 0).data(Qt.UserRole)
        
        if finding:
            req_data = finding.request_data or 'N/A'
            res_data = finding.response_data or 'N/A'
            
            details = f"""漏洞名称: {finding.name}
描述: {finding.description}
风险等级: {finding.risk_level}
置信度: {finding.confidence}
URL: {finding.url}
Payload: {finding.payload}
证明: {finding.proof}
修复建议: {finding.remediation}
时间: {finding.timestamp.strftime('%Y-%m-%d %H:%M:%S')}

[请求数据]
{req_data}

[响应数据]
{res_data}
"""
            self.details_text.setPlainText(details)
    
    def _clear_results(self):
        """清除结果"""
        self.results_table.clear_results()
    
    def _jump_to_first_success(self):
        """【修复】跳转到成功响应项 - 支持循环跳转到下一个"""
        if not self.results_table.results:
            self._log("没有扫描结果")
            return
        
        # 获取当前选中的行，用于确定从哪个位置开始查找
        current_row = -1
        selected_items = self.results_table.selectedItems()
        if selected_items:
            current_row = selected_items[0].row()
        
        # 查找下一个成功的响应（从当前选中位置之后开始）
        found = False
        start_row = current_row + 1 if current_row >= 0 else 0
        
        # 先查找当前位置之后的
        for row in range(start_row, len(self.results_table.results)):
            result = self.results_table.results[row]
            if result.get('is_success', False):
                self._select_and_jump_to_result(row, result)
                found = True
                return
        
        # 如果没找到，从头开始查找（循环）
        if not found and current_row >= 0:
            for row in range(0, min(start_row, len(self.results_table.results))):
                result = self.results_table.results[row]
                if result.get('is_success', False):
                    self._select_and_jump_to_result(row, result)
                    found = True
                    return
        
        if not found:
            self._log("没有找到成功的响应")
    
    def _select_and_jump_to_result(self, row: int, result: dict):
        """【新增】选中结果并同步跳转到请求/响应界面"""
        # 1. 在扫描结果表格中选中
        self.results_table.selectRow(row)
        item = self.results_table.item(row, 0)
        if item:
            self.results_table.scrollToItem(item, QTableWidget.PositionAtCenter)
            self._on_result_selected(item)
        
        # 2. 【修复】同步跳转到请求/响应界面的对应数据包
        log_id = result.get('verification_log_id') or result.get('log_id')
        if log_id:
            # 切换到请求/响应标签
            for i in range(self.tabs.count()):
                if self.tabs.tabText(i) == "请求/响应":
                    self.tabs.setCurrentIndex(i)
                    break
            # 跳转到对应的流量日志
            if self.traffic_viewer.jump_to_log(log_id):
                self._log(f"已跳转到第 {row + 1} 个成功响应 (ID: {log_id})")
            else:
                self._log(f"已跳转到第 {row + 1} 个成功响应")
        else:
            self._log(f"已跳转到第 {row + 1} 个成功响应")
    
    def _clear_findings(self):
        """清除漏洞发现"""
        self.findings_table.clear_results()
    
    def _load_to_repeater(self, request_data):
        """加载请求到Repeater"""
        # 处理ProxyRequest对象或字典
        if hasattr(request_data, 'method'):
            # ProxyRequest对象
            data = {
                'method': request_data.method,
                'url': request_data.url if request_data.url.startswith('http') else f"http://{request_data.host}{request_data.url}",
                'request_headers': "\n".join([f"{k}: {v}" for k, v in request_data.headers.items()]),
                'request_body': request_data.body.decode('utf-8', errors='ignore') if request_data.body else ''
            }
        elif isinstance(request_data, dict) and ('request_body' in request_data or 'raw_request' in request_data):
            # 扫描结果字典
            data = {
                'method': request_data.get('method', 'POST'),
                'url': request_data.get('url', ''),
                'request_headers': request_data.get('request_headers', ''),
                'request_body': request_data.get('request_body', '')
            }
        else:
            data = request_data
        
        self.repeater.load_request(data)
        self.tabs.setCurrentIndex(3)  # 切换到Repeater标签
        self._log("请求已加载到Repeater")
    
    def _load_to_intruder(self, request_data):
        """加载请求到Intruder"""
        if isinstance(request_data, dict) and request_data.get('raw_request') and not request_data.get('method'):
            # Raw-only 入口（例如 Repeater 右键）也必须转换成 Intruder 可编辑模板。
            raw = str(request_data['raw_request']).replace('\r\n', '\n')
            lines = raw.split('\n')
            first = lines[0].split()
            if len(first) >= 2:
                body_at = next((i for i, line in enumerate(lines[1:], 1) if not line.strip()), len(lines))
                hdrs = []
                for line in lines[1:body_at]:
                    if ':' in line:
                        hdrs.append(line)
                request_data = {
                    'method': first[0],
                    'url': first[1],
                    'request_headers': '\n'.join(hdrs),
                    'request_body': '\n'.join(lines[body_at + 1:]) if body_at < len(lines) else '',
                    'raw_request': request_data['raw_request'],
                }
        # 处理ProxyRequest对象或字典
        if hasattr(request_data, 'method'):
            # ProxyRequest对象
            data = {
                'method': request_data.method,
                'url': request_data.url if request_data.url.startswith('http') else f"http://{request_data.host}{request_data.url}",
                'request_headers': "\n".join([f"{k}: {v}" for k, v in request_data.headers.items()]),
                'request_body': request_data.body.decode('utf-8', errors='ignore') if request_data.body else ''
            }
        elif 'request_body' in request_data:
            # 扫描结果字典
            data = {
                'method': request_data.get('method', 'POST'),
                'url': request_data.get('url', ''),
                'request_headers': request_data.get('request_headers', ''),
                'request_body': request_data.get('request_body', '')
            }
        else:
            data = request_data
        
        self.intruder.load_request(data)
        self.tabs.setCurrentWidget(self.intruder)
        self._log("请求已加载到Intruder")
    
    def _update_payload_types(self):
        """更新Payload类型列表"""
        lang = self.payload_lang_combo.currentText().lower()
        
        self.payload_type_combo.clear()
        
        shells = {}
        if lang == "php":
            shells = self.shell_generator.get_php_shells()
        elif lang == "asp":
            shells = self.shell_generator.get_asp_shells()
        elif lang == "jsp":
            shells = self.shell_generator.get_jsp_shells()
        elif lang == "python":
            shells = self.shell_generator.get_python_shells()
        elif lang == "perl":
            shells = self.shell_generator.get_perl_shells()
        
        for key, info in shells.items():
            self.payload_type_combo.addItem(info['name'], key)
    
    def _generate_payload(self):
        """生成Payload"""
        lang = self.payload_lang_combo.currentText().lower()
        shell_type = self.payload_type_combo.currentData()
        
        shell = self.shell_generator.generate_shell(lang, shell_type, self.payload_password.text().strip() or None)
        
        if shell:
            code = f"# {shell['name']}\n"
            if shell.get('password'):
                code += f"# 密码: {shell['password']}\n"
            code += f"# 用法: {shell.get('usage', 'N/A')}\n\n"
            code += shell['code']
            self.payload_code.setPlainText(code)
    
    def _copy_payload(self):
        """复制Payload"""
        clipboard = QApplication.clipboard()
        clipboard.setText(self.payload_code.toPlainText())
        self._log("代码已复制到剪贴板")
    
    def _save_payload(self):
        """保存Payload"""
        filename, _ = QFileDialog.getSaveFileName(
            self, "保存文件", "shell.php", "PHP文件 (*.php);;所有文件 (*.*)"
        )
        if filename:
            with open(filename, 'w', encoding='utf-8') as f:
                f.write(self.payload_code.toPlainText())
            self._log(f"文件已保存: {filename}")
    
    def _batch_generate_payloads(self):
        """批量生成所有Payload"""
        lang = self.payload_lang_combo.currentText().lower()
        
        shells = {}
        if lang == "php":
            shells = self.shell_generator.get_php_shells()
        elif lang == "asp":
            shells = self.shell_generator.get_asp_shells()
        elif lang == "jsp":
            shells = self.shell_generator.get_jsp_shells()
        elif lang == "python":
            shells = self.shell_generator.get_python_shells()
        elif lang == "perl":
            shells = self.shell_generator.get_perl_shells()
        
        # 批量生成所有shell
        all_code = f"# {lang.upper()} WebShell 批量生成\n"
        all_code += f"# 共 {len(shells)} 个\n"
        all_code += "=" * 60 + "\n\n"
        
        for key, info in shells.items():
            shell = self.shell_generator.generate_shell(lang, key, self.payload_password.text().strip() or None)
            if shell:
                all_code += f"# {'=' * 50}\n"
                all_code += f"# {shell['name']}\n"
                if shell.get('password'):
                    all_code += f"# 密码: {shell['password']}\n"
                all_code += f"# 用法: {shell.get('usage', 'N/A')}\n"
                all_code += f"# {'=' * 50}\n\n"
                all_code += shell['code']
                all_code += "\n\n"
        
        self.payload_code.setPlainText(all_code)
        self._log(f"批量生成完成，共 {len(shells)} 个 {lang.upper()} WebShell")
    
    def _generate_bypass(self):
        """生成绕过payload"""
        filename = self.bypass_filename.text()
        extension = self.bypass_ext.text()
        
        payloads = self.bypass_generator.generate_all_payloads(filename, extension)
        
        self.bypass_table.setRowCount(0)
        
        for payload in payloads:
            row = self.bypass_table.rowCount()
            self.bypass_table.insertRow(row)
            
            self.bypass_table.setItem(row, 0, QTableWidgetItem(payload.get('filename', '')))
            self.bypass_table.setItem(row, 1, QTableWidgetItem(payload.get('technique', '')))
            
            severity = payload.get('severity', '低')
            severity_item = QTableWidgetItem(severity)
            if severity == '高':
                severity_item.setForeground(QColor(COLORS['danger']))
            elif severity == '中':
                severity_item.setForeground(QColor(COLORS['warning']))
            self.bypass_table.setItem(row, 2, severity_item)
            
            desc_item = QTableWidgetItem(payload.get('description', ''))
            desc_item.setToolTip(payload.get('description', ''))
            self.bypass_table.setItem(row, 3, desc_item)
    
    def _export_bypass(self):
        """导出绕过字典"""
        filename, _ = QFileDialog.getSaveFileName(
            self, "导出字典", "bypass_dict.txt", "文本文件 (*.txt)"
        )
        if filename:
            with open(filename, 'w', encoding='utf-8') as f:
                for row in range(self.bypass_table.rowCount()):
                    fname = self.bypass_table.item(row, 0).text()
                    f.write(fname + '\n')
            self._log(f"字典已导出: {filename}")
    
    def _generate_polyglot(self):
        """生成Polyglot"""
        polyglot_type = self.polyglot_type.currentData()
        php_code = self.polyglot_code.text()

        # 【新增】结构注入型分派：真实底图（自定义或随机）+ PHP 代码注入结构段
        if polyglot_type in ("struct_png", "struct_jpg"):
            try:
                self._generate_struct_polyglot(polyglot_type, php_code)
            except Exception as e:
                QMessageBox.warning(self, "生成失败",
                                    f"结构注入型图片马生成失败:\n{e}\n\n"
                                    "请确认所选底图为有效 PNG/JPG 图片。")
            return

        polyglots = self.polyglot_generator.get_all_polyglots(php_code)

        if polyglot_type in polyglots:
            info = polyglots[polyglot_type]
            self.polyglot_data = info['generator']()
            self.polyglot_ext = info['extension']

            # 显示文件类型信息
            is_binary = isinstance(self.polyglot_data, bytes)
            file_type = "二进制" if is_binary else "文本"
            self.polyglot_info.setText(
                f"{info['name']}: {info['description']} "
                f"[{file_type}文件，扩展名: {info['extension']}]"
            )

            # 【新增】图片预览 + 有效性校验徽章：图片马生成器应"所见即所得"
            self._update_polyglot_image_preview()

            if is_binary:
                hex_preview = self.polyglot_data[:256].hex(' ')
                formatted = f"# 这是二进制文件的前256字节十六进制预览\n"
                formatted += f"# 文件类型: {info['name']}\n"
                formatted += f"# 完整大小: {len(self.polyglot_data)} 字节\n\n"
                for i in range(0, len(hex_preview), 48):
                    line = hex_preview[i:i+48]
                    formatted += f"{i:04x}: {line}\n"
                self.polyglot_preview.setText(formatted)

    def _update_polyglot_image_preview(self):
        """【新增】生成产物右侧图片预览 + PIL/魔术字节校验状态。"""
        data = self.polyglot_data
        if not isinstance(data, bytes) or not data:
            self.polyglot_image.clear()
            self.polyglot_image.setText("非二进制产物")
            return
        import io
        from PIL import Image as _PILImage
        pix = None
        status = ""
        color = COLORS['text_secondary']
        magic_ok = data[:3] in (b"GIF", b"\x89P", b"\xff\xd8\xff") or data[:4] == b"%PDF"
        try:
            img = _PILImage.open(io.BytesIO(data))
            img.verify()
            # verify 后重新打开取帧渲染
            img2 = _PILImage.open(io.BytesIO(data))
            img2.thumbnail((220, 220))
            import io as _io2
            buf = _io2.BytesIO()
            img2.save(buf, "PNG")
            from PySide6.QtGui import QPixmap
            pix = QPixmap()
            pix.loadFromData(buf.getvalue(), "PNG")
            status = "✓ 完整图片结构（魔术字节 + PIL 校验通过，可过 getimagesize 类内容校验）"
            color = COLORS['success']
        except Exception:
            if magic_ok:
                status = "△ 仅魔术字节前缀（非完整图片，只对'只查文件头'的校验器有效）"
                color = COLORS['warning']
            else:
                status = "△ 文本/其他产物（无图片结构）"
        if pix and not pix.isNull():
            self.polyglot_image.setPixmap(pix)
        else:
            self.polyglot_image.clear()
            self.polyglot_image.setText("无预览")
        self.polyglot_validate.setText(status)
        self.polyglot_validate.setStyleSheet(f"color: {color}; font-weight: 600; padding: 2px 4px;")

    def _pick_custom_image(self):
        """【新增】选择自定义底图（PNG/JPG）"""
        path, _ = QFileDialog.getOpenFileName(
            self, "选择底图图片", "", "图片 (*.png *.jpg *.jpeg);;所有文件 (*.*)")
        if path:
            self._custom_image_path = path
            self.custom_image_btn.setText("✓ " + os.path.basename(path)[:28])
            self.custom_image_btn.setToolTip(path)

    def _generate_struct_polyglot(self, kind: str, php_code: str):
        """【新增】结构注入型图片马：真实底图（自定义/随机）+ PHP 注入 tEXt/COM 段。

        与简化"签名+文本"不同，产物为结构完整的图片，可通过
        getimagesize/exif_imagetype 类后端内容校验（在线靶场实测）。
        """
        import io, random
        from PIL import Image as _PILImage
        from payloads.polyglot_builder import PolyglotBuilder

        custom = getattr(self, "_custom_image_path", "")
        if custom and os.path.exists(custom):
            source = custom
        else:
            buf = io.BytesIO()
            img = _PILImage.new('RGB', (64, 64),
                                (random.randint(150, 255), random.randint(150, 255), random.randint(150, 255)))
            img.save(buf, 'PNG')
            source = buf.getvalue()

        pb = PolyglotBuilder()
        if kind == "struct_png":
            self.polyglot_data = pb.create_png_text_php(source, php_code)
            self.polyglot_ext = ".png.php"
            type_name = "PNG结构注入型图片马"
        else:
            self.polyglot_data = pb.create_jpeg_com_php(source, php_code)
            self.polyglot_ext = ".jpg.php"
            type_name = "JPEG COM注入型图片马"

        self.polyglot_info.setText(
            f"{type_name} [二进制文件，扩展名: {self.polyglot_ext}]"
            + (f"  底图: {os.path.basename(custom)}" if custom and os.path.exists(custom) else "  底图: 内置随机")
        )
        self._update_polyglot_image_preview()

        if isinstance(self.polyglot_data, bytes):
            hex_preview = self.polyglot_data[:256].hex(' ')
            formatted = f"# 这是二进制文件的前256字节十六进制预览\n"
            formatted += f"# 文件类型: {type_name}\n"
            formatted += f"# 完整大小: {len(self.polyglot_data)} 字节\n\n"
            for i in range(0, len(hex_preview), 48):
                line = hex_preview[i:i+48]
                formatted += f"{i:04x}: {line}\n"
            self.polyglot_preview.setText(formatted)

    def _save_polyglot(self):
        """保存Polyglot"""
        if self.polyglot_data is None:
            self._log("警告: 请先生成polyglot")
            return
        
        # 根据类型确定文件扩展名和描述
        is_binary = isinstance(self.polyglot_data, bytes)
        file_ext = self.polyglot_ext or '.bin'
        
        # 根据扩展名确定文件类型描述
        type_desc = "二进制文件"
        if '.gif' in file_ext:
            type_desc = "GIF图片文件"
        elif '.png' in file_ext:
            type_desc = "PNG图片文件"
        elif '.jpg' in file_ext or '.jpeg' in file_ext:
            type_desc = "JPEG图片文件"
        elif '.svg' in file_ext:
            type_desc = "SVG矢量图文件"
        
        filename, _ = QFileDialog.getSaveFileName(
            self, 
            f"保存{type_desc}", 
            f"polyglot{file_ext}", 
            f"{type_desc} (*{file_ext});;所有文件 (*.*)"
        )
        if filename:
            try:
                if is_binary:
                    with open(filename, 'wb') as f:
                        f.write(self.polyglot_data)
                else:
                    with open(filename, 'w', encoding='utf-8') as f:
                        f.write(self.polyglot_data)
                self._log(f"{type_desc}已保存: {filename}")
                
                # 显示提示信息
                if is_binary:
                    QMessageBox.information(
                        self, 
                        "保存成功", 
                        f"文件已保存: {filename}\n\n"
                        f"这是一个{type_desc}，请使用十六进制编辑器查看，\n"
                        f"直接用文本编辑器打开可能会显示乱码。"
                    )
            except Exception as e:
                QMessageBox.critical(self, "保存失败", f"保存文件时出错: {str(e)}")
                self._log(f"错误: 保存文件失败 - {str(e)}")


def run_gui():
    """运行GUI"""
    # 【修复】过滤PySide6 QThread警告
    import warnings
    warnings.filterwarnings("ignore", category=RuntimeWarning, module="PySide6")

    # 【修复】捕获 mitmproxy 日志处理器在程序退出时的异常
    import logging
    _original_handle = logging.Handler.handle

    def _patched_handle(self, record):
        try:
            return _original_handle(self, record)
        except RuntimeError as e:
            if "Event loop is closed" in str(e):
                return  # 忽略事件循环关闭错误
            raise

    logging.Handler.handle = _patched_handle

    # 【C2 清理】移除无用的 SelectorEventLoopPolicy 设置：异步扫描走
    # worker 线程内独立的 run_until_complete（新事件循环），不依赖全局
    # loop policy；QThread 与 asyncio 的冲突已由 worker 架构消除。
    app = QApplication(sys.argv)
    
    # 【关键修复】防止关闭子标签时整个应用退出
    # 当 Repeater 内部标签关闭时，Qt 可能误判为最后一个窗口关闭而触发 quit
    app.setQuitOnLastWindowClosed(False)
    
    # 【修复】Linux/WSL环境下设置中文字体，防止乱码
    if sys.platform.startswith('linux'):
        from PySide6.QtGui import QFont, QFontDatabase
        # 尝试设置Linux可用的中文字体
        linux_fonts = [
            "WenQuanYi Micro Hei",
            "Noto Sans CJK SC",
            "Source Han Sans SC",
            "SimHei",
            "DejaVu Sans",
            "Liberation Sans"
        ]
        font_db = QFontDatabase()
        available_fonts = font_db.families()
        
        selected_font = None
        for font_name in linux_fonts:
            if font_name in available_fonts:
                selected_font = font_name
                break
        
        if selected_font:
            font = QFont(selected_font, 13)
            font.setStyleHint(QFont.SansSerif)
            app.setFont(font)
    
    apply_dark_theme(app)
    
    window = MainWindow()
    window.show()
    
    sys.exit(app.exec())
