#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
代理模块入口（重构后的薄包装层）

原 2052 行单文件已拆分为 gui/proxy/ 子包：
  models.py        - ProxySignals, InterceptedFlow
  addon.py         - UploadRangerAddon (mitmproxy addon)
  proxy_thread.py  - ProxyThread
  history_tab.py   - ProxyHistoryTab
  intercept_tab.py - ProxyInterceptTab

本文件仅保留 ProxyWidget 主容器类，以维持向后兼容的 import 路径。
"""

import threading
import time
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLineEdit,
    QPushButton, QLabel, QTabWidget, QCheckBox, QMessageBox,
    QGroupBox
)
from PySide6.QtCore import Qt, Signal

from .themes.dark_theme import COLORS
from core.config_manager import ConfigManager, get_config_manager
from core.proxy_config import ProxyConfig

# 从子包导入各组件
from .proxy.models import ProxySignals, InterceptedFlow
from .proxy.history_tab import ProxyHistoryTab
from .proxy.intercept_tab import ProxyInterceptTab

import importlib.util as _iu
# 【v1.4.1 懒加载】不执行 mitmproxy import，仅查元数据；mitmproxy 链
# （ProxyThread/addon）下沉到启动代理时加载
MITMPROXY_AVAILABLE = _iu.find_spec("mitmproxy") is not None


class ProxyWidget(QWidget):
    """代理主界面（薄容器，组件来自 gui/proxy/ 子包）"""

    send_to_repeater = Signal(object)
    send_to_intruder = Signal(object)
    send_to_scanner = Signal(object)
    upstream_test_done = Signal(dict)  # 【新增】上游代理连通性测试结果（后台线程 → 主线程）

    def __init__(self):
        super().__init__()
        self.proxy_thread = None
        self._is_toggling = False
        # 【v1.4.1 修复】加载回填 intercept_cb 期间置 True，避免程序 setChecked 触发
        # stateChanged 把值当"用户显式勾选"写盘。
        self._loading_config = False
        self.config_manager = ConfigManager()
        self.upstream_test_done.connect(self._on_upstream_test_done)
        self.init_ui()
        self._load_config()

        # 【v1.4.1】子标签数量徽标刷新（轻量轮询，0.5s）
        from PySide6.QtCore import QTimer as _QTimer
        self._badge_timer = _QTimer(self)
        self._badge_timer.timeout.connect(self._update_tab_badges)
        self._badge_timer.start(500)

    def init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(10)

        # 控制栏
        control_layout = QHBoxLayout()
        control_layout.setSpacing(10)

        _input_style = f"""
            QLineEdit {{
                background-color: {COLORS['bg_secondary']};
                color: {COLORS['text_primary']};
                border: 1px solid {COLORS['border']};
                padding: 5px;
                border-radius: 4px;
            }}
        """

        control_layout.addWidget(QLabel("代理地址:"))
        self.host_input = QLineEdit("127.0.0.1")
        self.host_input.setFixedWidth(120)
        self.host_input.setStyleSheet(_input_style)
        control_layout.addWidget(self.host_input)

        control_layout.addWidget(QLabel("端口:"))
        self.port_input = QLineEdit("8080")
        self.port_input.setFixedWidth(80)
        self.port_input.setStyleSheet(_input_style)
        control_layout.addWidget(self.port_input)

        self.start_btn = QPushButton("启动代理")
        self._apply_btn_style(self.start_btn, COLORS['success'], '#059669')
        self.start_btn.clicked.connect(self._toggle_proxy)
        control_layout.addWidget(self.start_btn)

        self.intercept_cb = QCheckBox("拦截请求")
        # 【UX 修复】默认不拦截：默认 True 会导致用户一开代理所有流量挂起
        # （Burp/ZAP 惯例均为默认不拦截）；需要时手动勾选。
        self.intercept_cb.setChecked(False)
        self.intercept_cb.setStyleSheet(f"color: {COLORS['text_primary']};")
        self.intercept_cb.stateChanged.connect(self._on_intercept_changed)
        control_layout.addWidget(self.intercept_cb)
        self.intercept_resp_cb = QCheckBox("拦截响应")
        self.intercept_resp_cb.setChecked(False)
        self.intercept_resp_cb.setStyleSheet(f"color: {COLORS['text_primary']};")
        self.intercept_resp_cb.stateChanged.connect(self._on_intercept_resp_changed)
        control_layout.addWidget(self.intercept_resp_cb)
        control_layout.addStretch()

        # 【v1.4.1】拦截队列数徽标（常驻显示，替代此前藏在状态行里的多重信息）
        self.queue_badge = QLabel("拦截队列 0 条")
        self.queue_badge.setStyleSheet(
            f"color: {COLORS['text_secondary']}; padding: 2px 8px;"
            f"border: 1px solid {COLORS['border']}; border-radius: 4px;")
        control_layout.addWidget(self.queue_badge)

        # 【v1.4.1】帮助按钮：底部三行常驻提示收进这里，为数据区让出空间
        help_btn = QPushButton("帮助")
        help_btn.setFixedWidth(56)
        help_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLORS['bg_tertiary']};
                color: {COLORS['text_primary']};
                border: 1px solid {COLORS['border']};
                padding: 3px 8px;
                border-radius: 4px;
            }}
            QPushButton:hover {{ border-color: {COLORS['accent']}; }}
        """)
        help_btn.clicked.connect(self._show_proxy_help)
        control_layout.addWidget(help_btn)
        layout.addLayout(control_layout)

        # 【v1.4.1】上游代理改可折叠：默认收起为紧凑单行（未启用也常驻占一行的问题），
        # 点击"上游代理 ▸"展开配置区。浏览器 → UploadRanger → 上游代理 → 内网目标（Issue #8）。
        upstream_toggle_row = QHBoxLayout()
        self.upstream_toggle_btn = QPushButton("上游代理 ▸")
        self.upstream_toggle_btn.setFixedHeight(26)
        self.upstream_toggle_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLORS['bg_tertiary']};
                color: {COLORS['text_primary']};
                border: 1px solid {COLORS['border']};
                padding: 2px 12px;
                border-radius: 4px;
                font-weight: bold;
            }}
            QPushButton:hover {{ border-color: {COLORS['accent']}; }}
        """)
        self.upstream_toggle_btn.clicked.connect(self._toggle_upstream_panel)
        upstream_toggle_row.addWidget(self.upstream_toggle_btn)
        self.upstream_summary_label = QLabel("未启用 · 流量路径：浏览器 → UploadRanger → 目标站点")
        self.upstream_summary_label.setStyleSheet(
            f"color: {COLORS['text_secondary']}; font-size: 11px;")
        upstream_toggle_row.addWidget(self.upstream_summary_label)
        upstream_toggle_row.addStretch()
        layout.addLayout(upstream_toggle_row)

        self.upstream_group = QGroupBox("")
        self.upstream_group.setStyleSheet(f"""
            QGroupBox {{
                font-weight: bold;
                color: {COLORS['accent']};
                border: 1px solid {COLORS['border']};
                border-radius: 6px;
                margin-top: 12px;
                padding-top: 10px;
            }}
            QGroupBox::title {{
                subcontrol-origin: margin;
                left: 12px;
                padding: 0 8px;
            }}
        """)
        upstream_layout = QHBoxLayout(self.upstream_group)
        upstream_layout.setContentsMargins(10, 5, 10, 8)
        upstream_layout.setSpacing(10)

        self.upstream_cb = QCheckBox("启用上游代理")
        self.upstream_cb.stateChanged.connect(lambda _: self._refresh_upstream_summary())
        self.upstream_cb.setStyleSheet(f"color: {COLORS['text_primary']};")
        upstream_layout.addWidget(self.upstream_cb)

        self.upstream_input = QLineEdit()
        self.upstream_input.setPlaceholderText(
            "http://user:pass@10.0.0.2:8080 或 socks5://ip:1080")
        self.upstream_input.setStyleSheet(_input_style)
        upstream_layout.addWidget(self.upstream_input, 1)

        self.upstream_test_btn = QPushButton("测试连通")
        self._apply_btn_style(self.upstream_test_btn, COLORS['accent'], COLORS['accent_hover'])
        self.upstream_test_btn.clicked.connect(self._test_upstream)
        upstream_layout.addWidget(self.upstream_test_btn)

        # 默认折叠：展开后才显示配置区（收回固定占位，让给拦截/历史数据区）
        self.upstream_group.setVisible(False)
        self._upstream_expanded = False
        layout.addWidget(self.upstream_group)

        # 状态栏
        self.status_label = QLabel("代理未启动")
        self.status_label.setStyleSheet(f"color: {COLORS['text_secondary']}; padding: 5px;")
        layout.addWidget(self.status_label)

        if not MITMPROXY_AVAILABLE:
            warn = QLabel("警告: mitmproxy 未安装，请运行: pip install mitmproxy")
            warn.setStyleSheet(f"color: {COLORS['danger']}; padding: 5px; font-weight: bold;")
            layout.addWidget(warn)

        # 子标签页
        self.tabs = QTabWidget()
        self.tabs.setStyleSheet(f"""
            QTabWidget::pane {{ border: 1px solid {COLORS['border']}; background-color: {COLORS['bg_secondary']}; }}
            QTabBar::tab {{ background-color: {COLORS['bg_tertiary']}; color: {COLORS['text_secondary']}; padding: 8px 16px; margin-right: 2px; }}
            QTabBar::tab:selected {{ background-color: {COLORS['accent']}; color: white; }}
        """)

        self.intercept_tab = ProxyInterceptTab(None)
        self.intercept_tab.send_to_repeater.connect(self._on_send_to_repeater)
        self.intercept_tab.send_to_intruder.connect(self._on_send_to_intruder)
        self.intercept_tab.send_to_scanner.connect(self._on_send_to_scanner)
        self.tabs.addTab(self.intercept_tab, "拦截 (0)")

        self.history_tab = ProxyHistoryTab(None, self.config_manager)
        self.history_tab.send_to_repeater.connect(self._on_send_to_repeater)
        self.history_tab.send_to_intruder.connect(self._on_send_to_intruder)
        self.history_tab.send_to_scanner.connect(self._on_send_to_scanner)
        self.tabs.addTab(self.history_tab, "历史")

        layout.addWidget(self.tabs)

        # 【v1.4.1】原底部三行常驻提示已收进「帮助」按钮（_show_proxy_help），
        # 释放垂直空间给拦截/历史与详情区。

    def _toggle_upstream_panel(self):
        """【v1.4.1】展开/收起上游代理配置区，并更新紧凑行摘要"""
        self._upstream_expanded = not self._upstream_expanded
        self.upstream_group.setVisible(self._upstream_expanded)
        self.upstream_toggle_btn.setText("上游代理 ▾" if self._upstream_expanded else "上游代理 ▸")
        self._refresh_upstream_summary()

    def _refresh_upstream_summary(self):
        """【v1.4.1】上游代理紧凑行摘要文本（启用状态/地址联动刷新）"""
        enabled = self.upstream_cb.isChecked()
        addr = self.upstream_input.text().strip() or "未配置"
        if enabled:
            self.upstream_summary_label.setText(f"已启用 · 上游 {addr}")
            self.upstream_summary_label.setStyleSheet(
                f"color: {COLORS['success']}; font-size: 11px;")
        else:
            self.upstream_summary_label.setText(
                "未启用 · 流量路径：浏览器 → UploadRanger → 目标站点")
            self.upstream_summary_label.setStyleSheet(
                f"color: {COLORS['text_secondary']}; font-size: 11px;")

    def _show_proxy_help(self):
        """【v1.4.1】代理页使用帮助（原底部常驻三行提示）"""
        QMessageBox.information(
            self, "代理使用帮助",
            "1. 监听地址/端口可在上方修改（默认 127.0.0.1:8080）。\n"
            "2. 浏览器代理需与这里填写的 IP、端口一致。\n"
            "3. 首次使用 HTTPS 需要浏览器访问 http://mitm.it 安装 mitmproxy 证书。\n"
            "4. 勾选「拦截请求」后，请求会停在拦截队列等待放行/丢弃/编辑；"
            "30 秒未操作会自动放行（倒计时显示在编辑器上方）。\n"
            "5. 二进制请求体（multipart 文件段等）未修改直接放行时字节级保持不变；"
            "需要修改时只改动 latin-1 显示范围内的内容。")

    def _update_tab_badges(self):
        """【v1.4.1】拦截/历史子标签数量徽标"""
        try:
            n_int = len(self.intercept_tab.intercepted_list)
            n_hist = self.history_tab.history_table.rowCount()
            self.tabs.setTabText(0, f"拦截 ({n_int})")
            self.tabs.setTabText(1, f"历史 ({n_hist})")
            self.queue_badge.setText(f"拦截队列 {n_int} 条")
        except Exception:
            pass

    # ------------------------------------------------------------------
    # 代理控制
    # ------------------------------------------------------------------

    def _toggle_proxy(self):
        if not MITMPROXY_AVAILABLE:
            QMessageBox.warning(self, "警告", "mitmproxy 未安装，请先运行: pip install mitmproxy")
            return
        if self._is_toggling:
            return
        self._is_toggling = True
        self.start_btn.setEnabled(False)
        try:
            if self.proxy_thread and self.proxy_thread._running:
                self._stop_proxy_thread()
                self.start_btn.setText("启动代理")
                self._apply_btn_style(self.start_btn, COLORS['success'], '#059669')
                self.status_label.setText("代理未启动")
                self.status_label.setStyleSheet(f"color: {COLORS['text_secondary']}; padding: 5px;")
                self._save_config()
            else:
                self._cleanup_old_thread()
                try:
                    host = self.host_input.text() or "127.0.0.1"
                    port = int(self.port_input.text() or 8080)
                    # 【新增】Issue #8: 启用上游代理时把归一化 URL 传给代理线程（非法格式弹窗阻止启动，堵静默直连）
                    upstream_url = ""
                    upstream_pc = None
                    if self.upstream_cb.isChecked():
                        upstream_pc = self._parse_upstream()
                        if upstream_pc is None:
                            return
                        upstream_url = upstream_pc.url
                    from .proxy.proxy_thread import ProxyThread  # 【v1.4.1 懒加载】启动代理时才加载 mitmproxy 链
                    self.proxy_thread = ProxyThread(host, port, upstream_url=upstream_url)
                    self.proxy_thread.signals.request_intercepted.connect(self._on_intercepted)
                    self.proxy_thread.signals.request_logged.connect(self._on_logged)
                    self.proxy_thread.signals.response_received.connect(self._on_response)
                    self.proxy_thread.signals.status_changed.connect(self._on_status_changed)
                    # 【新增】拦截超时自动放行时，由 addon 通知拦截面板移除对应行
                    self.proxy_thread.signals.flow_timeout.connect(
                        self.intercept_tab.remove_intercepted_flow)
                    self.proxy_thread.set_intercept(self.intercept_cb.isChecked())
                    self.proxy_thread.set_intercept_responses(
                        self.intercept_resp_cb.isChecked())
                    self.proxy_thread.start()
                    self.start_btn.setText("停止代理")
                    self._apply_btn_style(self.start_btn, COLORS['danger'], '#dc2626')
                    self.intercept_tab.proxy_thread = self.proxy_thread
                    self.history_tab.proxy_thread = self.proxy_thread
                    # 【新增】持久化上游代理配置（启用状态 + 归一化地址）
                    if upstream_pc is not None:
                        self._save_upstream_config(upstream_pc, enabled=True)
                    else:
                        self._save_upstream_config(enabled=False)
                except Exception as e:
                    self.status_label.setText(f"启动失败: {e}")
                    self.status_label.setStyleSheet(f"color: {COLORS['danger']}; padding: 5px;")
                    QMessageBox.critical(self, "错误", f"启动代理失败: {e}")
                finally:
                    self._save_config()
        finally:
            self._is_toggling = False
            self.start_btn.setEnabled(True)

    def _stop_proxy_thread(self):
        if self.proxy_thread:
            self.proxy_thread.stop()
            # 【修复 P2】删除 terminate() 兜底（对跑 asyncio 事件循环的线程强杀
            # 极危险且审计 05 号已论证），超时改由 ProxyThread.stop() 内部的
            # loop.stop 兜底完成；进程退出仅延迟至线程自然收尾。
            if not self.proxy_thread.wait(5000):
                self._log_proxy_stop_timeout()
            self.proxy_thread = None
        self.intercept_tab.proxy_thread = None
        self.history_tab.proxy_thread = None
        self.intercept_tab.clear_intercepted()

    def _log_proxy_stop_timeout(self):
        try:
            self.status_label.setText("代理停止超时（后台线程仍在收尾）")
        except Exception:
            pass

    def _cleanup_old_thread(self):
        if self.proxy_thread:
            self.proxy_thread.stop()
            if self.proxy_thread.isRunning():
                self.proxy_thread.wait(5000)
            # 【修复 P2】同上：不再 terminate 强杀
            self.proxy_thread = None
            time.sleep(0.3)

    def stop_proxy(self):
        """外部调用：停止代理线程"""
        self._stop_proxy_thread()
        time.sleep(0.2)

    # ------------------------------------------------------------------
    # 信号处理
    # ------------------------------------------------------------------

    def _on_intercept_resp_changed(self, state):
        """【v1.4.1】响应拦截开关热切换（与请求拦截同一链路）"""
        checked = self.intercept_resp_cb.isChecked()
        if self.proxy_thread:
            self.proxy_thread.set_intercept_responses(checked)
            self.status_label.setText(
                f"代理运行中 · 响应拦截{'开启' if checked else '关闭'}")

    def _on_intercept_changed(self, state):
        # 【修复 P1-2】PySide6 6.10 的 stateChanged 信号传的是 int（2），与
        # Qt.Checked 枚举比较恒为 False，导致勾选后拦截开关一直是关。
        # 改为直接读复选框当前状态，信号参数仅作触发用途。
        checked = self.intercept_cb.isChecked()
        if self.proxy_thread:
            # 【修复 P1 反馈】热切换链路（暂存+转发+即时应用）本身已通；
            # 此前"不生效"多为旧构建。补可见性：切换即时反映到状态栏，
            # 用户无需抓包验证即可确认拦截态已切换。
            self.proxy_thread.set_intercept(checked)
            self.status_label.setText(
                f"拦截已{'开启（新请求将等待放行）' if checked else '关闭（流量直通并记录）'}")
        else:
            self.status_label.setText(
                f"拦截{'已勾选' if checked else '已取消'}（代理未启动，启动后生效）")
        # 【v1.4.1 修复】仅用户显式勾选/取消时持久化；启动加载回填（_loading_config）
        # 不写盘，避免"没勾选却以 true 残留进 config.json，下次启动默认拦截"。
        if not getattr(self, '_loading_config', False):
            self._save_intercept_state(checked)

    def _on_status_changed(self, status):
        self.status_label.setText(status)
        if "运行中" in status:
            self.status_label.setStyleSheet(f"color: {COLORS['success']}; font-weight: bold; padding: 5px;")
        else:
            self.status_label.setStyleSheet(f"color: {COLORS['danger']}; padding: 5px;")

    def _on_intercepted(self, intercepted):
        self.intercept_tab.add_intercepted(intercepted)
        # 【审计 H1】响应挂起条目对同一 flow 二次 emit request_intercepted，
        # 历史表不能再次 add（否则同一 flow 两行 + 字节双计）；响应体的字节
        # 由放行/正常到达路径的 update_request 按增量补计
        if getattr(intercepted, "direction", "req") != "resp":
            self.history_tab.add_request(intercepted)

    def _on_logged(self, intercepted):
        self.history_tab.add_request(intercepted)

    def _on_response(self, intercepted, flow):
        self.history_tab.update_request(intercepted)

    def _on_send_to_repeater(self, request_data):
        self.send_to_repeater.emit(request_data)

    def _on_send_to_intruder(self, request_data):
        self.send_to_intruder.emit(request_data)

    def _on_send_to_scanner(self, request_data):
        self.send_to_scanner.emit(request_data)

    # ------------------------------------------------------------------
    # 配置
    # ------------------------------------------------------------------

    def _load_config(self):
        if not self.config_manager:
            return
        cfg = self.config_manager.get_proxy_config()
        self.host_input.setText(cfg.get('host', '127.0.0.1'))
        self.port_input.setText(str(cfg.get('port', 8080)))
        # 【修复 P1-2】配置缺省与复选框默认（False）一致，避免"显示未拦截实际拦截"
        self._loading_config = True
        self.intercept_cb.setChecked(bool(cfg.get('intercept', False)))
        self._loading_config = False
        self.history_tab.load_filter_config()
        # 【新增】回填上游代理输入框与勾选状态
        self._load_upstream_config()

    def _save_config(self):
        if not self.config_manager:
            return
        try:
            port = int(self.port_input.text() or 8080)
        except ValueError:
            port = 8080
        # 【v1.4.1 修复】拦截开关只在用户显式勾选/取消时持久化（_on_intercept_changed
        # → _save_intercept_state）。启动/停止代理等程序动作不得快照复选框当前值——
        # 此前停代理时把 true 残留进 config.json，下次启动未勾选却自动进入拦截态。
        # 这里回写已持久化的值，保证 host/port 保存时 intercept 键不变。
        persisted = False
        try:
            persisted = bool(self.config_manager.get_proxy_config().get('intercept', False))
        except Exception:
            pass
        self.config_manager.set_proxy_config(
            self.host_input.text() or '127.0.0.1',
            port,
            persisted
        )
        self.config_manager.save()

    def _save_intercept_state(self, checked: bool):
        """仅用户显式勾选/取消"拦截请求"时调用：把该键写盘。"""
        if not self.config_manager:
            return
        try:
            port = int(self.port_input.text() or 8080)
        except ValueError:
            port = 8080
        self.config_manager.set_proxy_config(
            self.host_input.text() or '127.0.0.1',
            port,
            bool(checked)
        )
        self.config_manager.save()

    # ------------------------------------------------------------------
    # 上游代理（Issue #8）
    # ------------------------------------------------------------------

    def _parse_upstream(self):
        """读取并解析上游代理输入；非法时弹窗提示并返回 None（堵静默直连）"""
        raw = self.upstream_input.text().strip()
        if not raw:
            QMessageBox.warning(self, "上游代理", "已启用上游代理，但地址为空")
            return None
        try:
            return ProxyConfig.parse(raw)
        except ValueError as e:
            QMessageBox.warning(self, "上游代理格式错误", str(e))
            return None

    def _test_upstream(self):
        """测试上游代理连通性：解析 → 后台线程探测 → 信号回主线程弹结果"""
        pc = self._parse_upstream()
        if pc is None:
            return
        self.upstream_test_btn.setEnabled(False)
        self.upstream_test_btn.setText("测试中...")
        # test_connectivity 为阻塞网络调用，放后台线程执行，避免冻结 GUI
        threading.Thread(
            target=lambda: self.upstream_test_done.emit(pc.test_connectivity()),
            daemon=True
        ).start()

    def _on_upstream_test_done(self, result: dict):
        """连通性测试结果回主线程展示"""
        self.upstream_test_btn.setEnabled(True)
        self.upstream_test_btn.setText("测试连通")
        if result.get("ok"):
            msg = f"连通正常\n延迟: {result.get('latency_ms')} ms"
            if result.get("exit_ip"):
                msg += f"\n出口 IP: {result['exit_ip']}"
            QMessageBox.information(self, "上游代理测试", msg)
        else:
            QMessageBox.warning(
                self, "上游代理测试失败",
                f"错误: {result.get('error') or '未知错误'}")

    def _save_upstream_config(self, pc: ProxyConfig = None, enabled: bool = None):
        """持久化上游代理配置：启用状态 + 归一化地址（no_proxy 无 UI，固定空列表）

        统一走全局 ConfigManager 单例（与 ProxyConfig.save 内部一致），避免双实例互相覆盖。
        """
        try:
            cm = get_config_manager()
            if enabled is not None:
                cm.set("upstream_proxy_enabled", bool(enabled))
            if pc is not None:
                pc.no_proxy = []
                cm.set("upstream_proxy", pc.to_config_dict())
            cm.save()
        except Exception:
            pass

    def _load_upstream_config(self):
        """启动时回填上游代理输入框与勾选状态"""
        try:
            cm = get_config_manager()
            self.upstream_cb.setChecked(bool(cm.get("upstream_proxy_enabled", False)))
            pc = ProxyConfig.load_saved()
            if pc:
                self.upstream_input.setText(pc.url)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # 工具方法
    # ------------------------------------------------------------------

    @staticmethod
    def _apply_btn_style(btn: QPushButton, bg: str, hover: str):
        btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {bg};
                color: white;
                border: none;
                padding: 8px 20px;
                border-radius: 4px;
                font-weight: bold;
            }}
            QPushButton:hover {{ background-color: {hover}; }}
        """)
