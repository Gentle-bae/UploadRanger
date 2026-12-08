#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""代理数据模型 - ProxySignals, InterceptedFlow"""

import base64
import time
from PySide6.QtCore import Signal, QObject

class ProxySignals(QObject):
    """代理信号类 - 用于跨线程通信"""
    request_intercepted = Signal(object)  # 请求被拦截
    response_received = Signal(object, object)  # 收到响应
    request_logged = Signal(object)  # 请求被记录
    status_changed = Signal(str)  # 状态改变
    flow_timeout = Signal(str)  # 【新增】拦截超时自动放行，参数为 flow_id，通知 GUI 移除对应行


class InterceptedFlow:
    """被拦截的流量对象"""
    def __init__(self, flow_id, method, url, headers, content, is_https=False):
        self.id = flow_id
        self.method = method
        self.url = url
        self.host = headers.get('Host', '')
        self.headers = headers
        self.content = content
        self.is_https = is_https
        self.timestamp = time.strftime("%H:%M:%S")
        self.status_code = '-'
        self.response_headers = {}
        # 【审计 M5】多值头保真（如 Set-Cookie 多条）：dict() 展示会合并多值，
        # 放行重建必须用保序保重的 multi_items 列表
        self.response_headers_multi = None
        self.headers_multi = None
        self.response_content = b''
        self.intercepted = True
        self.released = False
        self.dropped = False
        self.modified = False
        # 【v1.4.1】响应到达标志与耗时：204/HEAD 的空响应体不应再显示"等待响应"，
        # 历史表"耗时"列也依赖这两个字段。
        self.response_done = False
        self.duration_ms = None
        # 【v1.4.1 响应拦截】direction="req" 挂起的是请求；"resp" 表示响应挂起中，
        # 此时 intercepted 的 response_* 字段承载可编辑的响应内容
        self.direction = "req"
        self.resp_status = ""  # 响应状态行（如 "200 OK"），响应挂起时有效
        # 响应放行时的编辑器重建结果（handle_action 传参 → addon 暂存）
        self.resp_status_raw = None
        self.resp_headers_raw = None
        self.resp_body_raw = None
        # 【v1.4.1】超大包截断标记（addon 层落盘前截断存储，避免 5000 条历史常驻大内存）
        self.body_truncated = False
        self._event = None  # asyncio.Event
        self._flow = None  # mitmproxy flow

    def set_event(self, event):
        """设置异步事件"""
        self._event = event

    def set_flow(self, flow):
        """设置 mitmproxy flow"""
        self._flow = flow

    def to_dict(self):
        """转换为字典格式

        【v1.4.1 二进制保真】request_body 是 UTF-8 容错解码的显示文本，二进制体
        （multipart 文件段、图片等）会失真；新增 request_body_b64 携带原始字节
        （None 表示 body 为空或与文本一致）。Repeater/Intruder/扫描器接收端优先
        使用 b64 通道还原原始字节。
        """
        b64 = None
        if self.content:
            b64 = base64.b64encode(self.content).decode('ascii')
        return {
            'method': self.method,
            'url': self.url,
            'host': self.host,
            'request_headers': '\n'.join([f"{k}: {v}" for k, v in self.headers.items()]),
            'request_body': self.content.decode('utf-8', errors='ignore') if self.content else '',
            'request_body_b64': b64,
        }


# 拦截等待超时（秒）：addon 与拦截页共用（从 addon.py 上移，解除 addon 对
# GUI 侧的 import 依赖）
INTERCEPT_TIMEOUT = 30
