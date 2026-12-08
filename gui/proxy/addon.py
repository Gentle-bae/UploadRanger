#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mitmproxy Addon - UploadRangerAddon"""

import asyncio
import os
from typing import Dict, Optional
from urllib.parse import urlsplit

try:
    from mitmproxy import http
    MITMPROXY_AVAILABLE = True
except ImportError:
    MITMPROXY_AVAILABLE = False

from .models import ProxySignals, InterceptedFlow

# 拦截等待超时（秒）：超时后自动放行并通知 GUI 移除对应行
# 常量上移到 models（mitmproxy import 下沉后保持 addon 内引用兼容）
try:
    from .models import INTERCEPT_TIMEOUT
except ImportError:
    INTERCEPT_TIMEOUT = 30
# 【v1.4.1】单条请求/响应体的存储上限（字节）：超过截断保存并标记 body_truncated，
# 避免 5000 条历史全量常驻内存（大文件上传/大响应场景）。展示与放行原始字节均不受影响，
# 仅超出部分不保留（详情有提示）。
MAX_BODY_STORE = 2 * 1024 * 1024


class UploadRangerAddon:
    """mitmproxy 插件 - 处理流量拦截"""

    def __init__(self, signals: ProxySignals, intercept_enabled: bool = True):
        self.signals = signals
        self.intercept_enabled = intercept_enabled
        # 【修复】{flow_id: (flow, event, intercepted)} —— 放行时只标 released 不删除，
        # 等 response() 完成关联后再清理，修复"响应关联不到原记录 + 重复条目 +
        # waiting_flows 无限增长"（审计 01 号 [高]）
        self.waiting_flows: Dict[str, tuple] = {}
        # 【修复】mitmproxy flow.id -> 本地 flow_id 的直接索引，response() O(1) 关联
        self._index_by_mitm_id: Dict[str, str] = {}
        self.flow_counter = 0
        self._pending_tasks: list = []  # 保存 asyncio 任务引用，供 cancel_all_tasks 真正取消
        # 【v1.4.1 响应拦截】响应挂起开关与启动代理前的待同步勾选
        self.intercept_responses = False
        self._pending_intercept_resp = False

    def set_intercept(self, enabled: bool):
        """设置是否拦截"""
        self.intercept_enabled = enabled

    def set_intercept_responses(self, enabled: bool):
        """【v1.4.1】设置是否拦截响应（挂起后可编辑状态行/头/body 再放行）"""
        self.intercept_responses = bool(enabled)

    # ------------------------------------------------------------------
    # 等待条目管理
    # ------------------------------------------------------------------

    def _store(self, flow_id: str, flow, event, intercepted: InterceptedFlow):
        """登记等待条目并建立 mitm flow.id 直接索引"""
        self.waiting_flows[flow_id] = (flow, event, intercepted)
        self._index_by_mitm_id[flow.id] = flow_id

    def _remove(self, flow_id: str):
        """删除等待条目并同步清理索引"""
        entry = self.waiting_flows.pop(flow_id, None)
        if entry:
            f = entry[0]
            if self._index_by_mitm_id.get(f.id) == flow_id:
                self._index_by_mitm_id.pop(f.id, None)

    # ------------------------------------------------------------------
    # mitmproxy 回调
    # ------------------------------------------------------------------

    def request(self, flow):
        """处理请求 - 使用 flow.intercept() 非阻塞拦截"""
        self.flow_counter += 1
        flow_id = str(self.flow_counter)

        # 创建拦截对象
        _req_raw = flow.request.content if flow.request.content else b''
        if len(_req_raw) > MAX_BODY_STORE:
            _req_raw = _req_raw[:MAX_BODY_STORE]
        intercepted = InterceptedFlow(
            flow_id=flow_id,
            method=flow.request.method,
            url=flow.request.url,
            headers=dict(flow.request.headers),
            content=_req_raw
        )
        intercepted.body_truncated = len(flow.request.content or b'') > MAX_BODY_STORE
        try:
            intercepted.headers_multi = list(flow.request.headers.multi_items())
        except Exception:
            intercepted.headers_multi = None
        intercepted.set_flow(flow)

        if self.intercept_enabled:
            # 使用 mitmproxy 的 flow.intercept() 非阻塞拦截
            flow.intercept()

            # 创建异步事件用于等待用户操作
            event = asyncio.Event()
            intercepted.set_event(event)

            # 存储等待中的 flow
            self._store(flow_id, flow, event, intercepted)

            # 通知 GUI（使用信号，非阻塞）
            self.signals.request_intercepted.emit(intercepted)

            # 创建等待任务（异步，不阻塞事件循环）；保存引用防止被 GC 并支持统一取消
            task = asyncio.create_task(self._wait_for_action(flow_id, event))
            self._pending_tasks.append(task)
            task.add_done_callback(
                lambda t: self._pending_tasks.remove(t) if t in self._pending_tasks else None
            )
        else:
            # 不拦截，直接记录
            intercepted.intercepted = False
            self.signals.request_logged.emit(intercepted)
            # 存储以便后续关联响应（response() 处理完统一删除）
            self._store(flow_id, flow, None, intercepted)

    async def _wait_for_action(self, flow_id: str, event: asyncio.Event):
        """等待用户操作 - 立即响应"""
        try:
            await asyncio.wait_for(event.wait(), timeout=INTERCEPT_TIMEOUT)
        except asyncio.TimeoutError:
            entry = self.waiting_flows.get(flow_id)
            if entry:
                flow, _, intercepted = entry
                try:
                    flow.resume()
                except Exception:
                    pass
                # 【修复】只标 released 不删条目，等 response() 关联完成后清理
                intercepted.released = True
                # 【v1.4.1 响应拦截】响应挂起超时：hook 不会重入，必须在此
                # 补历史关联，否则该流在历史里永远"等待响应"
                if intercepted.direction == "resp" and getattr(flow, "response", None):
                    self._finalize_response(intercepted.id, flow)
                # 【修复】超时自动放行必须通知 GUI 移除对应行，
                # 否则 GUI 侧再点"放行"会因条目状态不一致而静默失效（审计 01 号 [低]）
                self.signals.flow_timeout.emit(flow_id)
                print(f"Request {flow_id} timeout, auto-released")
        except asyncio.CancelledError:
            # 任务被取消，丢弃请求；kill 后不会再有响应，条目直接移除
            entry = self.waiting_flows.get(flow_id)
            if entry:
                flow, _, intercepted = entry
                try:
                    flow.kill()
                except Exception:
                    pass
                intercepted.released = True
                self._remove(flow_id)
        except Exception as e:
            print(f"Error in _wait_for_action for {flow_id}: {e}")
            # 【审计 L7】异常兜底：不 resume 会把连接挂死到客户端超时
            entry = self.waiting_flows.get(flow_id)
            if entry:
                flow0, _, intercepted0 = entry
                try:
                    flow0.resume()
                except Exception:
                    pass
                intercepted0.released = True
        # 【修复】finally 不再删除条目：放行路径保留条目给 response() 完成关联

    def cancel_all_tasks(self):
        """取消所有待处理任务"""
        for task in list(self._pending_tasks):
            if not task.done():
                task.cancel()
        self._pending_tasks.clear()
        # 清空等待列表与索引
        self.waiting_flows.clear()
        self._index_by_mitm_id.clear()

    # ------------------------------------------------------------------
    # 用户操作
    # ------------------------------------------------------------------

    def handle_action(self, flow_id: str, action: str, modified_content: bytes = None,
                      method: str = None, path: str = None, headers: Optional[Dict[str, str]] = None,
                      raw_body: bytes = None,
                      resp_status: str = None, resp_headers: Optional[Dict[str, str]] = None,
                      resp_body: bytes = None):
        """处理用户操作 - 立即触发异步事件

        forward 时若携带 method/path/headers（拦截编辑器完整请求文本的重建结果），
        则整体重建 flow.request（编辑器为完整请求文本，含请求行与头）；
        只传 modified_content 时维持旧的 body-only 行为，保持旧调用兼容。
        """
        if flow_id not in self.waiting_flows:
            return

        flow, event, intercepted = self.waiting_flows[flow_id]
        # 【v1.4.1】响应编辑结果（direction="resp" 分支使用）
        intercepted.resp_status_raw = resp_status
        intercepted.resp_headers_raw = resp_headers
        intercepted.resp_body_raw = resp_body

        try:
            # 【v1.4.1 响应拦截】响应挂起条目的放行/丢弃
            if intercepted.direction == "resp":
                if action == "drop":
                    # 【审计 M1】同请求丢弃：先 resume 解除挂起再 kill
                    try:
                        flow.resume()
                    except Exception:
                        pass
                    try:
                        flow.kill()
                    except Exception:
                        pass
                    intercepted.dropped = True
                    intercepted.released = True
                    try:
                        flow._ur_logged = True
                    except Exception:
                        pass
                    intercepted.status_code = 0
                    intercepted.response_done = True
                    self.signals.response_received.emit(intercepted, flow)
                    self._remove(flow_id)
                    if event and not event.is_set():
                        event.set()
                    return
                # forward：resp_status/resp_headers/resp_body 为编辑器重建结果；
                # resp_body=None 且 resp_headers=None 时 body 未修改（原始字节放行）
                if resp_status is not None:
                    try:
                        # 兼容 "HTTP/1.1 200 OK" 的版本前缀残留（编辑器首行
                        # "1.1 200 OK"）：取第一个纯数字 token 作状态码
                        parts = resp_status.split()
                        idx = next((i for i, s in enumerate(parts) if s.isdigit()), None)
                        if idx is None:
                            raise ValueError(resp_status)
                        flow.response.status_code = int(parts[idx])
                        flow.response.reason = " ".join(parts[idx + 1:])
                    except Exception:
                        pass  # 状态行不可解析时保持原状态码
                if resp_headers is not None:
                    # 【审计 M5】按编辑器解析的头行列表重建，同名多行保留
                    #（Set-Cookie 两条不能合并为逗号单条）；dict 仅为旧调用兼容
                    flow.response.headers.clear()
                    if isinstance(resp_headers, dict):
                        for k, v in resp_headers.items():
                            flow.response.headers[k] = v
                    else:
                        for k, v in resp_headers:
                            flow.response.headers.add(k, v)
                if resp_body is not None:
                    flow.response.content = resp_body
                    flow.response.headers["Content-Length"] = str(len(resp_body))
                intercepted.released = True
                flow.resume()
                # hook 不会重入：放行后立即完成历史关联
                self._finalize_response(flow_id, flow)
                if event and not event.is_set():
                    event.set()
                return

            if action == "forward":
                if raw_body is not None:
                    # 【v1.4.1 二进制保真】body 用拦截时的原始字节（字节级不变）：
                    # - 编辑器完全未修改：只带 raw_body；
                    # - 仅改了请求行/头（二进制 body 段与基线一致）：同时带
                    #   method/path/headers，先重建行/头再落原始 body。
                    if method is not None or path is not None or headers is not None:
                        self._rebuild_request(flow, intercepted, method, path, headers, None)
                    flow.request.content = raw_body
                    flow.request.headers["Content-Length"] = str(len(raw_body))
                    intercepted.content = raw_body
                    flow.resume()
                    intercepted.released = True
                    if event and not event.is_set():
                        event.set()
                    return
                if method is not None or path is not None or headers is not None:
                    # 【修复】拦截编辑器为完整请求文本，全量重建 flow.request（审计 01 号 [中]）
                    self._rebuild_request(flow, intercepted, method, path, headers, modified_content)
                elif modified_content is not None:
                    # 旧行为：仅替换 body
                    flow.request.content = modified_content
                    flow.request.headers["Content-Length"] = str(len(modified_content))
                    intercepted.modified = True
                # 调用 resume() 放行，而不是 kill()
                flow.resume()
                intercepted.released = True
            elif action == "drop":
                # 【审计 M1】mitmproxy 的 flow.kill() 不会解除 hook 的
                # wait_for_resume 挂起（resume() 因 killed 早退），直接 kill
                # 会让 handler 永久阻塞、连接不关闭。先 resume 解除挂起，
                # 层的 check_killed 随后看到 KILLED 状态走标准关闭流程。
                try:
                    flow.resume()
                except Exception:
                    pass
                try:
                    flow.kill()
                except Exception:
                    pass
                intercepted.dropped = True
                intercepted.released = True
                # 【审计 M2】墓碑：kill→check_killed 会触发 error() 回调，
                # 置 _ur_logged 防止 fallback 分支重复建档
                try:
                    flow._ur_logged = True
                except Exception:
                    pass
                # flow 被丢弃后不会再有响应，条目直接清理；
                # 历史行同步为丢弃态（【审计 M4】此前永远"等待响应"）
                intercepted.status_code = 0
                intercepted.response_done = True
                self.signals.response_received.emit(intercepted, flow)
                self._remove(flow_id)

            # 立即唤醒等待的协程
            if event and not event.is_set():
                event.set()
        except Exception as e:
            print(f"Error in handle_action: {e}")
            # 出错时也要唤醒协程，避免永久阻塞
            if event and not event.is_set():
                event.set()

    @staticmethod
    def _rebuild_request(flow, intercepted: InterceptedFlow, method: str,
                         path: str, headers, body: Optional[bytes]):
        # 【审计 M5】headers 支持列表（(k, v) 元组序列，保重保序）与 dict 两种形态
        """用编辑器重建的完整请求字段整体重建 flow.request

        - 编辑器首行可能是完整 URL（scheme://host/path），需归一为 origin-form path；
        - Qt 文本框会把 CRLF 归一为 \\n，body 在调用侧已转回 \\r\\n；
        - 头部先清空再逐个写入，保证用户删除的头不残留；
        - body 非空时重算 Content-Length（body 为 None 表示编辑器无 body 段，不动 content）。
        """
        if method:
            flow.request.method = method
        if path:
            if "://" in path:
                # 完整 URL → origin-form：取 path + query
                split = urlsplit(path)
                new_path = split.path or "/"
                if split.query:
                    new_path += f"?{split.query}"
                flow.request.path = new_path
            else:
                flow.request.path = path
        if headers is not None:
            # 先清空再逐个写入，保证用户删除的头不残留；
            # 【审计 M5】列表形态按 (k, v) 逐条 add，同名多行保留（多值头保真）
            flow.request.headers.clear()
            if isinstance(headers, dict):
                for k, v in headers.items():
                    flow.request.headers[k] = v
            else:
                for k, v in headers:
                    flow.request.headers.add(k, v)
        if body is not None:
            flow.request.content = body
            # 重建后 Content-Length 必须重算
            flow.request.headers["Content-Length"] = str(len(body))
            intercepted.content = body
        intercepted.method = flow.request.method
        intercepted.url = flow.request.url
        intercepted.headers = dict(flow.request.headers)
        intercepted.modified = True

    def response(self, flow):
        """处理响应 - 通过 mitm flow.id 直接索引 O(1) 关联

        【v1.4.1 响应拦截】请求条目已在册且响应拦截开启时挂起响应：
        flow.intercept() 挂起后 hook 即返回且不会重入，放行/超时路径在
        handle_action/_wait_for_action 里调 _finalize_response 完成历史关联。
        """
        local_id = self._index_by_mitm_id.get(flow.id)
        if (local_id and local_id in self.waiting_flows
                and self.intercept_responses
                and not getattr(flow, "_ur_resp_intercepted", False)):
            flow._ur_resp_intercepted = True
            _, _, intercepted = self.waiting_flows[local_id]
            intercepted.direction = "resp"
            reason = getattr(flow.response, "reason", "") or ""
            intercepted.resp_status = f"{flow.response.status_code} {reason}".strip()
            intercepted.response_headers = dict(flow.response.headers)
            try:
                intercepted.response_headers_multi = list(
                    flow.response.headers.multi_items())
            except Exception:
                intercepted.response_headers_multi = None
            _resp_raw = flow.response.content if flow.response.content else b''
            if len(_resp_raw) > MAX_BODY_STORE:
                _resp_raw = _resp_raw[:MAX_BODY_STORE]
                intercepted.body_truncated = True
            intercepted.response_content = _resp_raw
            intercepted.intercepted = True
            flow.intercept()
            event = asyncio.Event()
            intercepted.set_event(event)
            self._store(local_id, flow, event, intercepted)
            self.signals.request_intercepted.emit(intercepted)
            task = asyncio.create_task(self._wait_for_action(local_id, event))
            self._pending_tasks.append(task)
            task.add_done_callback(
                lambda t: self._pending_tasks.remove(t) if t in self._pending_tasks else None
            )
            return

        self._finalize_response(local_id, flow)

    def _finalize_response(self, local_id, flow):
        """响应关联入历史（正常到达 / 响应放行 / 超时放行 共用）"""
        if local_id and local_id in self.waiting_flows:
            _, _, intercepted = self.waiting_flows[local_id]
            # 【审计 M2】墓碑：防 error() 回调（如连接在收尾瞬间断开）对同一
            # flow 走 fallback 分支重复建档
            try:
                flow._ur_logged = True
            except Exception:
                pass
            # 更新响应信息
            intercepted.status_code = flow.response.status_code
            intercepted.resp_status = ""
            intercepted.direction = "req"
            intercepted.response_headers = dict(flow.response.headers)
            _resp_raw = flow.response.content if flow.response.content else b''
            intercepted.response_done = True
            try:
                intercepted.duration_ms = int(
                    (flow.response.timestamp_end - flow.request.timestamp_start) * 1000)
            except Exception:
                intercepted.duration_ms = None
            if len(_resp_raw) > MAX_BODY_STORE:
                _resp_raw = _resp_raw[:MAX_BODY_STORE]
                intercepted.body_truncated = True
            intercepted.response_content = _resp_raw

            # 通知 GUI
            self.signals.response_received.emit(intercepted, flow)

            # 【修复】响应关联完成后再删除条目（拦截放行/非拦截模式统一走这里）
            self._remove(local_id)
            return

        # 未找到对应的请求（如 addon 启动前已存在的流量），创建新的记录。
        # 【修复 P3】去重：同一 flow 只记一次（mitmproxy 对同流可能触发多次回调）。
        if getattr(flow, "_ur_logged", False):
            return
        flow._ur_logged = True
        self.flow_counter += 1
        flow_id = str(self.flow_counter)
        intercepted = InterceptedFlow(
            flow_id=flow_id,
            method=flow.request.method,
            url=flow.request.url,
            headers=dict(flow.request.headers),
            content=flow.request.content if flow.request.content else b''
        )
        intercepted.status_code = flow.response.status_code
        intercepted.response_headers = dict(flow.response.headers)
        intercepted.response_done = True
        try:
            intercepted.duration_ms = int(
                (flow.response.timestamp_end - flow.request.timestamp_start) * 1000)
        except Exception:
            intercepted.duration_ms = None
        _resp_raw = flow.response.content if flow.response.content else b''
        if len(_resp_raw) > MAX_BODY_STORE:
            _resp_raw = _resp_raw[:MAX_BODY_STORE]
            intercepted.body_truncated = True
        intercepted.response_content = _resp_raw
        intercepted.intercepted = False
        self.signals.request_logged.emit(intercepted)
        self.signals.response_received.emit(intercepted, flow)

    def error(self, flow):
        """【修复 P2】连接失败走 error() 而非 response()：镜像 response() 的关联与清理，
        否则放行/超时放行/非拦截请求在目标不可达时，waiting_flows 与
        _index_by_mitm_id 条目（含 flow 与请求内容）永久泄漏，历史行永远无状态码。"""
        local_id = self._index_by_mitm_id.get(flow.id)
        if local_id and local_id in self.waiting_flows:
            _, _, intercepted = self.waiting_flows[local_id]
            intercepted.status_code = 0
            intercepted.response_done = True
            intercepted.response_headers = {}
            intercepted.response_content = b""
            # 【审计 M2】墓碑：该 flow 已关联入历史，防重复建档
            try:
                flow._ur_logged = True
            except Exception:
                pass
            err = getattr(flow, "error", None)
            intercepted.response_headers["X-UploadRanger-Error"] = str(err) if err else "connection error"
            self.signals.response_received.emit(intercepted, flow)
            self._remove(local_id)
            return
        # 非关联流量同样去重记录（与 response() fallback 一致）
        if getattr(flow, "_ur_logged", False):
            return
        flow._ur_logged = True
        self.flow_counter += 1
        flow_id = str(self.flow_counter)
        intercepted = InterceptedFlow(
            flow_id=flow_id,
            method=flow.request.method,
            url=flow.request.url,
            headers=dict(flow.request.headers),
            content=flow.request.content if flow.request.content else b''
        )
        intercepted.status_code = 0
        intercepted.response_done = True
        err = getattr(flow, "error", None)
        intercepted.response_headers = {"X-UploadRanger-Error": str(err) if err else "connection error"}
        intercepted.response_content = b""
        intercepted.intercepted = False
        self.signals.request_logged.emit(intercepted)
        self.signals.response_received.emit(intercepted, flow)
