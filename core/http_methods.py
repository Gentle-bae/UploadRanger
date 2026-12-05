#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PUT / OPTIONS / WebDAV 方法探测与解析（M3 / v1.4.0）

职责：
1. OPTIONS 探测：解析 Allow 头与 DAV 头，判断目标是否支持 PUT / WebDAV。
2. raw-body PUT 模板：method / Content-Type / body 全部可控的上传通道。
3. WebDAV 207 Multi-Status 响应解析：提取 <d:href> 与 <d:error> 信息。

安全约束：
- PUT 目标 URL 必须先通过调用方的 safe_verification_url 同源门禁
  （本模块只做协议层工作，不做安全决策）。
- 仅在 OPTIONS 探测确认支持后才由调用方启用 PUT 上传。
- XML 解析使用 xml.etree.ElementTree（默认不解析外部实体，无 XXE 风险）。
"""

import re
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin


# OPTIONS 探测结果
def parse_allow_header(allow_value: str) -> List[str]:
    """解析 Allow 头为方法列表（大写去重）。"""
    methods = set()
    for part in re.split(r"[,\s]+", str(allow_value or "")):
        m = part.strip().upper()
        if m:
            methods.add(m)
    return sorted(methods)


def parse_dav_header(dav_value: str) -> Tuple[bool, List[str]]:
    """解析 DAV 头（如 "1, 2" / "<http://apache.org/dav/propset/filedir>1"）。

    Returns:
        (是否为 WebDAV 服务端, DAV 合规级别列表)
    """
    value = str(dav_value or "").strip()
    if not value:
        return False, []
    levels = [p.strip() for p in value.split(",") if p.strip()]
    is_dav = any(lv in ("1", "2") for lv in levels)
    return is_dav, levels


def parse_options_response(status_code: int, headers: Dict[str, str]) -> Dict:
    """从 OPTIONS 响应构造探测结论。

    Returns:
        {
          "allow": ["GET", "PUT", ...],
          "put_supported": bool,
          "dav": bool,
          "dav_levels": [...],
        }
    """
    headers_l = {str(k).lower(): v for k, v in (headers or {}).items()}
    allow = parse_allow_header(headers_l.get("allow", ""))
    is_dav, dav_levels = parse_dav_header(headers_l.get("dav", ""))
    put_supported = "PUT" in allow
    # WebDAV 服务端即使 Allow 缺省，也接受 PUT（RFC 4918 资源写）；
    # 以 DAV 头存在为确认信号。
    if is_dav:
        put_supported = True
    # 【修复 P2】OPTIONS 本身被 405 拒绝且无任何 DAV 头时，目标明确不支持
    # 方法扩展（严格路由的非 DAV 服务端）：即使 Allow 头缺失/异常也强制
    # 关闭 PUT 通道，避免误判后发出整批 PUT 探针（实测噪声：101 个 405）。
    if int(status_code) == 405 and not is_dav:
        put_supported = False
    return {
        "allow": allow,
        "put_supported": put_supported,
        "dav": is_dav,
        "dav_levels": dav_levels,
        "status_code": int(status_code),
    }


# ---------------------------------------------------------------------------
# WebDAV 207 Multi-Status 解析
# ---------------------------------------------------------------------------

_DAV_NS = "{DAV:}"


def parse_dav_multistatus(body: bytes) -> Dict:
    """解析 207 Multi-Status XML。

    Returns:
        {
          "ok": bool,               # 解析是否成功
          "hrefs": [str, ...],      # 全部 <d:href> 文本
          "error_code": str|None,   # <d:error><d:code> 文本
          "error_message": str|None # <d:error><d:responsedescription> 文本
        }
    """
    result = {"ok": False, "hrefs": [], "error_code": None, "error_message": None}
    try:
        root = ET.fromstring(body)
    except Exception:
        return result
    result["ok"] = True
    for node in root.iter():
        tag = node.tag
        if tag == f"{_DAV_NS}href" or tag.endswith("}href") or tag.lower().endswith("href"):
            if node.text and node.text.strip():
                result["hrefs"].append(node.text.strip())
        elif tag == f"{_DAV_NS}code" or tag.endswith("}code"):
            if node.text and node.text.strip() and result["error_code"] is None:
                result["error_code"] = node.text.strip()
        elif tag in (f"{_DAV_NS}responsedescription",) or tag.endswith("}responsedescription"):
            if node.text and node.text.strip() and result["error_message"] is None:
                result["error_message"] = node.text.strip()
    return result


# ---------------------------------------------------------------------------
# PUT 路径构造
# ---------------------------------------------------------------------------

def build_put_target(base_url: str, filename: str) -> str:
    """在 base_url 所在目录下构造 PUT 目标 URL。

    WebDAV PUT 通常按路径定位文件：POST /dav/ → PUT /dav/<filename>。
    保留 base_url 的查询串以外的部分；filename 仅允许安全字符组合
    （由调用方传入唯一化文件名）。
    """
    base = str(base_url or "").split("?", 1)[0].rstrip("/")  # C-4: 剥离 query（文件名必须进路径）
    safe_name = str(filename or "upload.bin").replace("\\", "_")
    # 拒绝路径穿越片段：文件名中的 ../ 直接剔除（门禁之外再加一层）
    safe_name = safe_name.replace("../", "_").replace("..\\", "_")
    return f"{base}/{safe_name}"


def extract_put_location(put_url: str, response_headers: Dict[str, str],
                         status_code: int, body: bytes = b"") -> Optional[str]:
    """从 PUT 响应推断上传结果访问 URL。

    优先级：Location 头 > 201/207 响应体中的 href > 原 PUT URL 本身。
    """
    headers_l = {str(k).lower(): v for k, v in (response_headers or {}).items()}
    location = (headers_l.get("location") or "").strip()
    if location:
        return urljoin(put_url, location)
    if status_code == 207 and body:
        parsed = parse_dav_multistatus(body)
        if parsed["ok"] and parsed["hrefs"]:
            return urljoin(put_url, parsed["hrefs"][0])
    if int(status_code) in (200, 201, 204):
        return put_url
    return None
