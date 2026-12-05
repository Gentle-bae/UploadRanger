#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
应用画像（L5 指纹）加载与匹配（M7 / v1.4.0）

对应研究报告第六章指纹库 Schema 的精简落地：
- 指纹文件位于 fingerprint/apps/*.yaml（WordPress / Strapi / Nextcloud 三个首批画像）
- 不重构 fingerprinter，不动现有 L2/L3 融合器；本模块独立采集 L5 证据并给出
  匹配画像，扫描器按"显式用户配置优先"原则应用画像的五个影响点：
  上传端点 / file 字段名 / 成功判定字段 / 验证 URL 构造 / 豁免清单。

匹配规则（passive-only，不新增主动探测请求）：
- headers / cookies / html 三类证据按 weight 累加，归一化后达到 threshold
  且满足"至少命中 2 个证据类别，或命中单条 weight>=0.45 的强信号"才认定
  命中（真实目标不会展示全部信号，全局归一化会惩罚部分命中——与
  WhatWeb 类工具的"多信号加权"思路一致）；证据明细随匹配结果返回。
"""

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml


class AppProfile:
    """单个 L5 应用画像。"""

    def __init__(self, data: Dict[str, Any], source_file: str = "") -> None:
        self.raw = data or {}
        self.source_file = source_file
        self.id: str = str(self.raw.get("id") or "unknown")
        self.threshold: float = float(self.raw.get("threshold", 0.6))
        match = self.raw.get("match") or {}
        self.match = {
            "headers": list(match.get("headers") or []),
            "cookies": list(match.get("cookies") or []),
            "html": list(match.get("html") or []),
        }
        up = self.raw.get("upload_profile") or {}
        endpoints = up.get("endpoints") or []
        # 规范化为 [{method, path, file_field}]
        self.endpoints: List[Dict[str, str]] = [
            {
                "method": str(e.get("method") or "POST").upper(),
                "path": str(e.get("path") or ""),
                "file_field": str(e.get("file_field") or ""),
            }
            for e in endpoints
            if isinstance(e, dict) and e.get("path")
        ]
        self.file_field: str = str(up.get("file_field") or "")
        self.csrf = up.get("csrf") or {}
        self.success: Dict[str, Any] = up.get("success") or {}
        self.success_fields: List[str] = [
            str(x) for x in (self.success.get("json_fields") or [])
        ]
        self.verify: Dict[str, Any] = up.get("verify") or {}
        self.exempt: List[Dict[str, str]] = [
            {
                "when": str(x.get("when") or ""),
                "action": str(x.get("action") or "downgrade"),
                "reason": str(x.get("reason") or ""),
            }
            for x in (up.get("exempt") or [])
            if isinstance(x, dict)
        ]
        pp = self.raw.get("payload_profile") or {}
        self.payload_forbid: List[str] = [str(x).lower() for x in (pp.get("forbid") or [])]
        self.payload_prefer: List[str] = [str(x).lower() for x in (pp.get("prefer") or [])]

    def to_summary(self) -> str:
        """摘要（scan 预检日志使用）。"""
        return (f"{self.id} (端点={len(self.endpoints)} file字段={self.file_field or '默认'} "
                f"成功字段={self.success_fields or '默认'} 豁免={len(self.exempt)}条 "
                f"禁用策略={len(self.payload_forbid)} 推荐={len(self.payload_prefer)})")


def _app_profiles_dir() -> Path:
    # 【修复 P1 打包】PyInstaller 运行时资源在 sys._MEIPASS（onefile）或
    # EXE 同级目录（--directory，由 build_exe.py 复制 fingerprint/）。
    # 源码运行时取仓库根。三种布局都兼容，画像在 exe 里才真正生效。
    import os
    import sys
    if getattr(sys, "_MEIPASS", None):
        root = Path(sys._MEIPASS)
    elif getattr(sys, "frozen", False):
        root = Path(sys.executable).resolve().parent
    else:
        root = Path(__file__).resolve().parent.parent
    return root / "fingerprint" / "apps"


def load_app_profiles(directory: Optional[Path] = None) -> List[AppProfile]:
    """加载 fingerprint/apps/*.yaml 全部画像；目录不存在或为空返回空列表。"""
    base = Path(directory) if directory else _app_profiles_dir()
    profiles: List[AppProfile] = []
    if not base.is_dir():
        return profiles
    for yaml_file in sorted(base.glob("*.yaml")):
        try:
            with open(yaml_file, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
            if isinstance(data, dict) and data.get("id"):
                profiles.append(AppProfile(data, source_file=str(yaml_file)))
        except Exception:
            # 单个画像损坏不影响其他画像加载
            continue
    return profiles


def _norm_headers(headers: Any) -> Dict[str, str]:
    out = {}
    # 【实测修复】不能用 isinstance(dict)：httpx.Headers / 任何 MultiDict 都不是
    # dict 子类，会导致真实扫描时全部 header 规则静默失效（单测里传普通 dict
    # 掩盖了这个问题）。按"有 items() 即可迭代"处理。
    if headers is not None and hasattr(headers, "items"):
        try:
            for k, v in headers.items():
                out[str(k).lower()] = str(v or "")
        except Exception:
            pass
    return out


_STRONG_SIGNAL_WEIGHT = 0.45


def match_app_profile(
    profiles: List[AppProfile],
    url: str,
    response: Any,
) -> Tuple[Optional[AppProfile], float, List[str]]:
    """对预检响应执行 L5 被动匹配。

    判定 = 归一化加权得分 >= 画像 threshold
           且 (命中类别数 >= 2 或 存在单条 weight>=0.45 的强信号命中)。

    Returns:
        (命中的画像或 None, 归一化置信度 0..1, 证据明细列表)
        证据明细形如 ["header: x-powered-by ~ WordPress (+0.35)", ...]
    """
    if not profiles or response is None:
        return None, 0.0, []

    headers = _norm_headers(getattr(response, "headers", None))
    cookie_str = headers.get("set-cookie", "")
    # httpx 客户端会把 Set-Cookie 收进 cookie jar，部分响应头里看不到；
    # 从 response.cookies（CookieJar）补齐，保证 cookie 类指纹信号可用。
    try:
        rc = getattr(response, "cookies", None)
        jar = getattr(rc, "jar", None)
        if jar is not None:
            for c in jar:
                cookie_str += f"; {c.name}={c.value}"
    except Exception:
        pass
    cookies = cookie_str
    try:
        text = getattr(response, "text", "") or ""
    except Exception:
        text = ""

    best: Optional[AppProfile] = None
    best_score = 0.0
    best_evidence: List[str] = []

    for profile in profiles:
        score = 0.0
        max_score = 0.0
        evidence: List[str] = []
        hit_categories: set = set()
        strong_hit = False

        for rule in profile.match["headers"]:
            pattern = str(rule.get("pattern") or "")
            weight = float(rule.get("weight", 0.3))
            max_score += weight
            if not pattern:
                continue
            for hname, hvalue in headers.items():
                try:
                    if re.search(pattern, hname, re.IGNORECASE) or re.search(pattern, hvalue, re.IGNORECASE):
                        score += weight
                        hit_categories.add("header")
                        if weight >= _STRONG_SIGNAL_WEIGHT:
                            strong_hit = True
                        evidence.append(f"header: {hname} ~ /{pattern}/ (+{weight})")
                        break
                except re.error:
                    continue

        for rule in profile.match["cookies"]:
            pattern = str(rule.get("pattern") or "")
            weight = float(rule.get("weight", 0.25))
            max_score += weight
            if pattern and pattern.lower() in cookies.lower():
                score += weight
                hit_categories.add("cookie")
                if weight >= _STRONG_SIGNAL_WEIGHT:
                    strong_hit = True
                evidence.append(f"cookie: 含 {pattern} (+{weight})")

        for rule in profile.match["html"]:
            pattern = str(rule.get("pattern") or "")
            weight = float(rule.get("weight", 0.2))
            max_score += weight
            if pattern:
                try:
                    if re.search(pattern, text, re.IGNORECASE):
                        score += weight
                        hit_categories.add("html")
                        if weight >= _STRONG_SIGNAL_WEIGHT:
                            strong_hit = True
                        evidence.append(f"html: ~ /{pattern}/ (+{weight})")
                except re.error:
                    continue

        if max_score <= 0:
            continue
        normalized = score / max_score if max_score else 0.0
        # 阈值 + 多类别/强信号双重门槛：弱信号堆量可以命中，
        # 但单条弱信号（如页面恰好含某词）不足以认定。
        if (normalized >= profile.threshold
                and (len(hit_categories) >= 2 or strong_hit)
                and normalized > best_score):
            best = profile
            best_score = round(normalized, 3)
            best_evidence = evidence

    return best, best_score, best_evidence


def evaluate_exempt(profile: Optional[AppProfile], signal: str) -> Optional[Dict[str, str]]:
    """检查豁免清单是否命中信号（如 mime_rejected / image_reencoded / renamed）。"""
    if not profile:
        return None
    for rule in profile.exempt:
        if rule["when"] == str(signal):
            return rule
    return None
