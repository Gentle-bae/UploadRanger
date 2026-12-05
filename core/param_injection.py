#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
参数级注入生成器（M2 / v1.4.0）

针对"上传路径由附加字段/查询参数决定"的服务端（upload-labs Pass-12/13 的
save_path、Pass-20/21 的 save_name 数组等），在**目标确实存在该字段**时
生成取值注入与数组化变体。

设计约束（对应报告 M2 验收标准）：
1. 不盲发：字段名必须来自表单解析结果、目标 URL 查询参数或用户显式指定，
   三者都拿不到时返回空列表（0 个注入 payload）。
2. 注入只修改附加字段的取值/字段名形态，不动 file 字段本体；
   文件内容仍走安全模式的无害 nonce 内容。
3. 每字段变体有界（4 个取值变体 + 2 个数组化），总预算默认 24 条，
   防止字段很多时注入项淹没正常 payload 编排。
"""

from typing import Dict, List, Optional
from urllib.parse import urlparse, parse_qsl

# 取值注入后缀/前缀变体：模拟保存路径可控场景（../ 穿越、%00 截断、
# Windows 尾部点/空格）。值为注入片段本身，拼接在原值之后。
VALUE_INJECTIONS = [
    ("traverse", "../"),
    ("null_byte", "%00"),
    ("trailing_dot", "."),
    ("trailing_space", " "),
]

# 字段名数组化后缀（upload-labs Pass-20/21 形态）
ARRAY_SUFFIXES = ["[0]", "[]"]

# 单次扫描注入项总预算
MAX_INJECTION_ITEMS = 24


def collect_injectable_fields(
    form_fields: Optional[Dict[str, str]] = None,
    url_query: str = "",
    explicit_fields: Optional[Dict[str, str]] = None,
    reserved: Optional[List[str]] = None,
) -> List[Dict[str, str]]:
    """汇总可注入字段：仅收集确实存在的字段名。

    Args:
        form_fields: 表单解析得到的非文件字段 {name: value}
        url_query: 上传 URL 的查询串（GET 型 save_path 场景）
        explicit_fields: 用户显式指定的字段（最高优先级）
        reserved: 保留字段名（如 file 本体、CSRF token），不参与注入

    Returns:
        [{"name": 字段名, "value": 原始值, "origin": form|query|explicit}, ...]
        找不到任何字段时返回空列表（调用方据此跳过 M2 注入）。
    """
    reserved_set = {str(r).strip().lower() for r in (reserved or []) if r}
    merged: Dict[str, Dict[str, str]] = {}

    def _add(name: str, value: str, origin: str) -> None:
        name = str(name or "").strip()
        if not name or name.lower() in reserved_set:
            return
        if name.lower() not in merged:
            merged[name.lower()] = {"name": name, "value": str(value or ""), "origin": origin}

    for name, value in (form_fields or {}).items():
        _add(name, value, "form")
    try:
        for qname, qvalue in parse_qsl(url_query, keep_blank_values=True):
            _add(qname, qvalue, "query")
    except Exception:
        pass
    for name, value in (explicit_fields or {}).items():
        _add(name, value, "explicit")

    return list(merged.values())


def build_injection_items(
    fields: List[Dict[str, str]],
    max_items: int = MAX_INJECTION_ITEMS,
) -> List[Dict[str, str]]:
    """为每个存在字段生成有界的注入变体。

    Returns:
        [{"field": 字段名, "value": 注入后取值, "mode": 变体说明}, ...]
        每字段：4 个取值注入（原值+片段）+ 2 个数组化（字段名变形、取原值）。
        超出 max_items 的变体按字段顺序截断。
    """
    items: List[Dict[str, str]] = []
    for field in fields:
        name = field["name"]
        value = field["value"]
        for tag, snippet in VALUE_INJECTIONS:
            injected = f"{value}{snippet}" if value else snippet
            items.append({
                "field": name,
                "value": injected,
                "mode": f"value_{tag}",
            })
        for suffix in ARRAY_SUFFIXES:
            items.append({
                "field": f"{name}{suffix}",
                "value": value,
                "mode": f"array{suffix}",
            })
        if len(items) >= max_items:
            break
    return items[: max(0, int(max_items))]


def build_param_injection_payloads(
    injectable_fields: List[Dict[str, str]],
    nonce: str,
    max_items: int = MAX_INJECTION_ITEMS,
    probe_ext: str = "txt",
) -> List[dict]:
    """生成 M2 注入 payload 列表（安全模式：无害 nonce 内容）。

    每个注入项对应一个独立上传请求：文件名为 ur_{nonce}_pinj.{ext}，
    内容为无害文本；注入项通过 payload["extra_fields_override"] 传递，
    由 _test_payload 应用到该次请求的附加字段上。
    """
    from config import VERSION
    content = (
        f"<!-- UploadRanger v{VERSION} param-injection probe "
        f"nonce=UploadRanger_{nonce} -->"
    ).encode("utf-8")
    payloads: List[dict] = []
    for item in build_injection_items(injectable_fields, max_items):
        safe_mode = str(item.get("mode", "")).replace(" ", "")
        payloads.append({
            "type": f"param_inject_{safe_mode}",
            "ext": probe_ext,
            "filename": f"pinj_{item['field'].replace('[', '_').replace(']', '_')}_{nonce}.{probe_ext}",
            "content": content,
            "desc": f"参数注入 {item['field']}={item['value']!r} ({item['mode']})",
            "source": "custom",  # 修复 B：custom 组不经指纹过滤/截断丢弃
            "strategy": "param_inject",
            "priority": 90,
            "extra_fields_override": {item["field"]: item["value"]},
        })
    return payloads
