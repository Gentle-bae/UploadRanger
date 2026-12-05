#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
扫描报告导出（M5 / v1.4.0）

落实 config.REPORT_CONFIG（html/json/txt）声明但缺失的导出能力。

报告内容（对应用户验收标准）：
- findings：每条漏洞发现及其请求/响应证据（含 raw 请求原文）
- results：逐 payload 结果与验证尝试链（PENDING/verified 证据链）
- traffic summary：状态码分布、请求计数
- scan params：扫描参数快照
- version：工具版本

安全约束：
- 认证材料默认脱敏（mask_auth=True）：Cookie / Authorization /
  PRIVATE-TOKEN / X-API-Key / X-WP-Nonce / Set-Cookie 等请求头值仅保留
  前后各 4 字符，raw 请求原文同样处理；请求体中 cookie= 参数值打码。
- Windows 兼容：pathlib 写文件、utf-8 编码、换行随平台。
"""

import html as _html
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

# 需要脱敏的请求/响应头（不区分大小写）
_AUTH_HEADER_RE = re.compile(
    r"(?P<head>(?i:cookie|authorization|private-token|x-api-key|x-wp-nonce|"
    r"x-ghost-key|proxy-authorization|set-cookie)\s*:\s*)(?P<value>[^\r\n]+)"
)
# 请求体中的 cookie= / token= / password= 参数值
_AUTH_KV_RE = re.compile(
    r"(?P<head>(?i:cookie|token|password|api_key|apikey|nonce)\s*[=:]\s*)"
    r"(?P<value>[^\s&;\r\n]+)"
)

_MASK_KEEP = 4


def mask_value(value: str) -> str:
    """值脱敏：保留前后各 _MASK_KEEP 字符，中间以 *** 替代。"""
    v = str(value or "")
    if len(v) <= _MASK_KEEP * 2:
        return "***"
    return f"{v[:_MASK_KEEP]}***{v[-_MASK_KEEP:]}"


def mask_auth(text: str) -> str:
    """对请求/响应文本中的认证材料脱敏。"""
    if not text:
        return text

    def _sub_header(m: "re.Match[str]") -> str:
        return f"{m.group('head')}{mask_value(m.group('value'))}"

    def _sub_kv(m: "re.Match[str]") -> str:
        return f"{m.group('head')}{mask_value(m.group('value'))}"

    out = _AUTH_HEADER_RE.sub(_sub_header, text)
    out = _AUTH_KV_RE.sub(_sub_kv, out)
    return out


def mask_raw_bytes(raw: bytes, limit: int = 65536) -> str:
    """raw 请求字节 → 脱敏文本（latin-1 保真，超限截断）。"""
    if not raw:
        return ""
    text = raw[:limit].decode("latin-1", errors="replace")
    if len(raw) > limit:
        text += f"\n[截断：raw 共 {len(raw)} 字节]"
    return mask_auth(text)


def _mask_result(result: Dict[str, Any]) -> Dict[str, Any]:
    """逐 payload 结果脱敏（深拷贝，只处理字符串证据字段）。"""
    r = dict(result or {})
    for key in ("request_headers", "request_body", "response_headers",
                "response_body", "verification_url"):
        if isinstance(r.get(key), str):
            r[key] = mask_auth(r[key])
    if r.get("request_body_bytes"):
        try:
            import base64
            raw = base64.b64decode(r["request_body_bytes"])
            r["request_body_bytes"] = base64.b64encode(
                mask_auth(raw.decode("latin-1", errors="replace")).encode("latin-1", errors="replace")
            ).decode("ascii")
        except Exception:
            pass
    # 【修复 P2-2】嵌套 finding（dict 或 VulnerabilityFinding 对象）里的
    # request_data / response_data / proof 此前不脱敏，脱敏导出的 JSON 里
    # 仍残留原始 Cookie（实测 47 处）。对象统一转 dict 再脱敏，避免
    # json.dumps(default=str) 把对象 repr（含原文）整体塞进报告。
    f = r.get("finding")
    if isinstance(f, dict):
        r["finding"] = _mask_finding_dict(f)
    elif f is not None and hasattr(f, "to_dict"):
        r["finding"] = _mask_finding_dict(f.to_dict())
    elif f is not None:
        r["finding"] = mask_auth(str(f))
    # 验证尝试列表里同样可能携带带 Cookie 的请求/响应原文
    attempts = r.get("verification_attempts")
    if isinstance(attempts, list):
        r["verification_attempts"] = [
            {k: (mask_auth(v) if isinstance(v, str) else v) for k, v in dict(a).items()}
            if isinstance(a, dict) else (mask_auth(str(a)) if a is not None else a)
            for a in attempts
        ]
    return r


def _mask_finding_dict(f: Dict[str, Any]) -> Dict[str, Any]:
    """finding dict 的字符串证据字段脱敏。"""
    item = dict(f)
    for key in ("request_data", "response_data", "proof"):
        if isinstance(item.get(key), str):
            item[key] = mask_auth(item[key])
    return item


def build_report_payload(
    target: str,
    findings: List[Dict[str, Any]],
    results: List[Dict[str, Any]],
    traffic_history: List[Dict[str, Any]],
    scan_params: Optional[Dict[str, Any]] = None,
    version: str = "",
    mask: bool = True,
) -> Dict[str, Any]:
    """组装报告数据结构（三种格式共用）。"""
    findings_out = []
    for f in findings or []:
        item = dict(f)
        for key in ("request_data", "response_data", "proof"):
            if isinstance(item.get(key), str) and mask:
                item[key] = mask_auth(item[key])
        findings_out.append(item)

    results_out = [_mask_result(r) if mask else dict(r) for r in (results or [])]

    status_dist: Dict[str, int] = {}
    for t in traffic_history or []:
        code = str(t.get("status_code", 0))
        status_dist[code] = status_dist.get(code, 0) + 1

    params = dict(scan_params or {})
    if mask:
        if params.get("cookies"):
            params["cookies"] = mask_value(params["cookies"])
        if isinstance(params.get("headers"), dict):
            params["headers"] = {
                k: (mask_value(v) if str(k).lower() in
                    ("cookie", "authorization", "x-api-key", "private-token", "x-wp-nonce")
                    else v)
                for k, v in params["headers"].items()
            }

    return {
        "report_version": 1,
        "tool_version": version,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "target": target,
        "scan_params": params,
        "summary": {
            "findings_count": len(findings_out),
            "payload_results_count": len(results_out),
            "total_requests": len(traffic_history or []),
            "status_distribution": status_dist,
        },
        "findings": findings_out,
        "results": results_out,
    }


def _render_txt(payload: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append(f"UploadRanger 扫描报告 v{payload.get('tool_version', '')}")
    lines.append(f"生成时间: {payload['generated_at']}")
    lines.append(f"目标: {payload['target']}")
    lines.append("")
    summary = payload.get("summary", {})
    lines.append(f"漏洞发现: {summary.get('findings_count', 0)}  "
                 f"payload结果: {summary.get('payload_results_count', 0)}  "
                 f"总请求: {summary.get('total_requests', 0)}")
    lines.append(f"状态码分布: {summary.get('status_distribution', {})}")
    lines.append(f"扫描参数: {json.dumps(payload.get('scan_params', {}), ensure_ascii=False, default=str)}")
    lines.append("")
    lines.append("== 漏洞发现 ==")
    for idx, f in enumerate(payload.get("findings", []), 1):
        lines.append(f"[{idx}] {f.get('name')} | 风险={f.get('risk_level')} "
                     f"置信度={f.get('confidence')} | {f.get('url')}")
        lines.append(f"    payload: {f.get('payload')}")
        lines.append(f"    证据: {str(f.get('proof'))[:300]}")
        if f.get("request_data"):
            lines.append("    ---- request ----")
            lines.extend(f"    {ln}" for ln in str(f.get("request_data")).splitlines()[:40])
        if f.get("response_data"):
            lines.append("    ---- response ----")
            lines.extend(f"    {ln}" for ln in str(f.get("response_data")).splitlines()[:24])
        lines.append("")
    lines.append("== 逐 payload 结果（含验证链） ==")
    for r in payload.get("results", []):
        lines.append(
            f"- {r.get('filename')} type={r.get('payload_type')} "
            f"status={r.get('status_code')} success={r.get('is_success')} "
            f"verified_upload={r.get('verified_upload', False)} "
            f"verified_execution={r.get('verified_execution', False)}"
        )
        for attempt in r.get("verification_attempts", []) or []:
            lines.append(f"    verify: {attempt.get('url')} "
                         f"code={attempt.get('status_code')} "
                         f"content_match={attempt.get('content_match')} "
                         f"nonce_match={attempt.get('nonce_match')}")
    return "\n".join(lines)


def _render_html(payload: Dict[str, Any]) -> str:
    def esc(s: Any) -> str:
        return _html.escape(str(s if s is not None else ""))

    findings_html = []
    for idx, f in enumerate(payload.get("findings", []), 1):
        findings_html.append(f"""
  <details class="finding" open>
    <summary>[{idx}] {esc(f.get('name'))} — {esc(f.get('risk_level'))} ({esc(f.get('confidence'))})</summary>
    <p><b>URL:</b> {esc(f.get('url'))}</p>
    <p><b>Payload:</b> {esc(f.get('payload'))}</p>
    <p><b>证据:</b> {esc(f.get('proof'))}</p>
    <p><b>修复建议:</b> {esc(f.get('remediation'))}</p>
    <pre>{esc(f.get('request_data'))}</pre>
    <pre>{esc(f.get('response_data'))}</pre>
  </details>""")

    rows_html = []
    for r in payload.get("results", []):
        verified = bool(r.get("verified_upload") or r.get("verified_execution"))
        rows_html.append(
            f"<tr><td>{esc(r.get('filename'))}</td>"
            f"<td>{esc(r.get('payload_type'))}</td>"
            f"<td>{esc(r.get('status_code'))}</td>"
            f"<td>{esc(r.get('is_success'))}</td>"
            f"<td>{'是' if verified else '否'}</td>"
            f"<td>{esc(r.get('success_probability'))}</td>"
            f"<td>{esc(str(r.get('path_leaked'))[:120])}</td></tr>"
        )

    summary = payload.get("summary", {})
    return f"""<!DOCTYPE html>
<html lang="zh">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>UploadRanger 扫描报告 — {esc(payload.get('target'))}</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 0; background: #f4f6f8; color: #1c2a3d; }}
main {{ max-width: 1080px; margin: 0 auto; padding: 16px; }}
h1 {{ font-size: clamp(1.2rem, 4vw, 1.6rem); }}
.kpi {{ display: flex; gap: 12px; flex-wrap: wrap; }}
.kpi div {{ background: #fff; border-radius: 8px; padding: 10px 16px; box-shadow: 0 1px 3px rgba(0,0,0,.12); }}
details.finding {{ background: #fff; border-radius: 8px; margin: 10px 0; padding: 10px 14px; box-shadow: 0 1px 3px rgba(0,0,0,.12); }}
summary {{ cursor: pointer; font-weight: 600; }}
pre {{ background: #0f2233; color: #d8e6ef; padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 12px; }}
.table-wrap {{ overflow-x: auto; background: #fff; border-radius: 8px; }}
table {{ border-collapse: collapse; width: 100%; font-size: 13px; }}
th, td {{ padding: 6px 10px; border-bottom: 1px solid #dde5ea; text-align: left; white-space: nowrap; }}
th {{ background: #1b6b7a; color: #fff; }}
@media (max-width: 640px) {{ main {{ padding: 8px; }} }}
</style>
</head>
<body><main>
<h1>UploadRanger 扫描报告</h1>
<p>版本 {esc(payload.get('tool_version'))} · 生成于 {esc(payload['generated_at'])} · 目标 {esc(payload.get('target'))}</p>
<div class="kpi">
  <div><b>{summary.get('findings_count', 0)}</b><br>漏洞发现</div>
  <div><b>{summary.get('payload_results_count', 0)}</b><br>payload 结果</div>
  <div><b>{summary.get('total_requests', 0)}</b><br>总请求</div>
  <div><b>{esc(summary.get('status_distribution', {}))}</b><br>状态码分布</div>
</div>
<h2>漏洞发现</h2>
{''.join(findings_html) or '<p>未发现（全部保留为 PENDING 待验证证据）</p>'}
<h2>逐 payload 结果</h2>
<div class="table-wrap"><table>
<tr><th>文件名</th><th>类型</th><th>状态码</th><th>疑似成功</th><th>已验证</th><th>成功概率</th><th>路径</th></tr>
{''.join(rows_html)}
</table></div>
<h2>扫描参数</h2>
<pre>{esc(json.dumps(payload.get('scan_params', {}), ensure_ascii=False, indent=2, default=str))}</pre>
</main></body></html>"""


def export_report(
    payload: Dict[str, Any],
    fmt: str,
    out_path: str,
) -> str:
    """导出报告到文件，返回实际写入路径。

    Args:
        payload: build_report_payload 的返回值
        fmt: html / json / txt（大小写不敏感，非法值回退 json）
        out_path: 目标文件路径（无后缀时按 fmt 补全）
    """
    fmt_norm = str(fmt or "json").strip().lower()
    if fmt_norm not in ("html", "json", "txt"):
        fmt_norm = "json"

    path = Path(out_path)
    if path.suffix.lower() != f".{fmt_norm}":
        path = path.with_suffix(f".{fmt_norm}")
    path.parent.mkdir(parents=True, exist_ok=True)

    if fmt_norm == "json":
        text = json.dumps(payload, ensure_ascii=False, indent=2, default=str)
    elif fmt_norm == "html":
        text = _render_html(payload)
    else:
        text = _render_txt(payload)

    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    return str(path)
