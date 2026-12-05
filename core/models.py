#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
数据模型 - TrafficLog, VulnerabilityFinding, ScanResult
"""

from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any
from datetime import datetime
import base64
import re


@dataclass
class TrafficLog:
    """流量日志 - 记录请求和响应"""
    id: int
    timestamp: str
    method: str
    url: str
    status_code: int
    request_headers: str
    request_body: str
    response_headers: str
    response_body: str
    response_body_bytes: bytes = b""
    request_raw: bytes = b""
    parent_log_id: Optional[int] = None
    is_verification: bool = False
    is_success: bool = False  # 【新增】是否成功上传（用于颜色渲染）
    
    def to_dict(self) -> Dict[str, Any]:
        # 【B-2 修复】MCP/JSON 序列化路径对认证材料脱敏：request_headers /
        # response_headers / raw_request 可能携带 Cookie/Authorization 等，
        # v1.4.0 起 traffic_history 真实填充后该暴露面扩大，统一在此收口。
        # （GUI 展示使用对象本体，不受 to_dict 影响）
        try:
            from .report_exporter import mask_auth, mask_raw_bytes
        except Exception:
            # C-7 防御回退：极简脱敏（正常路径 report_exporter 恒可用）
            _pat = re.compile(
                r"(?P<head>(?i:cookie|authorization|private-token|x-api-key|x-wp-nonce|"
                r"proxy-authorization|set-cookie)\s*:\s*)(?P<value>[^\r\n]+)")

            def mask_auth(t):
                return _pat.sub(lambda m: f"{m.group('head')}***", t or "") if t else t

            def mask_raw_bytes(raw, limit=65536):
                return mask_auth((raw or b"")[:limit].decode("latin-1", errors="replace"))

        raw = self.response_body_bytes or b""
        req_headers_out = self.request_headers
        res_headers_out = self.response_headers
        raw_req_out = (self.request_raw.decode('latin-1', errors='replace')
                       if self.request_raw else '')
        if mask_auth is not None:
            try:
                req_headers_out = mask_auth(self.request_headers or "")
                res_headers_out = mask_auth(self.response_headers or "")
                raw_req_out = mask_raw_bytes(self.request_raw) if self.request_raw else ''
            except Exception:
                pass
        return {
            'id': self.id,
            'timestamp': self.timestamp,
            'method': self.method,
            'url': self.url,
            'status_code': self.status_code,
            'request_headers': req_headers_out,
            'request_body': self.request_body,
            'response_headers': res_headers_out,
            'response_body': self.response_body,
            # MCP/JSON 不能直接序列化 bytes；保留可还原的 base64，同时给出长度。
            'response_body_bytes': base64.b64encode(raw).decode('ascii') if raw else '',
            'response_body_bytes_length': len(raw),
            'raw_request': raw_req_out,
            'parent_log_id': self.parent_log_id,
            'is_verification': self.is_verification,
            'is_success': self.is_success
        }


@dataclass
class VulnerabilityFinding:
    """漏洞发现"""
    name: str
    description: str
    risk_level: str
    confidence: str
    url: str
    payload: str
    proof: str
    remediation: str
    timestamp: datetime = field(default_factory=datetime.now)
    request_data: Optional[str] = None
    response_data: Optional[str] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'name': self.name,
            'description': self.description,
            'risk_level': self.risk_level,
            'confidence': self.confidence,
            'url': self.url,
            'payload': self.payload,
            'proof': self.proof,
            'remediation': self.remediation,
            'timestamp': self.timestamp.isoformat(),
            'request_data': self.request_data,
            'response_data': self.response_data
        }


@dataclass
class ScanResult:
    """扫描结果"""
    target: str
    start_time: datetime
    end_time: Optional[datetime] = None
    findings: List[VulnerabilityFinding] = field(default_factory=list)
    stats: Dict[str, int] = field(default_factory=lambda: {"total_requests": 0, "vulns_found": 0})
    traffic_history: List[TrafficLog] = field(default_factory=list)
    # 【修复 P1-1】逐 payload 结果明细：GUI 导出与 MCP uploadranger_report
    # (include_payload_results=True) 共用的真正存放处（此前 MCP 报告 results_count=0）。
    results: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'target': self.target,
            'start_time': self.start_time.isoformat(),
            'end_time': self.end_time.isoformat() if self.end_time else None,
            'findings': [f.to_dict() for f in self.findings],
            'stats': self.stats,
            'traffic_history': [t.to_dict() for t in self.traffic_history],
            'results': self.results
        }


# 风险等级
RISK_CRITICAL = "严重"
RISK_HIGH = "高危"
RISK_MEDIUM = "中危"
RISK_LOW = "低危"
RISK_INFO = "信息"

# 置信度
CONFIDENCE_CERTAIN = "确定"
CONFIDENCE_HIGH = "高"
CONFIDENCE_MEDIUM = "中"
CONFIDENCE_LOW = "低"
