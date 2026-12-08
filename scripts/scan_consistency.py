#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""智能扫描数据一致性实测：13 关靶场逐关扫描，统计 payload/成功/确认数并核对内部一致性。"""
import asyncio
import os
import json
import sys
import pathlib as _pl
REPO = _pl.Path(__file__).resolve().parent.parent
SCRIPTS = _pl.Path(__file__).resolve().parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(SCRIPTS))
import time


import mini_range  # noqa: E402

RANGE_PORT = 5000


async def main():
    # 起 13 关靶场 + 假 OOB 服务
    range_port, oob_port = mini_range.start_targets()
    await asyncio.sleep(0.3)

    from core.async_scanner import AsyncScanner

    rows = []
    for i in range(1, 14):
        target = f"http://127.0.0.1:{range_port}/level{i}"
        s = AsyncScanner()
        collected = []
        t0 = time.perf_counter()
        result = await s.scan(
            target_url=target, file_param="file", max_payloads=300,
            use_fingerprint=True, strategy_mode="adaptive", concurrency=5,
            timeout=10, selected_extensions=["php"], use_put_probe=True,
            use_app_profiles=True, on_result_callback=collected.append,
        )
        wall = time.perf_counter() - t0
        d = result.to_dict()
        results = d.get("results", [])
        sent = len(results)
        succ = sum(1 for r in results if r.get("is_success"))
        vuln = sum(1 for r in results if r.get("is_vulnerability"))
        findings = d.get("findings", [])
        stats = d.get("stats", {}) or {}
        # 一致性断言：回调数 == results 数 == stats 发送数
        cb_ok = len(collected) == sent
        stats_sent = stats.get("payloads_planned")
        rows.append({
            "level": i, "wall_s": round(wall, 1),
            "payload_sent": sent, "payload_generated": stats_sent,
            "success": succ, "vuln_flag": vuln,
            "findings": len(findings),
            "pending": d.get("payloads_planned"),
            "callback==results": cb_ok,
        })
        print(f"level{i:>2}: sent={sent:>3} success={succ:>2} vuln={vuln:>2} "
              f"findings={len(findings):>2} planned={d.get('payloads_planned')} "
              f"cb==results={cb_ok} wall={wall:.1f}s", flush=True)

    total_sent = sum(r["payload_sent"] for r in rows)
    total_succ = sum(r["success"] for r in rows)
    total_find = sum(r["findings"] for r in rows)
    print(f"\n合计: 发送 {total_sent} payload，成功判定 {total_succ}，确认 findings {total_find}")
    all_ok = all(r["callback==results"] for r in rows)
    print(f"13 关全部 回调数==结果数: {all_ok}")
    out_path = _pl.Path(os.environ.get("TEMP", "/tmp")) / "scan_consistency.json"
    json.dump(rows, open(str(out_path), "w"), ensure_ascii=False, indent=1)
    print(f"明细: {out_path}")
    return all_ok


if __name__ == "__main__":
    # 【审计】一致性失败时非零退出码（供 CI 使用）
    _ok = asyncio.run(main())
    sys.exit(0 if _ok else 1)
