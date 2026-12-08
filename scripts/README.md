# UploadRanger 基准与回归脚本

自包含交付：所有脚本按 `../`（仓库根）定位源码，在仓库内直接运行。

| 脚本 | 用途 | 运行 |
| --- | --- | --- |
| `bench_startup.py` | 启动性能基准（import/主窗口构建分段计时，中位数统计） | `python scripts/bench_startup.py --runs 7` |
| `proxy_e2e_test.py` | 代理端到端（MITM 拦截/放行/历史/多并发/上游链/TLS，15 项断言） | `python scripts/proxy_e2e_test.py` |
| `resp_e2e_test.py` | 响应拦截端到端（挂起/编辑放行/原样放行/丢弃/历史状态码，15 项断言） | `python scripts/resp_e2e_test.py` |
| `smoke_proxy_v141.py` | 代理页冒烟（拦截队列/二进制折叠/编码探测/放行路径，27 项断言） | `python scripts/smoke_proxy_v141.py` |
| `stress_proxy_v141.py` | 压测与字节级保真（512KB sha256/变长等长改名/204/HEAD/大流量/淘汰/内存上限，18 项断言） | `python scripts/stress_proxy_v141.py` |
| `scan_consistency.py` | 扫描一致性（13 关单轮逐关：回调数==结果数、findings 口径） | `python scripts/scan_consistency.py` |
| `exe_verify.py` | PyInstaller 产物基本验证（--help/--mcp-server/GUI 存活/无残留进程） | `python scripts/exe_verify.py <dist目录>` |
| `mini_range.py` | 上两条脚本共用的迷你上传靶场（本地 HTTP 服务） | 被动引用，不单独运行 |

说明：
- GUI 相关脚本（smoke/stress/e2e/bench）需要 PySide6；Linux 无显示环境时加
  `QT_QPA_PLATFORM=offscreen`。
- 关闭退出码检查（P0-1a/P0-1b：fresh 关闭 / 扫描后关闭进程退出码 0）在验收包
  `verify_kit/run_checks.py` 中，不在此重复交付。
