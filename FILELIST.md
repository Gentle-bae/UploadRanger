# UploadRanger 项目文件清单

## 项目信息

- **名称**: UploadRanger
- **版本**: v1.4.1
- **作者**: bae
- **联系**: 1073723512@qq.com（有问题优先提交 GitHub Issues，便于互相帮助）
- **描述**: 现代化文件上传漏洞测试工具
- **v1.4.1 状态**: 当前版本（代理页重构：二进制保真 + 响应拦截；上一版 v1.4.0 补齐并发扫描引擎与应用画像并通过 16 项 Windows 实测验收）。详见 [CHANGELOG.md](CHANGELOG.md) 与 README 的“安全与可信度说明”。

## 目录结构

### 根目录文件

| 文件名 | 说明 |
| --- | --- |
| `main.py` | 程序入口；支持 GUI 与 `--mcp-server` 启动参数 |
| `config.py` | 全局配置文件 |
| `requirements.txt` | Python 依赖列表 |
| `README.md` | 项目说明文档 |
| `CHANGELOG.md` | 版本更新日志 |
| `FILELIST.md` | 本文件 |
| `CONTRIBUTING.md` | 原项目贡献指南 |
| `test_all.py` | 功能回归测试脚本 |
| `build_exe.py` | PyInstaller EXE 打包脚本 |
| `UploadRanger.bat` / `UploadRanger.sh` | 平台启动脚本 |
| `LICENSE` | MIT 许可证 |

### `core/` - 核心模块

| 文件名/目录 | 说明 |
| --- | --- |
| `async_scanner.py` | 异步扫描引擎；策略编排、真实验证、停止和恢复 |
| `async_scanner_worker.py` | Qt 扫描工作线程 |
| `async_http_client.py` / `http_client.py` / `raw_http_client.py` | 异步、兼容和原始 HTTP 客户端 |
| `async_response_analyzer.py` / `response_analyzer.py` | 上传响应、候选路径与证据分析 |
| `fingerprinter.py` | 环境指纹分析 |
| `auto_verifier.py` / `oob_verifier.py` | 自动与带外验证辅助 |
| `form_parser.py` | 上传表单解析 |
| `models.py` | 流量、扫描结果和验证关联的数据模型 |
| `request_parser.py` / `request_builder.py` / `request_template.py` / `request_mutator.py` | Raw 请求解析、multipart 构造、模板和变异 |
| `mutation_engine.py` | 请求变异引擎 |
| `magic_bytes.py` | 文件魔数支持 |
| `url_guard.py` | 验证 URL 的同源、回环和私网保护 |
| `config_manager.py` | 配置管理 |
| `proxy_config.py` | 上游代理配置归一化与连通性测试 |
| `app_profiles.py` | 应用画像（M7）：WordPress / Strapi / Nextcloud |
| `param_injection.py` | 参数级注入（M2）：路径穿越、截断与数组化写法 |
| `http_methods.py` | HTTP 方法探测（M3）：OPTIONS Allow、PUT 与 WebDAV |
| `report_exporter.py` | 报告导出（M5）：html/json/txt 与逐 payload 证据链 |
| `mcp/` | MCP Server 包：`server.py` 提供 stdio/SSE 服务与 7 个工具 |

### `payloads/` - Payload 模块

| 文件名 | 说明 |
| --- | --- |
| `strategy_matrix.py` | 后缀策略矩阵 |
| `webshells.py` | WebShell 生成器 |
| `bypass_payloads.py` | 上传绕过 Payload |
| `polyglots.py` / `polyglot_builder.py` | Polyglot Payload 与构造器 |
| `intruder_payloads.py` | Intruder 专用 Payload 集合 |

### `gui/` - GUI 模块

| 文件名/目录 | 说明 |
| --- | --- |
| `main_window.py` | 主窗口、扫描设置、进度和结果展示 |
| `traffic_viewer.py` | 流量查看、验证关联和 302 最终响应展示 |
| `response_viewer.py` | Raw/Headers/Pretty/Render 响应视图 |
| `repeater_widget.py` | Repeater 重放与 30x 跟踪开关 |
| `intruder_widget.py` | Intruder 自动化请求测试 |
| `proxy_widget.py` / `proxy/` | 代理、拦截、历史记录和线程实现 |
| `wizard_widget.py` | 快速扫描向导 |
| `mcp_widget.py` | MCP 服务控制、配置 JSON 和日志 |
| `syntax_highlighter.py` / `themes/` | 语法高亮和暗色主题 |
| `encoding_utils.py` | 编码探测与二进制行折叠公共工具（代理页与响应查看器共用） |

### `test_range/` - 本地测试靶场

| 文件名/目录 | 说明 |
| --- | --- |
| `app.py` | Flask 上传靶场应用 |
| `templates/base.html` / `index.html` | 靶场公共模板和入口页 |
| `templates/level1.html` - `level13.html` | 13 个上传测试关卡 |
| `uploads/` | 测试上传文件落盘目录（不纳入源文件清单） |
| `../test_range_v14.py` | v1.4 能力靶场：参数注入、PUT/WebDAV、并发与画像场景 |

### `fingerprint/apps/` - 应用画像

| 文件名 | 说明 |
| --- | --- |
| `wordpress.yaml` / `strapi.yaml` / `nextcloud.yaml` | 三个 L5 应用画像：特征、端点、成功判定与豁免清单 |

### 资源与扩展

| 目录/文件 | 说明 |
| --- | --- |
| `plugins/schema.json` | Payload 插件描述 JSON Schema |
| `assets/icon.png` / `assets/icon.ico` | 应用图标（双击 EXE、任务栏与窗口标题栏同一 logo） |
| `img/` | 项目截图：`main.png`、`res.png`、`scan.png`、`proxy*.png`、`Repeater*.png`、`Intruder.png`、`payload.png`、`bypass.png`、`mcp.png`、`about.png` |

## scripts/（基准与回归脚本，v1.4.1 起随源码交付）

| 脚本 | 用途 | 运行 |
| --- | --- | --- |
| `scripts/bench_startup.py` | 启动性能基准（多轮分段计时 + 中位数，`--runs N`） | `python scripts/bench_startup.py --runs 7` |
| `scripts/proxy_e2e_test.py` | 代理端到端（15 项断言：抓包/拦截/放行/历史/多并发/上游链/TLS） | `python scripts/proxy_e2e_test.py` |
| `scripts/resp_e2e_test.py` | 响应拦截端到端（15 项断言：挂起/编辑放行/原样放行/丢弃/历史状态码） | `python scripts/resp_e2e_test.py` |
| `scripts/smoke_proxy_v141.py` | 代理页冒烟（27 项断言：队列/二进制折叠/编码探测/放行路径） | `python scripts/smoke_proxy_v141.py` |
| `scripts/stress_proxy_v141.py` | 压测与字节级保真（18 项断言：512KB sha256/变长改名/204/HEAD/大流量/淘汰/内存上限） | `python scripts/stress_proxy_v141.py` |
| `scripts/scan_consistency.py` | 扫描一致性（13 关单轮逐关：回调数==结果数、findings 口径） | `python scripts/scan_consistency.py` |
| `scripts/exe_verify.py` | PyInstaller 产物基本验证（--help/--mcp-server/GUI 存活/无残留进程） | `python scripts/exe_verify.py` |
| `scripts/mini_range.py` | 上表脚本共用的迷你上传靶场（本地 HTTP 服务） | 被动引用 |

## 使用方法

```bash
pip install -r requirements.txt
python main.py
```

本地靶场：

```bash
cd test_range
python app.py
```

回归测试：

```bash
python test_all.py
```

打包 EXE：

```bash
python build_exe.py --directory
python build_exe.py --onefile
```

## 注意事项

1. 本工具仅供安全测试使用。
2. 请遵守相关法律法规，并仅对已授权系统进行测试。
3. `test_range/uploads/` 是本地靶场上传落盘目录；不要把历史测试文件作为构建清理目标。
