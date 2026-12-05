# UploadRanger 更新日志

## v1.4.0（2026-12-05）- 并发引擎、应用画像与验收加固版

本版本在 v1.3.0 的可信扫描基线上补齐并发扫描引擎与扩展探测能力，并通过 16 项 Windows 实测验收。

### 功能新增

- **并发扫描引擎**：asyncio.Semaphore 并发池加 conservative / standard / aggressive 三档，GUI 扫描选项与 MCP `uploadranger_scan(concurrency=...)` 均可选；并发下保持自适应早停、断点续扫索引与顺序签名、失败熔断、流量 id 续号。并发 20 × 1200 payload 全量实测 0 失败，level1 总耗时 225s 降到 7.4s。
- **参数级注入**：仅当表单确认存在该字段时触发（`../`、`%00`、尾部点空格与数组化写法），不盲发。
- **PUT/OPTIONS/WebDAV**：OPTIONS Allow 头解析、raw-body PUT 模板、207 多状态响应解析；不支持的目标不再重复发送全量 POST。
- **OOB 带外验证**：interactsh 按当前线上协议实现（RSA-2048 客户端密钥、20 位 correlation id、UUID secret；回调域名 `<correlation><13位z-base32>.<server>`；AES-CTR 数据 + RSA-OAEP 封装 aes_key），另有通用 http_catcher；命中作为独立证据类型，不改三级证据链语义。
- **报告导出**：GUI「导出报告」与 MCP `uploadranger_report`（html/json/txt），含逐 payload 证据与验证链；认证材料默认原样，可选脱敏。
- **二次渲染稳定区**：上传前后字节对比提取稳定区构造 polyglot；实测证实 GD 重编码会丢弃注释块/tEXt，相关文档已修正。
- **应用画像**：WordPress / Strapi / Nextcloud 三个 L5 画像（`fingerprint/apps/*.yaml`），影响上传端点、file 字段、成功判定字段、验证 URL 构造与豁免清单。

### 验收修复（Windows 实测，16 项）
- **P0-1 关闭必崩**：去掉 `gui/response_viewer.py` 与 `gui/intruder_widget.py` 对单个控件
  套 `QProxyStyle` 的两处 `setStyle(_NoFocusStyle(...))`（Qt6 析构顺序问题，关闭时原生
  崩溃 0xC0000409 / SIGSEGV）；去焦点框改用既有 QSS `item:focus { outline: 0px; }`。
- **P0-2 interactsh**：按当前线上协议重写（RSA-2048 客户端密钥 + 20 位 correlation id +
  UUID secret；POST /register 无 auth key；回调域名 `<correlation><13位z-base32>.<server>`；
  GET /poll?id=&secret= 返回 AES-CTR(iv16) 数据 + RSA-OAEP-SHA256 封装的 aes_key）。
- **P1-1** ScanResult 新增 `results` 字段（逐 payload 明细，GUI 导出与 MCP 报告共用）。
- **P1-2** 代理拦截开关改读 `isChecked()`（PySide6 6.10 的 stateChanged 传 int 2）。
- **P1-3** WebDAV 探测：OPTIONS Allow 无 DAV 能力即跳过全量 POST（不再 101 个 405）。
- **P2-1** 续扫跨段发现去重：finding keys 经 ScanResult.stats 跨段传递，续扫不再虚高。
- **P2-2** 脱敏导出覆盖嵌套 finding 的 request_data/response_data。
- **P2-3** 导出默认原样（mask=False / include_traffic="raw"），脱敏为可选项。
- **P2-4** Raw 客户端服务端不应答直接断开时返回可读错误与已收字节（truncated 初始化）。
- **P2-5** MCP 并发接受档位名 conservative/standard/aggressive；GUI"自定义 Payload"按钮
  文案缩短避免默认宽度截断。
- **P2-8** 渲染/PUT 探针受所选后缀约束（只选 txt 不再出现 png/gif 探针行）。
- **P1-4** test_all.py 去掉 `os._exit(0)`，恢复正常退出路径。
- **P3** 目标地址自动补协议头；自适应收尾如实显示跳过数；导出弹窗先问脱敏再选位置、
  按钮中文化；Strapi 画像多信号；移除无用 SelectorEventLoopPolicy。

## v1.3.0（2026-11-07）- 代理链与可信证据版

> 基于 2026-11-05 全量代码审计的 60+ 项发现整体整改。

### 🎯 真实靶场实战修复（2026-11-07）

- **证书源统一**：httpx 改用系统证书库（与 raw socket 一致），修复"证书链不完整靶场上传成功但验证 GET 全部 SSL 失败"的分裂行为。
- **失败可见化 + 熔断**：上传异常不再静默吞掉（此前"扫描完成 0 结果"强误导）；连续 5 次网络失败自动中止扫描并提示原因。
- **TLS 证书校验开关**：扫描页新增「忽略TLS证书校验(自签名靶场)」（默认仍校验，安全声明不变）；MCP `uploadranger_scan` 新增 `verify_ssl` 参数。
- **JS 渲染上传组件接口推断**：layui `upload.render({url:...})` / 对象式 `url:` 写在页面 script 里的上传接口，此前完全探测不到（全部 payload 打到错误端点）；现无经典表单时自动从 JS 推测候选（仅同源过门禁）。实测成功推断 `/upload/`。
- **结构注入型图片马 payload**：新增 `polyglot_png_struct` / `polyglot_jpg_struct`（PIL 随机底图 + PolyglotBuilder 真实底图注入 + nonce 探针嵌底）。在线实测：服务端内容校验（getimagesize 类）下，简化"签名+文本"payload 全部被拒，结构注入型上传成功且 PHP 真实执行——与 `verified_execution` 判定闭环。
- **续扫顺序签名**：断点续扫记录 payload 顺序签名，指纹变化导致顺序不同时自动回退从头扫描，杜绝索引错位跳扫。
- 已知待办：页面 JS 字面量与真实后端脱节时（layui 写 `/upload/` 但实际 `/upload.php`），静态推断无法覆盖，待补端点变体探测。

### 🛡️ 高危修复

- **修复 Polyglot 生成器全量失效**（双反斜杠转义事故）：GIF/PNG/JPG 三类结构型图片马此前产物为垃圾字节，现全部通过「正确魔术字节 + PIL 可打开」双重实测；`create_gif_php` 补齐图像描述符与 LZW 数据段，PNG `raw_data` 修正为 1x1 灰度真实字节数，JPG COM 段补 0xFF 消毒与 DHT 长度对齐；`create_micro_gif_php` 修复 >255 字节代码崩溃（子块分块）。`test_all.py` 增加真实有效性断言（魔术字节 + PIL verify + 抽象约束 + LF 模板产出），杜绝同类事故静默复发。
- **执行证据链 nonce 化**：删除全仓库无生成端的 `UploadForge_Test_Success_` 标记与可被静态回显满足的 "46" 弱匹配。安全模式为每次扫描生成唯一 nonce，新增无害执行探针 payload（PHP/JSP/ASP.NET 仅回显标识），RCE 判定要求「响应回显本轮 nonce 且响应字节 ≠ 原文件」——误报通道封死，原不可达的 RCE 判定恢复可用。
- **MCP 服务端加固**：`uploadranger_scan` 接入私网/回环门禁；raw_request 的 Host 头与声明目标双层一致性校验（堵目标改写）；verify 重定向改为手动逐跳并每跳过门禁（≤5 跳）；SSE/streamable-http 非回环绑定默认拒绝启动（需 `--danger-allow-remote`），支持 `UPLOADRANGER_MCP_TOKEN` Bearer 鉴权（常数时间比对，已实测 401/200）；任务表 FIFO 上限 200、单任务日志上限 500、并发信号量 5；日志迁至 `~/.uploadranger/mcp.log`（POSIX 0600），GUI 面板同步跟随。
- **代理输入不再静默直连**：扫描页代理输入统一经 `ProxyConfig.parse` 归一化（无 scheme 自动补 `http://`），非法格式红字报错而非裸发——此前用户以为在走 Burp 抓包实际全直连。

### 🌐 Issue #8：上游代理转发（Burp upstream proxy 等价功能）

- 新增 `core/proxy_config.py` 统一代理配置源：支持 http / https / socks5 / socks5h / socks4、用户名密码、no_proxy 直连例外、连通性测试（延迟 + 出口 IP）。
- **RawHTTPClient 支持 SOCKS5**：RFC1928 握手 + RFC1929 认证，CONNECT 使用 ATYP=domain（域名由代理解析，内网渗透必需）；HTTP(S) 代理补 `Proxy-Authorization: Basic` 认证（此前带认证的代理完全不可用）；删除死代码 `_build_proxy_request`/`_parse_proxy`。
- 三个扫描客户端（httpx / requests / raw socket）统一接线上游代理；requirements 增加 `httpx[socks]`、`requests[socks]`。
- **内置抓包代理支持上游链**：ProxyThread 新增 upstream 参数，`opts.mode = ["upstream:..."]` 实现「浏览器 → UploadRanger 抓包 → 上游 HTTP 代理 → 内网」；代理页新增「上游代理」配置组与「测试连通」按钮，配置持久化到用户目录。
- Repeater / Intruder 发送请求自动走全局上游代理配置（有配置走代理，无配置直连）。
- MCP `--proxy` 参数：六个工具的出网流量可统一走上游代理。

### 🧠 智能扫描

- **请求按 payload 类型自动变化**：此前除 MIME 伪造外所有上传请求的文件 Content-Type 均为 `application/octet-stream`；现按扩展名自动匹配真实 MIME（图片/文档/HTML/SVG 等 18 类），multipart boundary 每请求在三种风格间轮换——服务端 MIME/结构校验类绕过的测试结果更真实。
- **智能后缀优选**：扫描页新增「智能优选（按指纹自动调整后缀优先级）」开关（默认开启），指纹识别出服务器语言后自动将匹配语言族的 payload 前置，指纹不可用时保持原顺序。

### 🔒 网络与扫描器健壮性

- `url_guard`：非法端口 fail-closed、数值 IP 编码（0x7f000001 等）解析失败视为拦截、DNS 解析加 60s TTL 缓存（缩小 rebinding TOCTOU 窗口）。
- RawHTTPClient：Set-Cookie 统一按行分隔（修 Expires 日期被逗号切碎）；响应体读取上限提为可配置参数（15s / 4MB）并带 `truncated` 标注；gzip/deflate 解压失败回退 raw deflate，双失败保留原字节并明确标注。
- 异步客户端流量日志加 32KB 截断保护（原 latin-1 永不失败导致设计中的截断分支不可达、任意大响应全量入日志）。
- `http_client` 上传异常路径 headers 污染修复（try/finally）；`urllib3.disable_warnings` 从模块导入期移到按需调用。
- 扫描主循环清理逻辑移入 finally（取消扫描不再泄漏 AsyncClient/连接）；裸 `except:` 改为不吞 CancelledError；渗透模式日志中的 WebShell 密码脱敏（首字符+***）。

### 🖥️ GUI 稳定性与性能

- 修复「发送到扫描器」可双启动扫描 worker（结果表互相污染 + UI 提前恢复）。
- 修复关闭 Intruder 标签丢弃运行中 QThread 的段错误风险（运行中 worker 移交容器，finished 回调统一清理）；Intruder 补 `tabMoved` 同步（拖动标签后不再切错/关错）；停止攻击先断开全部信号（旧 worker 在途结果不再污染新一轮）。
- closeEvent 全部改协作式停止（删除所有 `terminate()` 强杀）；「重置界面」先停旧代理/MCP 再销毁页面（原来整套页面树泄漏且旧代理线程不停止）；删除 `_on_progress` 中的 `processEvents()` 重入。
- 大响应不再冻结界面：chardet 只采样前 64KB、删除两处冗余全量 `rehighlight()`、Hex 视图上限 64KB 并标注总大小。
- Render 视图默认禁用 JS、默认以 about:blank 渲染（渲染不可信响应的安全边界），新增显式开关；删除重复定义的 `_build_render_info_page`；修复「清空后旧渲染内容复活」。
- 流量历史 / 代理历史 / 拦截列表加 5000 条容量上限（超限淘汰最旧，内存有界）。
- 代理子系统修复：拦截放行后响应正确关联原记录（不再产生重复条目）、`waiting_flows` 不再无限增长、30 秒拦截超时通知 GUI 移除行、拦截编辑器升级为完整请求重建（method/路径/headers/body 全部可编辑生效）、修复历史/拦截面板「复制选中行」NameError（缺 QApplication 导入）、跨线程 `asyncio.Event.set()` 改 `call_soon_threadsafe`、代理线程不再篡改全局 root logger、`ssl_insecure` 提为可配置。
- Intruder 每次攻击共享单个 httpx.AsyncClient（连接复用，此前每 payload 重建 TCP/TLS 握手）；Sniper 模式非目标位置保留原始值（与 Burp 语义一致）；修复 https 目标被 Intruder 以 http 打出、攻击结束恢复排序。
- Intruder payload 策略：CRLF 正则改 `\r?\n` 并在入口统一行尾归一（GUI 文本框 LF 模板此前静默产出 0 条）；策略异常记日志不再静默；修复 Python 2 式 `__metaclass__`（抽象约束在 Py3 失效）；便捷函数不再孤儿化共享 FuzzConfig 单例。
- 配置管理器：加载与默认值深合并（手工编辑缺键不再返回 None）、`config` property 深拷贝（防嵌套值写穿）、配置文件权限收紧（POSIX 0600）。
- 向导「发现上传点」worker 生命周期修复（分析中关闭向导不再崩溃），信号名避开 QThread 内建 `finished`。

### 📌 版本与合规说明

- 遵循发布纪律：GitHub 最新发布为 v1.2.0，本版本统一为 **v1.3.0**，发布前不再拆分迭代版本号。
- 定位保持「文件上传测试与验证」工具：不添加后渗透能力；渗透模式合并为扫描前单一确认对话框（模式说明 + 目标 + 可执行后缀 + 风险提示），替代逐项弹窗。

## v1.2.0（2026-08-16 发布）- 强可信度版

### ✅ 已完成修复与改进
  - 同步扫描器代理参数与 httpx 0.28 兼容性已修复。
  - 上传结果已增加真实访问/执行证据门控，并接入同源验证保护。
  - TLS 默认校验、RawHTTP 1xx/重复响应头/压缩处理和表单回归测试已补齐。

### 📦 相比 v1.1.1 的主要变化

#### MCP 集成
- 新增 `core/mcp/server.py`，支持本地 stdio 与 SSE。
- 提供 `uploadranger_scan/status/result/logs/verify/cancel` 工具，任务异步执行并支持状态查询、日志、取消和结果获取。
- 新增 `gui/mcp_widget.py`：服务开关、传输方式、端口、JSON 复制、日志和停止清理。
- stdio 配置按当前安装目录动态生成，不依赖开发者机器路径。
- 修复 Windows QProcess 日志乱码：采用按行增量缓冲解码（UTF-8/GB18030 回退），并去重 stderr 与文件日志；SSE 启动提示不再误显示为 stdio 握手。
- 增加 `uploadranger_logs`，并将 MCP 日志写入项目目录 `.uploadranger_mcp.log`，GUI 会轮询同步外部调用日志。

#### 扫描器与请求链路
- 新增 RequestTemplate、Raw 请求解析、multipart 构造和 Payload 变异模块，可从 Repeater/代理请求发送到扫描器。
- 结果判定改为“候选证据 → 同源访问确认 → 可选执行确认”，降低响应成功造成的误报。
- 新增 URL Guard，限制验证 URL 的同源、回环、私网和链路本地访问。
- 修复扫描结果回调链路和表单解析回归。
- MCP 增加进度百分比、代理参数、错误 traceback 和 finding 聚合；移除无效的 `request_body/content_type` 工具参数。
- `uploadranger_result` 现在直接返回聚合后的 `findings`，同时保留 `findings_raw` 和逐 Payload `evidence`，解决同一漏洞多种后缀导致报告冗长的问题。
- MCP 文档补充 6 工具“扫 → 查 → 取 → 记 → 验 → 撤”闭环说明。
- 修复共享上传目录的跨扫描污染误报：每次扫描为文件名加入独立 `ur_<scan_nonce>_` 前缀，并要求验证响应内容与本轮上传内容匹配；仅返回 200 不再足以判定上传成功。
- GUI 与 MCP 均可传入自定义文件字段、Payload 数量和扩展名集合；MCP 的 `max_payloads`、`selected_extensions` 会实际传递到扫描器。
- finding 取证改为优先保留原始 Raw 请求，包含 Host、Cookie、multipart boundary 和完整 body；httpx 回退路径也会构造可复制的完整请求。
- MCP“清除日志”现在同时清空 GUI、`.uploadranger_mcp.log` 和读取偏移，下次启动不会恢复已清除的旧日志；Python 源码启动时优先加载 `assets/icon.ico` 并设置 Windows AppUserModelID，保留任务栏图标分组。
- `TrafficLog` 的二进制响应改为 base64 + 长度字段，避免 `result` 在 JSON 序列化时崩溃。
- 目录版 EXE 打包补齐 MCP 隐藏导入，保证 `UploadRanger.exe --mcp-server` 与单文件版拥有一致的运行依赖。
- 目录版 EXE 现通过 PyInstaller `--add-data` 收集 `assets/`、`img/`、README 和依赖清单到 `_internal/` 运行时目录，修复图标与模块截图在打包程序中无法稳定定位的问题；发布目录仍保留同级资源副本，便于整体分发与查阅。
- 自动表单发现仅跟随初始目标同源的上传地址，避免不可信页面把扫描器自动导向内网或其他站点。
- 结果定级收紧：普通图片/文档或以安全扩展名结尾的双扩展名上传不再直接报高危，必须保留危险最终扩展名或取得执行证据。

#### HTTP、Repeater 与 Intruder
- httpx/httpcore 增加兼容版本范围，修复 httpx 0.28 参数兼容。
- RawHTTP 支持 1xx、重复响应头和压缩响应。
- Intruder 保留完整 multipart 请求、响应头、响应体和 Location，并增加“跟随重定向”开关。
- Repeater/Traffic Viewer 右键发送动作使用当前选中的数据包；响应支持完整 Raw/Header/Render 视图。
- Repeater 默认启用“跟踪 30x”，关闭时保留直接 3xx；扫描器对可用的上传 302 会记录跟进 GET，并通过 `parent_log_id` / `is_verification` 关联回上传 POST。
- Traffic Viewer 选中 302 上传流量时显示跳转链和最终响应；Render 对二进制/非 HTML 最终响应展示文件信息页，并为每次渲染规避缓存。

#### Payload 与界面
- WebShell 生成器支持自定义命令参数名并同步更新代码、密码说明和 usage。
- 增强魔法字节、Polyglot、绕过技术和自定义请求体模块。
- 绕过技术表支持单元格、整行、整列选择与复制。
- 关于页改为可滚动卡片布局，统一 UTF-8 文本与 v1.2.0 版本显示。
- 新增自适应、全量、仅自定义三种扫描策略；自适应仅在同后缀已完成真实验证后早停，全量模式不早停。
- 新增自定义 Payload 管理，并打通 GUI → Worker → 异步扫描器的数据链；停止扫描保留统计/流量/结果，可从 `next_payload_index` 继续。
- 扫描页新增计划、已测、跳过、已验证统计；重排左侧策略控件、操作按钮和结果区 splitter，避免窄窗口下重叠。

<details>
<summary>历史版本 (点击展开)</summary>

---

## v1.1.1 (2026-04-09) - 专业红队版

### 🔥 重大更新

#### 双模式扫描系统
- **安全测试模式**: 上传无害内容，仅证明漏洞存在，不含任何恶意代码
  - 生成纯文本/HTML格式的测试文件
  - PHP/JSP/ASP等文件改为HTML注释格式，不含可执行代码
  - EXE/脚本等文件改为纯文本占位符
  - 适用于授权的安全检测场景
- **渗透测试模式**: 可上传WebShell等攻击载荷
  - 支持自定义WebShell密码
  - 支持多种Shell类型：基础eval、Base64免杀、冰蝎兼容、蚁剑兼容
  - 上传可执行文件前弹出确认对话框
  - 适用于红队评估和授权渗透测试

#### Payload内容定制
- **PHP WebShell**: 支持基础eval、Base64免杀、冰蝎兼容、蚁剑兼容
- **JSP WebShell**: 支持基础执行、冰蝎兼容、蚁剑兼容
- **ASPX WebShell**: 支持基础执行、冰蝎兼容、蚁剑兼容
- **安全内容**: 生成纯文本/HTML注释格式，不含可执行代码

#### 安全改进
- **删除危险功能**: 移除压缩包炸弹（DoS攻击）相关代码
- **删除覆盖攻击**: 移除.htaccess/user.ini覆盖核心文件功能
- **渗透模式确认**: 上传EXE/脚本前需用户确认
- **全局版本控制**: 使用config.VERSION统一管理版本标记

#### UI优化
- **按钮显示修复**: 调整按钮固定宽度，确保显示完整
- **测试模式切换**: 单选按钮快速切换安全/渗透模式
- **密码输入联动**: 密码输入框仅在渗透测试模式下启用

#### 智能后缀判定
- **自动跳过**: 当某后缀达到85%置信度时，自动跳过后缀其他payload
- **连续成功跳过**: 某后缀获得2个以上成功结果时自动跳过
- **最小测试数**: 每个后缀至少测试3个payload后再评估
- **效率提升**: 避免在已确认的后缀上浪费时间

#### Payload数量实时更新
- **选择后更新**: 选择后缀后自动更新payload预估数量
- **分类统计**: 显示已选后缀数量和预估有效payload条数

#### WAF指纹库增强（19 → 33类型）

**新增国内WAF指纹 (9个)**:
- 阿里云Web应用防火墙 - 含云盾、aliyuncs特征
- 腾讯云WAF - 含waf.tencent.com、wgpAY特征
- 华为云WAF - 含HWWAFSESID、hwcloud特征
- 知道创宇WebRAY - 含创宇云安全、webshell特征
- 百度云加速 - 含yunjiasu、baidu特征
- 360网站卫士 - 含wangzhan.360.cn特征
- 京东云WAF - 含JD_VIA、jdcloud特征
- UCloud WAF - 含ucloud、ucuserauth特征
- 网宿科技CDN WAF - 含wscdn、wangsu特征

**新增海外WAF指纹 (5个)**:
- Fastly WAF - 含fastly、x-surre特征
- CloudFront - 含x-amz-cf-id特征
- DDoS-Guard - 含ddos-guard、__ddg特征
- Reblaze - 含RBZID Cookie特征
- Alert Logic - 含alertlogic特征

#### WAF绕过策略增强
- 新增国内WAF绕过建议（阿里云、腾讯云、华为云等）
- 绕过策略从10个增加到18个
- 提供针对性绕过技术和延迟/线程建议

### 🛠 技术实现

#### 核心改造
- `core/async_scanner.py`: 新增 `_generate_harmless_content()`、`_generate_php_webshell()` 等辅助函数
- `core/async_scanner_worker.py`: 支持 `scan_mode` 和 `webshell_config` 参数传递
- `gui/main_window.py`: 新增测试模式选择UI和密码配置

#### Payload生成器改造
- 按扫描模式选择内容：无害内容 vs WebShell
- 支持密码和类型参数化
- 保持原有绕过技术的完整性

### 🛠 修复问题

- **QFrame导入错误**: 修复PySide6中QFrame未导入导致的NameError
- **模块导入清理**: 清理所有已删除模块的导入引用

---

## v1.1.0 (2026-04-08)

### 核心功能
- 异步多线程文件上传漏洞扫描
- 智能Payload生成与绕过
- OOB带外检测支持
- 环境指纹识别
- Raw HTTP请求支持
- 详细的扫描报告导出

## v1.0.5 (2026-03-24)

### 判定逻辑升级

- **证据分层 + 冲突裁决**: 异步响应分析从"单关键词判定"升级为"结构化 JSON + 文本关键词 + 状态码 + 路径"综合裁决
- **结构化成功证据优先**: 支持识别 `success=true`、`files` 非空、`message` 成功语义
- **判定可解释**: 新增 `decision_reasons`（判定原因）与 `confidence_level`（置信等级）

### 上传验证增强

- **服务端重命名适配**: 从响应 JSON 提取服务端保存名
- **多候选验证**: 支持候选文件名逐个验证
- **触发条件优化**: 成功概率达到阈值时尝试二次验证

### 界面与版本

- 扫描结果表新增判定说明提示
- 项目版本更新为 **v1.0.5**

## v1.0.4 (2026-03-22)

### 新增与界面

- **扫描目标**: 文件参数名支持可编辑下拉
- **Intruder**: 攻击结果表支持排序，结果详情支持 ResponseViewer
- **右键快捷**: 代理历史/拦截列表、Repeater 请求区支持发送到 Repeater / Intruder
- **测试**: `test_response_core` / `test_response_viewer` 合并至 `test_all.py`

### 修复与逻辑

- **异步扫描响应分析**: 收紧成功词与失败优先级
- **同步响应分析**: 无明确信号时不再默认成功
- **代理**: mitmproxy 导入失败时输出具体异常
- **同步扫描 / 表单 / Worker**: 与当前 API 对齐

## v1.0.3 (2026-03-12)

### 新增功能

1. **响应查看增强**
   - Raw / Pretty / Render / Hex 统一响应展示
   - Hex 视图按 Offset / Hex / ASCII 分列
2. **渲染安全与稳定**
   - WebEngine 默认禁用 JavaScript 与本地存储

### 修复问题

- **响应渲染稳定性**: 修复大响应导致界面卡顿
- **编码识别**: 增加可选 chardet 检测
- **Hex 视图样式**: 移除焦点框/白色选中圈

## v1.0.2 (2026-03-08)

### 新增功能

1. **代理模块配置持久化**
   - 新增 ConfigManager 配置管理器
   - 代理设置自动保存和恢复
2. **代理历史记录过滤增强**
   - 实现 300ms 防抖过滤
   - 添加过滤统计信息

### 修复问题

- **代理重启问题修复**: 修复停止后无法重新启动的问题
- **导入错误修复**: 修复相对导入导致的 ImportError
- **代理模块问题修复**: 修复表格选中等问题
- **Repeater 对话框优化**: 修复重命名对话框过小
- **绕过技术表格样式修复**: 修复选中背景覆盖文字
- **线程稳定性修复**: 修复 QThread 崩溃问题

## v1.0.1 (2026-02-28)

### 修复问题

1. **界面显示修复**: 修复"清除"按钮宽度过小
2. **功能增强**: Repeater 模块增加标签页拖拽排序、双击重命名
3. **代码优化**: 优化 Payload 生成器代码
4. **其他改进**:
   - 新增 `WebShellHighlighter` 语法高亮
   - 使用 `QPlainTextEdit` 替换 `QTextEdit`

## v1.0.0 (2026-02-23)

### 新增功能

1. **Intruder爆破模块**: 支持4种攻击模式、标记payload位置、多线程并发
2. **语法高亮**: HTTP请求/响应、JSON 语法高亮
3. **Repeater功能增强**: 异步请求、响应状态显示

### 修复问题

- **响应截断问题**: 重写 `_format_response_body()`
- **请求/响应显示**: 优化布局和语法高亮
- **布局优化**: 主页面重新设计

### 改进内容

- **Payload扩充**: 绕过技术从30种扩充到263+种
- **功能整合**: 流量查看器支持发送到Intruder

</details>
