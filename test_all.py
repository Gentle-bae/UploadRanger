#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
UploadRanger 完整功能测试脚本（唯一入口，覆盖原 test_response_core / test_response_viewer）
"""

import sys
import os
import tempfile

from datetime import datetime

# 颜色输出
class Colors:
    GREEN = '\033[92m'
    RED = '\033[91m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    RESET = '\033[0m'

def print_header(title):
    print(f"\n{Colors.BLUE}{'=' * 60}{Colors.RESET}")
    print(f"{Colors.BLUE}  {title}{Colors.RESET}")
    print(f"{Colors.BLUE}{'=' * 60}{Colors.RESET}")

def print_success(msg):
    print(f"{Colors.GREEN}[OK] {msg}{Colors.RESET}")

def print_error(msg):
    print(f"{Colors.RED}[FAIL] {msg}{Colors.RESET}")

def print_info(msg):
    print(f"  {msg}")

# ==================== 测试模块 ====================

def test_imports():
    """测试所有模块导入"""
    print_header("测试模块导入")
    
    modules = [
        # 核心模块
        ("config", "配置模块"),
        ("core.form_parser", "FormParser"),
        ("core.response_analyzer", "ResponseAnalyzer (同步)"),
        ("core.models", "数据模型"),
        ("core.config_manager", "配置管理器"),
        # 异步模块
        ("core.async_http_client", "AsyncHTTPClient"),
        ("core.async_response_analyzer", "AsyncResponseAnalyzer"),
        ("core.async_scanner", "AsyncScanner"),
        ("core.async_scanner_worker", "AsyncScannerWorker"),
        
        # Payload模块
        ("payloads.webshells", "WebShellGenerator"),
        ("payloads.bypass_payloads", "BypassPayloadGenerator"),
        ("payloads.polyglots", "PolyglotGenerator"),
        ("payloads.intruder_payloads", "IntruderPayloads"),
        
        # GUI模块
        ("gui.themes.dark_theme", "DarkTheme"),
        ("gui.syntax_highlighter", "SyntaxHighlighter"),
        ("gui.response_viewer", "ResponseViewer"),
        ("gui.traffic_viewer", "TrafficViewer"),
        ("gui.repeater_widget", "RepeaterWidget"),
        ("gui.intruder_widget", "IntruderWidget"),
        ("gui.proxy_widget", "ProxyWidget"),
        ("gui.main_window", "MainWindow"),
    ]
    
    passed, failed = 0, 0
    
    for module, name in modules:
        try:
            __import__(module)
            print_success(f"{name}")
            passed += 1
        except Exception as e:
            print_error(f"{name}: {str(e)[:50]}")
            failed += 1
    
    print_info(f"结果: {passed} 通过, {failed} 失败")
    return failed == 0

def test_models():
    """测试数据模型"""
    print_header("测试数据模型")
    
    try:
        from core.models import TrafficLog, VulnerabilityFinding, ScanResult
        
        # TrafficLog
        log = TrafficLog(
            id=1,
            timestamp="12:00:00",
            method="POST",
            url="http://example.com/upload",
            status_code=200,
            request_headers="Content-Type: multipart/form-data",
            request_body="--boundary",
            response_headers="HTTP/1.1 200 OK",
            response_body="Upload success"
        )
        print_success(f"TrafficLog 创建成功")
        
        # VulnerabilityFinding
        finding = VulnerabilityFinding(
            name="任意文件上传",
            description="成功上传PHP文件",
            risk_level="高危",
            confidence="确定",
            url="http://example.com/upload",
            payload="shell.php",
            proof="文件可访问",
            remediation="验证文件扩展名"
        )
        print_success(f"VulnerabilityFinding 创建成功: {finding.name}")
        
        # ScanResult
        result = ScanResult(
            target="http://example.com",
            start_time=datetime.now()
        )
        print_success(f"ScanResult 创建成功: {result.target}")
        
        return True
    except Exception as e:
        print_error(f"数据模型测试失败: {e}")
        return False

def test_config():
    """测试配置"""
    print_header("测试配置模块")
    
    try:
        import config
        
        print_success(f"应用名称: {config.APP_NAME}")
        print_success(f"版本: {config.VERSION}")
        print_success(f"作者: {config.AUTHOR}")
        print_info(f"支持扩展名: {len(config.SCAN_CONFIG['allowed_extensions'])} 种")
        print_info(f"绕过技术: 多种")
        
        return True
    except Exception as e:
        print_error(f"配置测试失败: {e}")
        return False

def test_http_client():
    """测试异步HTTP客户端"""
    print_header("测试异步HTTP客户端")
    
    try:
        from core.async_http_client import AsyncHTTPClient
        
        client = AsyncHTTPClient()
        print_success("AsyncHTTPClient 创建成功")
        print_info(f"超时设置: {client.timeout}s")
        
        return True
    except Exception as e:
        print_error(f"HTTP客户端测试失败: {e}")
        return False

def test_form_parser():
    """测试表单解析器"""
    print_header("测试表单解析器")
    
    try:
        from core.form_parser import FormParser
        from core.async_http_client import AsyncHTTPClient
        
        parser = FormParser(AsyncHTTPClient())
        print_success("FormParser 创建成功")
        
        # 测试解析HTML
        html = '''
        <form action="/upload" method="POST" enctype="multipart/form-data">
            <input type="file" name="file" />
            <input type="submit" value="Upload" />
        </form>
        '''
        forms = parser.parse_forms("http://example.com", html)
        assert len(forms) == 1, f"expected one form, got {len(forms)}"
        print_success(f"解析表单: {len(forms)} 个")
        
        if forms:
            print_info(f"表单action: {forms[0].get('action', 'N/A')}")
            print_info(f"表单method: {forms[0].get('method', 'N/A')}")
        
        return True
    except Exception as e:
        print_error(f"表单解析器测试失败: {e}")
        return False

def test_response_analyzer():
    """测试响应分析器"""
    print_header("测试响应分析器")
    
    try:
        from core.response_analyzer import ResponseAnalyzer
        from core.async_response_analyzer import AsyncResponseAnalyzer
        
        # 同步分析器
        analyzer = ResponseAnalyzer()
        print_success("ResponseAnalyzer (同步) 创建成功")
        
        # 异步分析器
        async_analyzer = AsyncResponseAnalyzer()
        print_success("AsyncResponseAnalyzer (异步) 创建成功")
        
        return True
    except Exception as e:
        print_error(f"响应分析器测试失败: {e}")
        return False

def test_scanner():
    """测试扫描器"""
    print_header("测试扫描器")
    
    try:
        from core.async_scanner import AsyncScanner
        
        # 异步扫描器
        async_scanner = AsyncScanner()
        print_success("AsyncScanner (异步) 创建成功")
        
        # 测试payload生成
        payloads = async_scanner._generate_payloads()
        print_success(f"生成Payload: {len(payloads)} 个")
        
        return True
    except Exception as e:
        print_error(f"扫描器测试失败: {e}")
        return False

def test_webshell_generator():
    """测试WebShell生成器"""
    print_header("测试WebShell生成器")
    
    try:
        from payloads.webshells import WebShellGenerator
        
        gen = WebShellGenerator()
        
        php_shells = gen.get_php_shells()
        print_success(f"PHP Shells: {len(php_shells)} 个")
        
        asp_shells = gen.get_asp_shells()
        print_success(f"ASP Shells: {len(asp_shells)} 个")
        
        jsp_shells = gen.get_jsp_shells()
        print_success(f"JSP Shells: {len(jsp_shells)} 个")
        
        # 测试生成
        shell = gen.generate_shell("php", "simple_eval")
        if shell:
            print_success("成功生成 simple_eval Shell")
            print_info(f"Shell大小: {len(shell)} bytes")
        
        return True
    except Exception as e:
        print_error(f"WebShell生成器测试失败: {e}")
        return False

def test_bypass_payloads():
    """测试绕过Payload生成器"""
    print_header("测试绕过Payload生成器")
    
    try:
        from payloads.bypass_payloads import BypassPayloadGenerator
        
        gen = BypassPayloadGenerator()
        payloads = gen.generate_all_payloads("test", ".php")
        print_success(f"绕过Payloads: {len(payloads)} 个")
        
        techniques = set(p.get("technique") for p in payloads)
        print_success(f"包含 {len(techniques)} 种绕过技术")
        
        # 显示部分技术
        for t in list(techniques)[:5]:
            print_info(f"  - {t}")
        
        return True
    except Exception as e:
        print_error(f"绕过Payload生成器测试失败: {e}")
        return False

def test_polyglots():
    """测试Polyglot生成器"""
    print_header("测试Polyglot生成器")

    try:
        import io
        from PIL import Image
        from payloads.polyglots import PolyglotGenerator

        gen = PolyglotGenerator()
        polyglots = gen.get_all_polyglots()
        print_success(f"Polyglot类型: {len(polyglots)} 种")

        # 真实有效性断言：结构型 polyglot 必须 1) 以正确魔术字节开头 2) PIL 可打开并 verify
        # （历史事故：双反斜杠转义让产物全是垃圾字节，仅打印长度永远发现不了）
        structural_cases = [
            ("GIF+PHP", gen.create_gif_php("<?php echo 'test'; ?>"), b"GIF89a"),
            ("PNG+PHP", gen.create_png_php("<?php echo 'test'; ?>"), b"\x89PNG\r\n\x1a\n"),
            ("JPG+PHP", gen.create_jpg_php("<?php echo 'test'; ?>"), b"\xFF\xD8"),
        ]
        for name, data, magic in structural_cases:
            assert data.startswith(magic), f"{name} 魔术字节错误: {data[:16]!r}"
            Image.open(io.BytesIO(data)).verify()
            print_success(f"{name}: {len(data)} bytes（魔术字节 + PIL verify 通过）")

        # 魔术字节前缀型（magic_* 本身不是完整图片，只断言前缀）
        prefix_cases = [
            ("gif", b"GIF89a"), ("png", b"\x89PNG\r\n\x1a\n"),
            ("jpg", b"\xFF\xD8\xFF"), ("pdf", b"%PDF-1.4"),
        ]
        for t, magic in prefix_cases:
            d = gen.create_php_with_magic_bytes("<?php echo 'x'; ?>", t)
            assert d.startswith(magic), f"magic_{t} 前缀错误: {d[:16]!r}"
        print_success("magic_* 四类前缀断言通过")

        # 测试魔术字节+PHP (修复后的功能)
        magic_gif = gen.create_php_with_magic_bytes("<?php @eval($_POST['x']); ?>", "gif")
        print_success(f"GIF魔术字节+PHP: {len(magic_gif)} bytes")

        # 验证修复: 检查是否不会重复添加 <?php 标签
        if b'<?php <?php' not in magic_gif:
            print_success("图片马标签修复验证通过 (无重复标签)")
        else:
            print_error("图片马标签修复验证失败 (存在重复标签)")
            return False

        # 测试不带标签的输入
        magic_gif2 = gen.create_php_with_magic_bytes("@eval($_POST['x']);", "gif")
        if b'<?php' in magic_gif2 and b'?>' in magic_gif2:
            print_success("无标签输入自动添加标签验证通过")
        else:
            print_error("无标签输入自动添加标签验证失败")
            return False

        # 长代码分块：>255 字节的代码必须仍能产出有效 GIF（micro 版曾因此抛 ValueError）
        from payloads.polyglot_builder import PolyglotBuilder
        long_data = PolyglotBuilder.create_micro_gif_php("A" * 400 + "<?php echo 1; ?>")
        Image.open(io.BytesIO(long_data)).verify()
        print_success("micro_gif_php 长代码(>255字节)分块断言通过")

        return True
    except AssertionError as e:
        print_error(f"Polyglot 有效性断言失败: {e}")
        return False
    except Exception as e:
        print_error(f"Polyglot生成器测试失败: {e}")
        return False

def test_intruder_payloads():
    """测试Intruder Payloads"""
    print_header("测试Intruder Payloads")
    
    try:
        from payloads.intruder_payloads import (
            PayloadFactory,
            generate_intruder_payloads,
            get_payload_statistics,
        )
        
        factory = PayloadFactory()
        print_success(f"PayloadFactory 策略数: {len(factory._strategies)}")

        # 抽象基类约束：Python 3 下 metaclass 必须显式声明，否则 FuzzStrategy 可被直接实例化
        from payloads.intruder_payloads import FuzzStrategy
        try:
            FuzzStrategy()
            print_error("FuzzStrategy 抽象约束失效：可直接实例化")
            return False
        except TypeError:
            print_success("FuzzStrategy 抽象约束生效（禁止直接实例化）")

        sample_template = """POST /upload.php HTTP/1.1
Host: example.com
Content-Type: multipart/form-data; boundary=----b

----b
Content-Disposition: form-data; name="file"; filename="test.jpg"
Content-Type: image/jpeg

x
----b--"""
        plist = generate_intruder_payloads(sample_template, languages=["php"], max_payloads=30)
        print_success(f"generate_intruder_payloads: {len(plist)} 个")
        assert plist, "CRLF 模板产出 0 条 payload"

        # LF 行尾模板（GUI 文本框场景）也必须产出 payload，不允许静默为 0
        lf_template = sample_template.replace("\r\n", "\n")
        lf_list = generate_intruder_payloads(lf_template, languages=["php"], max_payloads=30)
        assert lf_list, "LF 模板产出 0 条 payload（CRLF 归一化失效）"
        print_success(f"LF 模板产出: {len(lf_list)} 个（CRLF 归一化生效）")

        stats = get_payload_statistics()
        print_success(f"统计: {stats['total_strategies']} 策略")
        
        return True
    except Exception as e:
        print_error(f"Intruder Payloads测试失败: {e}")
        return False

def test_gui_components():
    """测试GUI组件 (不启动界面)"""
    print_header("测试GUI组件")
    
    try:
        from PySide6.QtWidgets import QApplication
        
        # 创建QApplication实例 (GUI测试必需)
        app = QApplication.instance()
        if app is None:
            app = QApplication(sys.argv)
        
        # 测试主题
        from gui.themes.dark_theme import apply_dark_theme, COLORS
        apply_dark_theme(app)
        print_success(f"深色主题已应用 (COLORS 键: {len(COLORS)})")
        
        # 测试语法高亮
        from gui.syntax_highlighter import HTTPHighlighter
        print_success("HTTPHighlighter 导入成功")
        
        # 测试响应查看器
        from gui.response_viewer import ResponseViewerWidget
        print_success("ResponseViewerWidget 导入成功")
        
        # 测试流量查看器
        from gui.traffic_viewer import TrafficViewer
        print_success("TrafficViewer 导入成功")
        
        return True
    except Exception as e:
        print_error(f"GUI组件测试失败: {e}")
        return False

def test_async_scanner_worker():
    """测试异步扫描Worker"""
    print_header("测试异步扫描Worker")
    
    try:
        from core.async_scanner_worker import AsyncScannerWorker
        
        worker = AsyncScannerWorker(
            target_url="http://example.com/upload",
            file_param="file",
            upload_dir=None,
            proxies=None,
            headers={},
            cookies=None,
            max_payloads=200,
        )
        print_success("AsyncScannerWorker 创建成功")
        
        return True
    except Exception as e:
        print_error(f"异步扫描Worker测试失败: {e}")
        return False

def test_file_operations():
    """测试文件操作"""
    print_header("测试文件操作")
    
    try:
        from payloads.polyglots import PolyglotGenerator
        
        gen = PolyglotGenerator()
        
        # 创建临时目录
        with tempfile.TemporaryDirectory() as tmpdir:
            # 测试写入文件
            output_path = os.path.join(tmpdir, "test_shell.gif")
            gen.create_php_with_magic_bytes("<?php phpinfo(); ?>", "gif", output_path)
            
            if os.path.exists(output_path):
                print_success(f"文件写入成功: {output_path}")
                
                # 读取验证
                with open(output_path, 'rb') as f:
                    content = f.read()
                    if content.startswith(b'GIF89a'):
                        print_success("文件内容验证: GIF魔术字节正确")
                    else:
                        print_error("文件内容验证: 魔术字节不正确")
                        return False
            else:
                print_error("文件写入失败")
                return False
        
        return True
    except Exception as e:
        print_error(f"文件操作测试失败: {e}")
        return False

def test_response_viewer_core():
    """响应查看器：编码检测、二进制判断、Hex 生成（需 QApplication）"""
    print_header("ResponseViewer 核心方法")
    
    try:
        from PySide6.QtWidgets import QApplication
        from gui.response_viewer import ResponseViewerWidget
        
        app = QApplication.instance()
        if app is None:
            app = QApplication(sys.argv)
        
        viewer = ResponseViewerWidget()
        
        test_utf8 = "你好世界".encode("utf-8")
        text, encoding = viewer._detect_encoding(test_utf8, "text/html; charset=utf-8")
        assert encoding == "utf-8", f"Expected utf-8, got {encoding}"
        assert text == "你好世界"
        print_success("UTF-8 编码检测")
        
        test_gbk = "你好世界".encode("gbk")
        text2, encoding2 = viewer._detect_encoding(test_gbk, "")
        assert encoding2 == "gbk", f"Expected gbk, got {encoding2}"
        assert text2 == "你好世界"
        print_success("GBK 编码检测")
        
        png_data = b"\x89PNG\r\n\x1a\n" + b"\x00" * 100
        assert viewer._is_binary_content("image/png", png_data) is True
        print_success("PNG 二进制检测")
        
        html_data = "<html><body>Test</body></html>".encode("utf-8")
        assert viewer._is_binary_content("text/html", html_data) is False
        print_success("HTML 非二进制检测")
        
        test_bytes = b"\x00\x01\x02\x48\x65\x6C\x6C\x6F\xFF\xFE\xFD"
        hex_rows = viewer._generate_hex_rows(test_bytes)
        assert len(hex_rows) == 1
        offset, hex_str, ascii_str = hex_rows[0]
        assert offset == "00000000"
        assert "00 01 02" in hex_str
        assert "Hello" in ascii_str
        print_success("Hex dump 生成")
        
        viewer.deleteLater()
        return True
    except Exception as e:
        print_error(f"ResponseViewer 核心测试失败: {e}")
        return False

def test_response_viewer_set_response():
    """响应查看器：set_response 各类型（无窗口、不阻塞）"""
    print_header("ResponseViewer set_response")
    
    try:
        from PySide6.QtWidgets import QApplication
        from gui.response_viewer import ResponseViewerWidget
        
        app = QApplication.instance()
        if app is None:
            app = QApplication(sys.argv)
        
        viewer = ResponseViewerWidget()
        headers = "HTTP/1.1 200 OK\nContent-Type: text/html; charset=utf-8"
        
        test_html = "<html><body>你好世界</body></html>".encode("utf-8")
        viewer.set_response(headers, test_html, "text/html; charset=utf-8")
        print_success("UTF-8 中文 HTML")
        
        test_gbk = "测试GBK编码".encode("gbk")
        viewer.set_response(headers, test_gbk, "")
        print_success("GBK 正文")
        
        png_data = b"\x89PNG\r\n\x1a\n" + b"\x00" * 100
        viewer.set_response(
            "HTTP/1.1 200 OK\nContent-Type: image/png",
            png_data,
            "image/png",
        )
        print_success("PNG 图片")
        
        json_data = '{"name": "test", "value": 123}'.encode("utf-8")
        viewer.set_response(
            "HTTP/1.1 200 OK\nContent-Type: application/json",
            json_data,
            "application/json",
        )
        print_success("JSON")
        
        binary_data = b"\x00\x01\x02\x03\xFF\xFE\xFD" * 100
        viewer.set_response(
            "HTTP/1.1 200 OK\nContent-Type: application/octet-stream",
            binary_data,
            "application/octet-stream",
        )
        print_success("二进制流")
        
        viewer.deleteLater()
        return True
    except Exception as e:
        print_error(f"ResponseViewer set_response 测试失败: {e}")
        return False

# ==================== v1.4.0 新能力测试 ====================

def test_param_injection():
    """【M2】参数级注入：字段发现、变体有界、不盲发"""
    print_header("参数级注入 (M2)")
    try:
        from core.param_injection import (
            collect_injectable_fields, build_injection_items,
            build_param_injection_payloads, MAX_INJECTION_ITEMS,
        )

        # 1. 字段来源：表单 + URL 查询 + 显式字段；reserved 排除 file 本体
        fields = collect_injectable_fields(
            form_fields={"save_path": "normal", "_csrf": "abc"},
            url_query="save_path=normal&x=1",
            explicit_fields={"save_name": "shell.jpg"},
            reserved=["file"],
        )
        names = {f["name"] for f in fields}
        assert "save_path" in names and "x" in names and "save_name" in names, names
        print_success(f"字段收集: {sorted(names)}")

        # 2. 不盲发：无字段 → 空列表 → 0 payload
        assert collect_injectable_fields(None, "", None) == []
        empty_payloads = build_param_injection_payloads([], "nonce1")
        assert empty_payloads == [], "无字段时不应生成注入 payload"
        print_success("无字段时不生成注入 payload（不盲发）")

        # 3. 变体有界：每字段 6 项，总预算 24
        items = build_injection_items(fields, max_items=MAX_INJECTION_ITEMS)
        assert len(items) <= MAX_INJECTION_ITEMS, len(items)
        modes = {i["mode"] for i in items}
        assert any(m.startswith("value_traverse") for m in modes), modes
        assert any(m.startswith("array") for m in modes), modes
        print_success(f"变体有界: {len(items)} 项 ≤ {MAX_INJECTION_ITEMS}，含取值+数组化")

        # 4. payload 结构：extra_fields_override 存在且内容为无害 nonce 文本
        payloads = build_param_injection_payloads(fields, "abc123")
        assert payloads, "有字段时应生成注入 payload"
        for p in payloads:
            assert "extra_fields_override" in p and p["extra_fields_override"]
            content = p["content"]
            assert b"UploadRanger_abc123" in content
            assert b"<?php" not in content and b"eval" not in content
        print_success(f"注入 payload: {len(payloads)} 个，安全模式无害内容 + override 字段")
        return True
    except AssertionError as e:
        print_error(f"参数注入断言失败: {e}")
        return False
    except Exception as e:
        print_error(f"参数注入测试失败: {e}")
        return False


def test_oob_token():
    """【M4】OOB token：secrets 生成、唯一性、探针构造、未配置跳过"""
    print_header("OOB 带外验证 (M4)")
    try:
        import io
        import zipfile
        from core.oob_verifier import OOBVerifier, create_verifier, PLATFORM_NONE

        v = OOBVerifier(platform="interactsh", token="abc123.oast.fun")
        assert v.is_configured

        # 【P0-2 当前协议】per-token nonce = 13 位 z-base-32（8 字节随机源）
        _ZB32 = "ybndrfg8ejkmcpqxot1uwisza345h769"
        tokens = {v.generate_token() for _ in range(500)}
        assert len(tokens) == 500, "token 必须唯一"
        assert all(len(t) == 13 and set(t) <= set(_ZB32) for t in tokens), list(tokens)[:3]
        print_success("token 唯一性 500/500（13 位 z-base-32 nonce）")

        # 探针构造：回调域名 = <correlation><nonce>.<server 域>；无 file:// 无命令
        tok = v.generate_token()
        dom = v.domain_for_token(tok)
        assert dom == f"abc123{tok}.oast.fun", dom
        svg = v.wrap_svg_xee(tok)
        assert f"abc123{tok}.oast.fun".encode() in svg and b"file://" not in svg
        docx = v.wrap_docx_xee(tok)
        zf = zipfile.ZipFile(io.BytesIO(docx))
        assert "[Content_Types].xml" in zf.namelist()
        assert tok.encode() in zf.read("[Content_Types].xml")
        fetch = v.wrap_svg_remote_image(tok)
        assert f"svgfetch={tok}".encode() in fetch
        print_success("SVG XXE / DOCX XXE / SVG 远程引用探针构造正确（无害回连）")

        # 未配置平台 → 静默跳过语义
        v2 = create_verifier(PLATFORM_NONE)
        assert not v2.is_configured
        assert v2.domain_for_token("x") == ""
        assert b"no oob platform" in v2.wrap_svg_xee("x")
        print_success("未配置平台时探针降级、is_configured=False（扫描端静默跳过）")
        return True
    except AssertionError as e:
        print_error(f"OOB 断言失败: {e}")
        return False
    except Exception as e:
        print_error(f"OOB 测试失败: {e}")
        return False


def test_report_export():
    """【M5】报告导出：三种格式可解析、认证材料脱敏"""
    print_header("报告导出 (M5)")
    try:
        import json
        import tempfile
        from core.report_exporter import build_report_payload, export_report, mask_auth

        # 脱敏单元
        text = "Cookie: sessionid=supersecretvalue123456\r\nAuthorization: Bearer abcdef1234567890"
        masked = mask_auth(text)
        assert "supersecretvalue123456" not in masked, masked
        assert "abcdef1234567890" not in masked, masked
        assert "Cookie:" in masked and "Authorization:" in masked
        print_success("Cookie/Authorization 头脱敏")

        findings = [{
            "name": "任意文件上传 (php_shell)", "risk_level": "高危", "confidence": "确定",
            "url": "http://t.local/upload", "payload": "ur_n1.shell.php",
            "proof": "危险扩展名文件可访问", "remediation": "白名单",
            "request_data": "POST /upload HTTP/1.1\r\nCookie: sessionid=secretcookievalue99",
            "response_data": "HTTP/1.1 200 OK\r\n\r\nok",
        }]
        results = [{"filename": "ur_n1.shell.php", "payload_type": "php_shell",
                    "status_code": 200, "is_success": True, "verified_upload": True,
                    "verification_attempts": [{"url": "http://t.local/uploads/ur_n1.shell.php",
                                               "status_code": 200, "nonce_match": True}],
                    "request_headers": "Cookie: sessionid=secretcookievalue99",
                    "response_body": "ok"}]
        payload = build_report_payload(
            target="http://t.local", findings=findings, results=results,
            traffic_history=[{"status_code": 200}, {"status_code": 404}],
            scan_params={"cookies": "sessionid=secretcookievalue99", "concurrency": 5},
            version="1.4.0", mask=True)
        assert payload["summary"]["findings_count"] == 1
        assert payload["summary"]["status_distribution"].get("200") == 1
        assert "secretcookievalue99" not in json.dumps(payload, ensure_ascii=False)
        print_success("payload 组装 + 参数快照脱敏")

        with tempfile.TemporaryDirectory() as tmp:
            p_json = export_report(payload, "json", f"{tmp}/r.json")
            data = json.loads(open(p_json, encoding="utf-8").read())
            assert data["tool_version"] == "1.4.0" and data["findings"]
            p_html = export_report(payload, "html", f"{tmp}/r")
            html = open(p_html, encoding="utf-8").read()
            assert "viewport" in html and "http://t.local" in html
            p_txt = export_report(payload, "txt", f"{tmp}/r.txt")
            txt = open(p_txt, encoding="utf-8").read()
            assert "漏洞发现" in txt and "ur_n1.shell.php" in txt
            assert "secretcookievalue99" not in html and "secretcookievalue99" not in txt
        print_success("json 可解析 / html 含视口与目标 / txt 含发现，全部脱敏")
        return True
    except AssertionError as e:
        print_error(f"报告导出断言失败: {e}")
        return False
    except Exception as e:
        print_error(f"报告导出测试失败: {e}")
        return False


def test_app_profiles():
    """【M7】应用画像：YAML 加载、被动匹配、豁免清单"""
    print_header("应用画像 (M7)")
    try:
        from core.app_profiles import load_app_profiles, match_app_profile, evaluate_exempt

        profiles = load_app_profiles()
        ids = {p.id for p in profiles}
        assert {"wordpress", "strapi", "nextcloud"} <= ids, ids
        print_success(f"YAML 画像加载: {sorted(ids)}")

        class MockResp:
            headers = {"Set-Cookie": "wordpress_logged_in_abc=admin; wp-settings-1=1",
                       "Content-Type": "text/html"}
            text = '<html><body><script src="/wp-content/themes/a.js"></script>wp-includes</body></html>'
            status_code = 200

        prof, conf, evid = match_app_profile(profiles, "http://t.local/", MockResp())
        assert prof is not None and prof.id == "wordpress", (prof, conf)
        assert conf >= prof.threshold and evid, (conf, evid[:2])
        assert prof.file_field == "file" and "source_url" in prof.success_fields
        print_success(f"WordPress 画像命中 (置信度 {conf:.2f}, 证据 {len(evid)} 条)")

        class StrapiResp:
            headers = {}
            text = '{"error":{"name":"ValidationError","message":"mime type not allowed"}}'
            status_code = 400

        prof2, conf2, _ = match_app_profile(profiles, "http://t.local/", StrapiResp())
        assert prof2 is not None and prof2.id == "strapi", (prof2, conf2)
        assert prof2.file_field == "files"
        print_success(f"Strapi 画像命中 (置信度 {conf2:.2f})")

        class NCResp:
            headers = {"Set-Cookie": "oc_sessionPassphrase=abc; oc8token=xyz"}
            text = "<html>Nextcloud hub</html>"
            status_code = 200

        prof3, conf3, _ = match_app_profile(profiles, "http://t.local/", NCResp())
        assert prof3 is not None and prof3.id == "nextcloud", (prof3, conf3)
        rule = evaluate_exempt(prof3, "mime_rejected")
        assert rule and rule["action"] == "downgrade" and rule["reason"]
        print_success(f"Nextcloud 画像命中 + 豁免规则可评估（mime_rejected→降级）")
        return True
    except AssertionError as e:
        print_error(f"应用画像断言失败: {e}")
        return False
    except Exception as e:
        print_error(f"应用画像测试失败: {e}")
        return False


def test_http_methods():
    """【M3】OPTIONS/PUT/WebDAV 解析"""
    print_header("HTTP 方法与 WebDAV (M3)")
    try:
        from core.http_methods import (
            parse_options_response, parse_dav_multistatus,
            build_put_target, extract_put_location,
        )

        info = parse_options_response(200, {"Allow": "get, POST,put ", "DAV": "1, 2"})
        assert info["put_supported"] and info["dav"], info
        assert set(info["allow"]) == {"GET", "POST", "PUT"}, info["allow"]
        info2 = parse_options_response(200, {"Allow": "GET, POST"})
        assert not info2["put_supported"] and not info2["dav"]
        print_success("OPTIONS Allow/DAV 解析")

        xml = (b'<?xml version="1.0"?><d:multistatus xmlns:d="DAV:">'
               b'<d:response><d:href>/dav/a.txt</d:href></d:response>'
               b'<d:response><d:error><d:code>403</d:code>'
               b'<d:responsedescription>forbidden</d:responsedescription></d:error></d:response>'
               b'</d:multistatus>')
        parsed = parse_dav_multistatus(xml)
        assert parsed["ok"] and parsed["hrefs"] == ["/dav/a.txt"], parsed
        assert parsed["error_code"] == "403" and parsed["error_message"] == "forbidden"
        assert parse_dav_multistatus(b"not xml")["ok"] is False
        print_success("207 Multi-Status href/d:error 解析（非 XML 安全回退）")

        put_url = build_put_target("http://t/dav/", "../etc/passwd.php")
        assert ".." not in put_url, put_url
        loc = extract_put_location("http://t/dav/x.txt", {"Location": "/dav/x.txt"}, 201)
        assert loc == "http://t/dav/x.txt", loc
        loc2 = extract_put_location("http://t/dav/y.txt", {}, 207, xml)
        assert loc2 is not None and "a.txt" in loc2, loc2
        print_success("PUT 目标穿越清洗 + Location/207 href 推断")
        return True
    except AssertionError as e:
        print_error(f"HTTP 方法断言失败: {e}")
        return False
    except Exception as e:
        print_error(f"HTTP 方法测试失败: {e}")
        return False


def test_concurrency_consistency():
    """【M1】并发结果一致性：串行 vs 并发同判定集 + log_id 唯一 + 参数归一化"""
    print_header("并发池一致性 (M1)")
    try:
        import threading
        import time as _time
        from core.async_scanner import AsyncScanner, normalize_concurrency, CONCURRENCY_TIERS

        # 参数归一化
        assert normalize_concurrency("conservative") == 5
        assert normalize_concurrency("aggressive") == 20
        assert normalize_concurrency(99) == 20
        assert normalize_concurrency(0) == 1
        assert normalize_concurrency("bogus") == 5
        print_success("并发档位归一化（档位名/整数/越界/非法值）")

        # 内联靶场：threading 起独立端口
        from test_range_v14 import app as range_app
        # 【审计 L3】端口改动态分配（5021 被占用时 Flask 静默死亡掩盖根因），
        # 探测超时明确失败而不是带病继续
        import socket as _socket
        _s = _socket.socket()
        _s.bind(("127.0.0.1", 0))
        port = _s.getsockname()[1]
        _s.close()
        server_thread = threading.Thread(
            target=lambda: range_app.run(host="127.0.0.1", port=port, debug=False,
                                         use_reloader=False),
            daemon=True)
        server_thread.start()
        base = f"http://127.0.0.1:{port}"
        deadline = _time.time() + 10
        import urllib.request as _ur
        _ready = False
        while _time.time() < deadline:
            try:
                _ur.urlopen(base + "/", timeout=1)
                _ready = True
                break
            except Exception:
                _time.sleep(0.2)
        if not _ready:
            print_error("并发一致性靶场未就绪（端口分配/启动失败）")
            return False

        async def _run(conc, limit=14):
            s = AsyncScanner()
            res = await s.scan(target_url=base + "/m1_basic", file_param="file",
                               max_payloads=limit, use_fingerprint=False,
                               strategy_mode="full", concurrency=conc,
                               use_put_probe=False, use_app_profiles=False,
                               timeout=15)
            return s, res

        import asyncio
        async def _both():
            s1, r1 = await _run(1)
            s5, r5 = await _run(5)
            return s1, r1, s5, r5

        s1, r1, s5, r5 = asyncio.run(_both())

        # 判定集一致：同为 full 模式、同词库计划数，成功/失败判定不因并发而改变
        assert r1.stats.get("payloads_planned") == r5.stats.get("payloads_planned"), (
            r1.stats.get("payloads_planned"), r5.stats.get("payloads_planned"))
        tested1 = r1.stats.get("payloads_tested", 0)
        tested5 = r5.stats.get("payloads_tested", 0)
        assert tested1 == tested5, (tested1, tested5)
        # 判定集一致：同为 full 模式、同词库计划数，发现类型集合一致。
        # 文件名含每轮唯一 nonce 与随机后缀，跨轮不可比，故按发现名称比较。
        names1 = sorted(f.name for f in r1.findings)
        names5 = sorted(f.name for f in r5.findings)
        assert names1 == names5, f"串行/并发发现不一致: {names1} vs {names5}"
        assert len(names1) == len(r1.findings)
        print_success(f"串行 vs 并发: 计划/已测一致（{tested1}），发现集一致（{len(names1)}）")

        # log_id 唯一性（并发不撞号）：两轮扫描总流量 id 各自单调唯一
        ids1 = [t["id"] for t in r1.to_dict()["traffic_history"]]
        ids5 = [t["id"] for t in r5.to_dict()["traffic_history"]]
        assert len(ids1) == len(set(ids1)), "串行轮 log_id 重复"
        assert len(ids5) == len(set(ids5)), "并发轮 log_id 重复"
        assert len(ids5) > 0, "并发轮流量日志为空（traffic_history 未填充）"
        print_success(f"log_id 唯一性（串行 {len(ids1)} 条 / 并发 {len(ids5)} 条）")
        return True
    except AssertionError as e:
        print_error(f"并发一致性断言失败: {e}")
        return False
    except Exception as e:
        print_error(f"并发一致性测试失败: {e}")
        return False


# ==================== 主函数 ====================

def main():
    """主函数"""
    import config
    print(f"\n{Colors.BLUE}{'=' * 60}{Colors.RESET}")
    print(f"{Colors.BLUE}  UploadRanger 完整功能测试{Colors.RESET}")
    print(f"{Colors.BLUE}  版本: {config.VERSION}{Colors.RESET}")
    print(f"{Colors.BLUE}{'=' * 60}{Colors.RESET}")
    
    # 定义测试
    tests = [
        ("模块导入", test_imports),
        ("数据模型", test_models),
        ("配置模块", test_config),
        ("HTTP客户端", test_http_client),
        ("表单解析器", test_form_parser),
        ("响应分析器", test_response_analyzer),
        ("扫描器", test_scanner),
        ("WebShell生成器", test_webshell_generator),
        ("绕过Payload生成器", test_bypass_payloads),
        ("Polyglot生成器", test_polyglots),
        ("Intruder Payloads", test_intruder_payloads),
        ("GUI组件", test_gui_components),
        ("异步扫描Worker", test_async_scanner_worker),
        ("文件操作", test_file_operations),
        ("ResponseViewer 核心方法", test_response_viewer_core),
        ("ResponseViewer set_response", test_response_viewer_set_response),
        # v1.4.0 新能力
        ("参数级注入 (M2)", test_param_injection),
        ("OOB 带外验证 (M4)", test_oob_token),
        ("报告导出 (M5)", test_report_export),
        ("应用画像 (M7)", test_app_profiles),
        ("HTTP 方法与 WebDAV (M3)", test_http_methods),
        ("并发池一致性 (M1)", test_concurrency_consistency),
    ]
    
    # 运行测试
    results = []
    for name, test_func in tests:
        try:
            result = test_func()
            results.append((name, result))
        except Exception as e:
            print_error(f"{name} 测试异常: {e}")
            results.append((name, False))
    
    # 打印总结
    print_header("测试总结")
    
    passed = 0
    failed = 0
    
    for name, result in results:
        if result:
            print_success(f"{name}")
            passed += 1
        else:
            print_error(f"{name}")
            failed += 1
    
    total = len(results)
    
    print(f"\n{Colors.BLUE}{'=' * 60}{Colors.RESET}")
    print(f"  总计: {Colors.GREEN}{passed}{Colors.RESET}/{total} 测试通过")
    
    if passed == total:
        print(f"  {Colors.GREEN}[OK] 所有测试通过!{Colors.RESET}")
        print(f"{Colors.BLUE}{'=' * 60}{Colors.RESET}\n")
        code = 0
    else:
        print(f"  {Colors.RED}[FAIL] {failed} 个测试失败{Colors.RESET}")
        print(f"{Colors.BLUE}{'=' * 60}{Colors.RESET}\n")
        code = 1

    # 【v1.4.1 修复 P1】退出阶段 0xC0000005：崩溃发生在所有测试打印通过之后，
    # 即解释器 shutdown 阶段——Qt 顶层窗口/后台线程析构顺序不定。显式收尾：
    # 1) 关闭并销毁所有顶层窗口（close 只隐藏，deleteLater 才销毁 C++ 对象）
    # 2) WebEngine 专项：销毁全部 QWebEngineView 与默认 Profile——Windows 上
    #    Chromium 子进程在解释器 finalize 阶段析构是 0xC0000005 的最大来源
    # 3) 处理残余事件 + gc，循环直到顶层对象归零
    # 4) 给残留 QThread 收尾窗口
    # 5) 最后显式销毁 QApplication 本身——finalize 阶段不再有任何 Qt 对象
    try:
        from PySide6.QtWidgets import QApplication
        from PySide6.QtCore import QThread as _QThread
        import gc as _gc
        import time as _time
        app = QApplication.instance()
        if app is not None:
            for w in list(app.topLevelWidgets()):
                try:
                    w.close()
                except Exception:
                    pass
            # WebEngine 专项（QtWebEngine 不可用时跳过）
            try:
                from PySide6.QtWebEngineWidgets import QWebEngineView  # noqa: F401
                from PySide6.QtWebEngineCore import QWebEngineProfile
                for wdg in list(app.allWidgets()):
                    try:
                        if isinstance(wdg, QWebEngineView):
                            try:
                                wdg.setPage(None)
                            except Exception:
                                pass
                            wdg.deleteLater()
                    except RuntimeError:
                        pass  # C++ 对象已删
                try:
                    prof = QWebEngineProfile.defaultProfile()
                    if prof is not None:
                        prof.deleteLater()
                except RuntimeError:
                    pass
            except ImportError:
                pass
            app.processEvents()
            _gc.collect()
            app.processEvents()
            # 销毁所有顶层 widget，循环等 deleteLater 落地（最多 3s）。
            # 注意：processEvents() 不处理 QEvent.DeferredDelete，必须显式
            # sendPostedEvents(None, QEvent.DeferredDelete) 才真正销毁 C++ 对象
            # （实测：缺这一步顶层对象永不归零，解释器 shutdown 时逐个析构——
            # Windows 0xC0000005 的直接燃料）
            from PySide6.QtCore import QEvent as _QEvent
            deadline = _time.time() + 3.0
            while _time.time() < deadline:
                for w in list(app.topLevelWidgets()):
                    try:
                        w.deleteLater()
                    except RuntimeError:
                        pass
                try:
                    app.processEvents()
                except RuntimeError:
                    pass
                app.sendPostedEvents(None, _QEvent.DeferredDelete)
                _gc.collect()
                if not app.topLevelWidgets():
                    break
                _time.sleep(0.05)
            # 给残留 QThread 短暂收尾窗口（【审计 L2】仓库的 QThread 均无
            # parent，app.children() 永远扫不到——改遍历 gc.get_objects()）
            deadline = _time.time() + 2.0
            while _time.time() < deadline:
                running = []
                for th in _gc.get_objects():
                    try:
                        if isinstance(th, _QThread) and th.isRunning():
                            running.append(th)
                    except RuntimeError:
                        pass
                if not running:
                    break
                _time.sleep(0.05)
                try:
                    app.processEvents()
                except RuntimeError:
                    pass
            _gc.collect()
            # 显式销毁 QApplication 单例：把全部 Qt C++ 析构提前到收尾段按受控
            # 顺序完成，解释器 finalize 阶段不再有任何 Qt 对象（0xC0000005 根因）。
            # del app 只释放 Python 引用（PySide 内部仍持有单例），必须用
            # shiboken6.delete 真正销毁 C++ 侧对象（实测 instance 归 False）
            try:
                import shiboken6 as _sk
                _sk.delete(app)
            except ImportError:
                del app
            _gc.collect()
    except Exception:
        pass  # 收尾失败不影响测试结果与退出码

    return code

if __name__ == "__main__":
    # 【修复 P1-4】标准退出路径：main() 内已做受控收尾（关窗/销毁 → WebEngine
    # 清理 → gc → 等 QThread → 销毁 QApplication），解释器 finalize 阶段无 Qt
    # 对象，直接 sys.exit（退出码 = main() 返回值）。全程不使用强杀退出。
    _code = main()
    sys.exit(_code)
