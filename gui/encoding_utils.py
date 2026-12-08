#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""编码探测与二进制折叠公共工具

v1.4.1：从 ResponseViewerWidget 抽出编码探测逻辑，代理历史查看器与拦截编辑器
复用同一套探测（charset 头 → chardet 64KB 采样 → utf-8/gbk/gb2312/gb18030/...）；
二进制体按行折叠为 <binary N bytes> 占位（ASCII 结构行原样保留，multipart 内
filename 等可读行可直接编辑），避免 latin-1 乱码灌进可编辑框。
"""

try:
    import chardet
    CHARDET_AVAILABLE = True
except ImportError:
    chardet = None
    CHARDET_AVAILABLE = False

# 行内可打印字符占比低于该阈值的行视为二进制行
BINARY_LINE_RATIO = 0.30
# 编辑器显示的字节数上限（超出折叠为占位符，放行时仍取完整字节）
FOLD_DISPLAY_LIMIT = 256 * 1024

BINARY_TYPES = ('image/', 'audio/', 'video/', 'font/', 'application/octet-stream',
                'application/pdf', 'application/zip')
TEXT_HINTS = ('text/', 'json', 'xml', 'javascript', 'x-www-form-urlencoded',
              'xhtml', 'svg', 'graphql')


def is_binary_content(content_type: str = "", body: bytes = b"") -> bool:
    """整体二进制判定：Content-Type 提示 + 常见魔数 + 可打印占比"""
    if content_type:
        ct = content_type.lower()
        for th in TEXT_HINTS:
            if th in ct:
                return False
        for bt in BINARY_TYPES:
            if bt in ct:
                return True
    if body:
        if body[:4] == b'\x89PNG' or body[:2] == b'\xFF\xD8':
            return True
        if body[:6] in (b'GIF87a', b'GIF89a') or body[:2] == b'PK':
            return True
        sample = body[:1000]
        # 【v1.4.1】null 字节强信号：GBK/UTF-8/Big5 等文本编码不含 0x00，
        # 出现即视为二进制（全字节 multipart 文件段、图片等）
        if b'\x00' in sample:
            return True
        printable = sum(1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13))
        # 样本足够长时按可打印占比判定（<30% 判二进制）
        if len(sample) >= 64 and printable < len(sample) * 0.30:
            return True
    return False


def strict_detect_encoding(body: bytes, content_type: str = "") -> "str | None":
    """严格编码探测：charset 头 → chardet(64KB 采样) → utf-8/gbk/gb2312/gb18030/
    big5/shift_jis/iso-8859-1 逐个严格解码，全部失败返回 None（真二进制）。

    注意 iso-8859-1 对任意字节都可"成功"，放在最后且仅在前面全部失败时命中，
    因此返回 iso-8859-1 表示"没有更好的编码"。
    """
    if not body:
        return "utf-8"

    charset = None
    if content_type:
        ct = content_type.lower()
        if 'charset=' in ct:
            charset = ct.split('charset=')[-1].strip().split(';')[0].strip('"').strip("'")

    if charset:
        try:
            body.decode(charset, errors='strict')
            return charset
        except Exception:
            pass

    if CHARDET_AVAILABLE and chardet is not None:
        try:
            detected = chardet.detect(body[:65536])
            if detected and detected.get('encoding'):
                enc = detected['encoding']
                conf = detected.get('confidence', 0)
                if conf > 0.7:
                    try:
                        body.decode(enc, errors='strict')
                        return enc
                    except Exception:
                        pass
        except Exception:
            pass

    for enc in ['utf-8', 'gbk', 'gb2312', 'gb18030', 'big5', 'shift_jis']:
        try:
            body.decode(enc, errors='strict')
            return enc
        except Exception:
            continue
    return None


def detect_text_encoding(body: bytes, content_type: str = "") -> tuple:
    """探测编码并解码。返回 (text, encoding_name)；失败时 utf-8 replace 兜底。"""
    if not body:
        return "", "utf-8"
    enc = strict_detect_encoding(body, content_type)
    if enc is not None:
        try:
            return body.decode(enc, errors='replace'), enc
        except Exception:
            pass

    charset = None
    if content_type:
        ct = content_type.lower()
        if 'charset=' in ct:
            charset = ct.split('charset=')[-1].strip().split(';')[0].strip('"\'')

    return body.decode('utf-8', errors='replace'), "utf-8"


def _split_nl(s: str):
    """按 \n 切行并保留行尾。

    不用 str.splitlines：它会把 \x0b/\x0c/\x1c-\x1e/\x85 等也当行界，
    而 latin-1 全字节体里这些是普通字节，行数统计（按 \n）会错位导致
    重建丢字节。
    """
    parts = s.split('\n')
    lines = [p + '\n' for p in parts[:-1]]
    if parts[-1] != '':
        lines.append(parts[-1])
    return lines


def _line_is_binary(line: bytes) -> bool:
    """单行二进制判定（不含行尾 CRLF）：非可打印字节占比 > 30%"""
    core = line.rstrip(b'\r\n')
    if not core:
        return False
    printable = sum(1 for b in core if 32 <= b <= 126 or b in (9, 10, 13))
    return printable < len(core) * (1 - BINARY_LINE_RATIO)


def fold_binary_lines(body: bytes):
    """把二进制 body 按行折叠为可读结构（行级映射，编辑器归一化免疫）。

    返回 (display_text, segments)：
    - display_text：text 行内容（行内 \r\n 统一显示为 \n，与 QPlainTextEdit
      读回形态一致）+ 连续二进制行折叠为 `<binary N bytes>` 占位行
      （超过 FOLD_DISPLAY_LIMIT 的尾部整体折叠，避免大包撑爆编辑器）；
    - segments：有序分段，重建用。text 段逐行记录 {"disp","raw","eol"}
      （disp=显示内容、raw=原始字节含行尾、eol=行尾字节）；folded 段记录
      {"kind":"folded","raw":bytes,"placeholder":str}。
    """
    segments = []
    display_parts = []
    buf_text = []          # 连续 text 行缓冲 [{"disp","raw","eol"}]
    buf_folded = []        # 连续二进制行缓冲
    total = 0

    def flush_text():
        if buf_text:
            seg = {"kind": "text", "lines": list(buf_text)}
            display_parts.append("\n".join(l["disp"] for l in buf_text) + "\n")
            segments.append(seg)
            buf_text.clear()

    def flush_folded():
        if buf_folded:
            raw = b"".join(buf_folded)
            ph = f"<binary {len(raw)} bytes>\n"
            segments.append({"kind": "folded", "raw": raw, "placeholder": ph})
            display_parts.append(ph)
            buf_folded.clear()

    s = body.decode('latin-1')
    lines = _split_nl(s)
    for ln in lines:
        eol = b""
        core = ln
        if core.endswith("\r\n"):
            eol = b"\r\n"; core = core[:-2]
        elif core.endswith("\n"):
            eol = b"\n"; core = core[:-1]
        elif core.endswith("\r"):
            eol = b"\r"; core = core[:-1]
        raw_line = core.encode('latin-1') + eol
        if total > FOLD_DISPLAY_LIMIT or _line_is_binary(raw_line):
            flush_text()
            buf_folded.append(raw_line)
        else:
            flush_folded()
            buf_text.append({"disp": core,
                             "raw": raw_line, "eol": eol})
        total += len(ln)
    flush_text()
    flush_folded()

    display = "".join(display_parts)
    # 【行数对齐】原始 body 不以 \n 结尾时，display 尾部不该多出 \n
    #（否则 split("\n") 产生尾空行，重建行数错位）
    if not body.endswith(b"\n") and display.endswith("\n"):
        display = display[:-1]
    return display, segments


def rebuild_from_folded(edited_body_text: str, segments: list):
    """按行级折叠分段重建 body 字节。

    规则：
    - folded 段：编辑器中的占位符行必须原样（二进制段不可编辑），用原字节；
    - text 段逐行：编辑内容与加载时显示一致 → 用原始字节（含原行尾，\r\n
      不因编辑器归一化而丢失）；被编辑的行 → 编辑内容 latin-1 编码 + 原行尾。
    行数不匹配 / 占位符被改动 / 出现 >255 字符 → 返回 None（调用方安全兜底）。
    """
    edited_lines = edited_body_text.split("\n")
    # display 恒以行内容+行尾 \n 呈现，split 会产生一个尾空元素——剥掉，
    # 否则行数对齐恒失败；用户在末尾补的空行不影响 HTTP 语义，一并剥除
    if edited_lines and edited_lines[-1] == "":
        edited_lines.pop()
    rebuilt = []
    idx = 0
    for seg in segments:
        if seg["kind"] == "folded":
            ph = seg["placeholder"]
            ph_lines = ph.count("\n")  # 占位符固定一行（以 \n 结尾）
            chunk = edited_lines[idx:idx + ph_lines]
            if len(chunk) != ph_lines or "\n".join(chunk) + "\n" != ph:
                return None
            rebuilt.append(seg["raw"])
            idx += ph_lines
        else:
            for line in seg["lines"]:
                if idx >= len(edited_lines):
                    return None
                edited = edited_lines[idx]
                idx += 1
                if edited == line["disp"]:
                    rebuilt.append(line["raw"])  # 未编辑：原始字节（行尾原样）
                else:
                    try:
                        rebuilt.append(edited.encode('latin-1') + line["eol"])
                    except UnicodeEncodeError:
                        return None
    if idx != len(edited_lines):
        return None
    return b"".join(rebuilt)
