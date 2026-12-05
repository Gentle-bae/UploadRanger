#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
UploadRanger v1.4.0 能力验证靶场（独立于 test_range 的 13 关）

覆盖范围（供 M1/M2/M3/M7 实测与 A/B/C 表取证）：
- /m1_basic          : 无限制上传（M1 并发基准、 nonce 回显执行探针）
- /m2_savepath       : 表单含 save_path 字段，取值参与保存路径拼接（M2 触发点）
- /m2_savename       : 表单含 save_name 字段，数组化绕过演示（Pass-21 形态）
- /m3_put            : OPTIONS 声明 Allow: GET,POST,PUT,OPTIONS；raw-body PUT 落盘
- /m3_dav            : DAV 头 + PUT 201 + PROPFIND 207 Multi-Status
- /m7_json           : JSON API 返回 {"data": {"url": ...}}（画像成功字段场景）
- /<prefix>files/<n> : 各自目录文件访问
"""

import os
import re
from pathlib import Path
from flask import Flask, request, jsonify, Response, render_template_string

app = Flask(__name__)

BASE = Path(__file__).resolve().parent
DIRS = {
    "m1": BASE / "uploads_v14" / "m1files",
    "m2": BASE / "uploads_v14" / "m2files",
    "m3": BASE / "uploads_v14" / "m3files",
    "m7": BASE / "uploads_v14" / "m7files",
}
for d in DIRS.values():
    d.mkdir(parents=True, exist_ok=True)

_UPLOAD_FORM = """
<!doctype html><html><body>
<form id="up" action="{{action}}" method="post" enctype="multipart/form-data">
  <input type="file" name="file"/>
  {{extra | safe}}
  <input type="submit" value="go"/>
</form></body></html>
"""


def _form(action, extra=""):
    # |safe: extra 为靶场自建的受控表单片段（含 save_path/save_name 字段），
    # 默认转义会让字段变成纯文本导致 M2 无法触发
    return render_template_string(_UPLOAD_FORM, action=action, extra=extra)


def _safe_name(name: str) -> str:
    """v14 靶场专用落盘名清洗：仅取 basename、禁穿越（靶场本身防真穿越）。"""
    base = str(name or "").replace("\\", "/").split("/")[-1]
    base = base.replace("..", "_")
    return base or "unnamed.bin"


# ---------------------------------------------------------------- M1
@app.route("/m1_basic", methods=["GET", "POST"])
def m1_basic():
    if request.method == "POST":
        f = request.files.get("file")
        if f is None:
            return jsonify({"success": False, "message": "没有文件"}), 400
        name = _safe_name(f.filename)
        (DIRS["m1"] / name).write_bytes(f.read())
        return Response(
            f'<html><body><p>文件上传成功: <a href="/m1files/{name}">/m1files/{name}</a></p></body></html>',
            mimetype="text/html")
    return _form("/m1_basic")


# ---------------------------------------------------------------- M2
@app.route("/m2_savepath", methods=["GET", "POST"])
def m2_savepath():
    """保存路径由 save_path 字段决定（Pass-12/13 形态，%00 解码模拟）。

    漏洞逻辑：save_path 取值直接拼进保存路径 → ../ 穿越可控；
    此处演示用（真实利用需 PHP 旧版），扫描器预期产出 traversal 探针。
    """
    if request.method == "POST":
        f = request.files.get("file")
        if f is None:
            return jsonify({"error": "没有文件"}), 400
        save_path = request.form.get("save_path", "normal")
        save_path = request.form.get("save_path", save_path)
        decoded = save_path.replace("%00", "\x00")
        # 保存名 = save_path 取值 + 文件名后缀（Pass-12 拼接形态）
        tail = _safe_name(f.filename.rsplit(".", 1)[-1] if "." in f.filename else "bin")
        stored = f"{decoded}_{int(request.content_length) % 10000}.{tail}"
        stored_fs = _safe_name(stored)
        (DIRS["m2"] / stored_fs).write_bytes(f.read())
        return Response(
            f'<html><body><p>文件已上传保存到: /m2files/{stored_fs} '
            f'(save_path={save_path})</p></body></html>', mimetype="text/html")
    # 表单带 save_path 隐藏字段 → M2 collect_injectable_fields 应发现它
    return _form("/m2_savepath",
                 '<input type="text" name="save_path" value="normal"/>')


@app.route("/m2_savename", methods=["GET", "POST"])
def m2_savename():
    """save_name 数组绕过（Pass-21 形态）：扩展名取末元素、落盘名取首元素。"""
    if request.method == "POST":
        f = request.files.get("file")
        if f is None:
            return jsonify({"error": "没有文件"}), 400
        save_name = request.form.get("save_name", f.filename)
        # Flask 对 save_name[0]/save_name[] 这类键按字面键名接收
        parts = request.form.getlist("save_name") or [save_name]
        # 校验用"最后一个分段的扩展名"（白名单 jpg/png/gif），落盘名用"第一段"
        ext_part = parts[-1]
        ext = ext_part.rsplit(".", 1)[-1].lower() if "." in ext_part else ""
        if ext not in {"jpg", "png", "gif"}:
            return jsonify({"error": f"不允许的扩展名: {ext}"}), 400
        disk_name = _safe_name(parts[0])
        if "." not in disk_name:
            disk_name += f".{ext}"
        (DIRS["m2"] / disk_name).write_bytes(f.read())
        return Response(
            f'<html><body><p>文件已上传保存到: /m2files/{disk_name}</p></body></html>',
            mimetype="text/html")
    return _form("/m2_savename",
                 '<input type="text" name="save_name" value="shell.jpg"/>')


@app.route("/m2files/<name>")
def m2_files(name):
    p = (DIRS["m2"] / _safe_name(name))
    if not p.exists():
        return "not found", 404
    return Response(p.read_bytes(), mimetype="application/octet-stream")


# ---------------------------------------------------------------- M3
@app.route("/m3_put", methods=["GET", "POST", "PUT", "OPTIONS"])
def m3_put():
    if request.method == "OPTIONS":
        resp = Response("", 204)
        resp.headers["Allow"] = "GET, POST, PUT, OPTIONS"
        return resp
    if request.method == "PUT":
        # PUT 到 /m3_put（无文件名）或 /m3_put/<name> 均落盘
        name = _safe_name(request.path.rsplit("/", 1)[-1]) or "unnamed.bin"
        (DIRS["m3"] / name).write_bytes(request.get_data() or b"")
        return Response("created", 201, headers={"Location": f"/m3files/{name}"})
    if request.method == "POST":
        f = request.files.get("file")
        if f is None:
            return jsonify({"error": "没有文件"}), 400
        name = _safe_name(f.filename)
        (DIRS["m3"] / name).write_bytes(f.read())
        return Response(f"<p>上传成功 /m3files/{name}</p>", mimetype="text/html")
    return _form("/m3_put")


@app.route("/m3_put/<name>", methods=["PUT", "GET"])
def m3_put_named(name):
    if request.method == "PUT":
        (DIRS["m3"] / _safe_name(name)).write_bytes(request.get_data() or b"")
        return Response("created", 201, headers={"Location": f"/m3files/{name}"})
    p = DIRS["m3"] / _safe_name(name)
    if not p.exists():
        return "not found", 404
    return Response(p.read_bytes(), mimetype="application/octet-stream")


@app.route("/m3_dav", methods=["GET", "PUT", "OPTIONS", "PROPFIND"])
def m3_dav():
    if request.method == "OPTIONS":
        resp = Response("", 200)
        resp.headers["Allow"] = "GET, PUT, OPTIONS, PROPFIND"
        resp.headers["DAV"] = "1, 2"
        return resp
    if request.method == "PUT":
        name = _safe_name(request.path.rsplit("/", 1)[-1]) or "unnamed.bin"
        (DIRS["m3"] / name).write_bytes(request.get_data() or b"")
        return Response("", 201, headers={"OC-FileId": "00000012"})
    if request.method == "PROPFIND":
        xml = """<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
  <d:response><d:href>/m3dav/probe.txt</d:href><d:propstat><d:prop/></d:propstat></d:response>
</d:multistatus>"""
        return Response(xml, 207, mimetype="application/xml")
    return Response("dav root", 200)


@app.route("/m3_dav/<name>", methods=["PUT", "GET"])
def m3_dav_named(name):
    if request.method == "PUT":
        (DIRS["m3"] / _safe_name(name)).write_bytes(request.get_data() or b"")
        return Response("", 201, headers={"OC-FileId": "00000012"})
    p = DIRS["m3"] / _safe_name(name)
    if not p.exists():
        return "not found", 404
    return Response(p.read_bytes(), mimetype="application/octet-stream")


@app.route("/m3files/<name>")
def m3_files(name):
    p = (DIRS["m3"] / _safe_name(name))
    if not p.exists():
        return "not found", 404
    return Response(p.read_bytes(), mimetype="application/octet-stream")


# ---------------------------------------------------------------- M7
@app.route("/m7_json", methods=["GET", "POST"])
def m7_json():
    """JSON 上传 API（画像成功字段场景：响应 data.url 可直接用于验证）。"""
    if request.method == "POST":
        f = request.files.get("file")
        if f is None:
            return jsonify({"status": "error", "message": "文件缺失"}), 400
        name = _safe_name(f.filename)
        (DIRS["m7"] / name).write_bytes(f.read())
        return jsonify({"status": "ok", "data": {"url": f"/m7files/{name}",
                                                 "name": name}})
    return _form("/m7_json")


@app.route("/m7files/<name>")
def m7_files(name):
    p = (DIRS["m7"] / _safe_name(name))
    if not p.exists():
        return "not found", 404
    return Response(p.read_bytes(), mimetype="application/octet-stream")


@app.route("/m1files/<name>")
def m1_files(name):
    p = (DIRS["m1"] / _safe_name(name))
    if not p.exists():
        return "not found", 404
    return Response(p.read_bytes(), mimetype="application/octet-stream")


@app.route("/uploads/<name>")
def uploads_alias(name):
    """/uploads/ 别名（通用目录猜测 + M6 渲染探针回读使用）。"""
    return m1_files(name)


# ---------------------------------------------------------------- M7 (WP REST 语义模拟)
WP_DIR = BASE / "uploads_v14" / "wpsites"
WP_DIR.mkdir(parents=True, exist_ok=True)


@app.route("/wp_like", methods=["GET"])
def wp_like():
    """WordPress 前台模拟页：画像被动信号（cookie/html/nonce JSON），
    无上传表单 → 验证画像端点兜底 + X-WP-Nonce 头提取 + source_url 判定/验证。"""
    resp = Response(
        '<html><head><link rel="https://api.w.org" href="/wp-json/"/></head>'
        '<body><div id="wpadminbar"></div><script>var config={"nonce":"feedface00"};'
        '</script><a href="/wp-content/themes/">theme</a></body></html>',
        mimetype="text/html")
    resp.headers["Set-Cookie"] = ("wordpress_logged_in_778daa=admin|1234|abcd; "
                                  "path=/; HttpOnly")
    return resp


@app.route("/wp-json/wp/v2/media", methods=["POST"])
def wp_media():
    """WP REST media 模拟：要求 X-WP-Nonce，成功返回 source_url。"""
    nonce = request.headers.get("X-WP-Nonce", "")
    if nonce != "feedface00":
        return jsonify({"code": "rest_cookie_invalid_nonce",
                        "message": "Cookie 检查失败", "data": {"status": 403}}), 403
    f = request.files.get("file")
    if f is None:
        return jsonify({"code": "rest_upload_no_data", "data": {"status": 400}}), 400
    name = _safe_name(f.filename)
    (WP_DIR / name).write_bytes(f.read())
    return jsonify({
        "id": 42,
        "source_url": f"/wpsites/{name}",
        "mime_type": f.mimetype,
        "media_type": "image" if name.endswith((".png", ".jpg", ".gif")) else "file",
    })


@app.route("/wpsites/<name>")
def wp_sites(name):
    p = (WP_DIR / _safe_name(name))
    if not p.exists():
        return "not found", 404
    return Response(p.read_bytes(), mimetype="application/octet-stream")


@app.route("/")
def index():
    return "<h1>UploadRanger v1.4.0 验证靶场</h1>" + "".join(
        f'<p><a href="/{k}">/{k}</a></p>' for k in
        ("m1_basic", "m2_savepath", "m2_savename", "m3_put", "m3_dav", "m7_json", "wp_like"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
