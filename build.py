#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""build.py — 生成发布版 fwx.sh

FWX 采用 Go 单二进制（fwx）+ 独立安装脚本（fwx.sh）。
前端/菜单逻辑全部内嵌在 fwx 二进制内，脚本只负责安装/更新/卸载。
因此发布脚本就是 installer-template.sh 本体，build.py 只做拷贝。
"""

import hashlib
import os
import shutil

ROOT = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(ROOT, "installer-template.sh")
OUT = os.path.join(ROOT, "fwx.sh")


def main():
    shutil.copyfile(TEMPLATE, OUT)
    os.chmod(OUT, 0o755)
    size = os.path.getsize(OUT)
    with open(OUT, "rb") as f:
        sha = hashlib.sha256(f.read()).hexdigest()
    print("已生成 %s (%d bytes, sha256 %s...)" % (OUT, size, sha[:16]))
    print("提示: fwx 二进制请用 scripts/build-release.sh 构建并提交到 dist 分支")


if __name__ == "__main__":
    main()
