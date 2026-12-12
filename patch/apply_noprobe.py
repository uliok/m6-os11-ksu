#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""去探针：su-check 的 stat/access kprobe 不注册（stat 返回真实 ENOENT）。

原理：带探针的版本会对 allowlist uid（+管理器）伪造 /system/bin/su 存在，
让依赖「先 stat su 再 exec」的 App（libsu/aShell 等）愿意发起 su；
execwrap 再把 execve("/system/bin/su") 改写到 su_path。
去掉探针后 stat 说没有 su，App 可能直接判「无 root」而不 exec。

用法: python3 apply_noprobe.py <KernelSU 源码根目录>
"""
import os
import sys

MARK = "su-check probes removed"
OLD = "            _rc = register_kprobe(&ksu_su_check_kps[_i]);"
NEW = ("            _rc = 0; /* " + MARK +
       ": stat/access returns real ENOENT */")


def load(path):
    with open(path, "rb") as f:
        raw = f.read()
    crlf = b"\r\n" in raw
    return raw.decode("utf-8", "surrogateescape").replace("\r\n", "\n"), crlf


def save(path, text, crlf):
    if crlf:
        text = text.replace("\n", "\r\n")
    with open(path, "wb") as f:
        f.write(text.encode("utf-8", "surrogateescape"))


def main():
    if len(sys.argv) < 2:
        print("usage: apply_noprobe.py <KernelSU dir>")
        return 2
    p = os.path.join(sys.argv[1], "kernel", "hook", "arm64", "syscall_hook.c")
    s, crlf = load(p)
    if MARK in s:
        print("[noprobe] already")
        return 0
    if OLD not in s:
        print("[noprobe] anchor not found")
        return 1
    s = s.replace(OLD, NEW, 1)
    save(p, s, crlf)
    print("[noprobe] su-check probes disabled")
    return 0


if __name__ == "__main__":
    sys.exit(main())
