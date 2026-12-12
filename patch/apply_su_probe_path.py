#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Make su stat/access probes visible without granting root.

Unapproved apps cannot stat /data/adb/ksud. Map only the synthetic probe path
for stat/access to world-readable /system/bin/sh; execve still goes through
ksud and the manager's per-app authorization.
"""
import os
import sys

OLD = 'char __user *np = ksu_su_push_path(ksu_su_path, usp);'
NEW = '''/* m6: stat/access visibility only; execution remains ksud-authorized. */
        char __user *np = ksu_su_push_path("/system/bin/sh", usp);'''
MARK = "m6: stat/access visibility only; execution remains ksud-authorized."


def main():
    if len(sys.argv) != 2:
        print("usage: apply_su_probe_path.py <KernelSU dir>", file=sys.stderr)
        return 2
    path = os.path.join(sys.argv[1], "kernel", "hook", "arm64", "syscall_hook.c")
    with open(path, "rb") as f:
        raw = f.read()
    crlf = b"\r\n" in raw
    text = raw.decode("utf-8", "surrogateescape").replace("\r\n", "\n")
    if MARK in text:
        print("[su-probe-path] already")
        return 0
    if text.count(OLD) != 1:
        print(f"[su-probe-path] expected one anchor, found {text.count(OLD)}", file=sys.stderr)
        return 1
    text = text.replace(OLD, NEW, 1)
    if crlf:
        text = text.replace("\n", "\r\n")
    with open(path, "wb") as f:
        f.write(text.encode("utf-8", "surrogateescape"))
    print("[su-probe-path] patched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
