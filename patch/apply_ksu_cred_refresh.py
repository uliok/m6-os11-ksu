#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""策略重载后同时刷新 ksu_cred 的 SID。

2026-12-12 真机计数器结论（finasu202z）：
  m6_dbg_e=263 r=260 m=13 w=13 —— 匹配、改写、赋值都成功；
  但 execve 落点仍 EACCES（busybox sh 下 RC=126，mksh 下不匹配）。
原因：ksu_repair_selinux 的 load_policy 让整个 sidtab 换代，ksu_cred 里
存的 SID 是旧策略的编号 → commit_creds(ksu_cred) 后进程落在错误/无效域，
exec /system/bin/sh 被拒。`setup_ksu_cred()` 在 init 时跑过一次，
但那次是在 load_policy 之前。

这里在「重打 rules」之后补一次 `cache_sid(); setup_ksu_cred();`，
把 ksu_cred 的 SID 重新算到新策略上。

用法: python3 apply_ksu_cred_refresh.py <KernelSU 源码根目录>
"""
import os
import sys

MARK = "m6: refresh ksu_cred sid"
OLD = '''            apply_kernelsu_rules();
            if (!transive_to_domain(domain, cred, false)) {'''
NEW = '''            apply_kernelsu_rules();
            /* m6: refresh ksu_cred sid. load_policy 换代后旧 SID 失效，
             * ksu_cred 必须跟着重算，否则 execwrap 的 commit_creds 会把进程
             * 丢进错误的域（exec 落点 EACCES）。 */
            cache_sid();
            setup_ksu_cred();
            if (!transive_to_domain(domain, cred, false)) {'''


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
        print("usage: apply_ksu_cred_refresh.py <KernelSU dir>")
        return 2
    p = os.path.join(sys.argv[1], "kernel", "selinux", "selinux.c")
    s, crlf = load(p)
    if MARK in s:
        print("[ksu-cred-refresh] already")
        return 0
    if OLD not in s:
        print("[ksu-cred-refresh] anchor not found")
        return 1
    s = s.replace(OLD, NEW, 1)
    save(p, s, crlf)
    print("[ksu-cred-refresh] patched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
