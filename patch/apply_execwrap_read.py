#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""修 execwrap 读文件名：bulk copy_from_user 越过页尾会 -EFAULT → 静默放弃改写。

2026-12-12 真机结论（run 后 dmesg）：
- `execwrap kprobe=0 kretprobe=0 path=/data/adb/ksu/bin/su` —— 注册成功；
- `ksu-dbg ENTRY: path=/system/bin/sh` —— __arm64_sys_execve 的 kprobe 确实在触发；
- 但 `/system/bin/su` 没被改写（RC=127），目标 `su` 存在、uid=0、su_check=1。

差异在 `copy_from_user_nofault(path, usrc, sizeof(path)-1)`：固定读 39 字节，
文件名字符串常常只有十几个字节，尾部越过所在页末 → -EFAULT → `return 0` 静默退场。
改成「先 bulk，失败再逐字节」：bulk 成功保持快路径，失败时逐字节读到 NUL 为止
（单字节 copy 不会被相邻页拖累）。

用法: python3 apply_execwrap_read.py <KernelSU 源码根目录>
"""
import os
import sys

MARK = "m6: execwrap bytewise read"
OLD = '''    {
        const void __user *usrc =
            (const void __user *)((unsigned long)*fn & ~0xFF00000000000000UL);
        memset(path, 0, sizeof(path));
        if (copy_from_user_nofault(path, usrc, sizeof(path) - 1))
            return 0;
        path[sizeof(path) - 1] = 0;
    }'''
NEW = '''    {
        const void __user *usrc =
            (const void __user *)((unsigned long)*fn & ~0xFF00000000000000UL);
        memset(path, 0, sizeof(path));
        /* m6: execwrap bytewise read. 文件名尾部跨页时 bulk copy 会 -EFAULT，
         * 逐字节再读一遍（单字节不会连带相邻页）。 */
        if (copy_from_user_nofault(path, usrc, sizeof(path) - 1)) {
            int _i;
            memset(path, 0, sizeof(path));
            for (_i = 0; _i < (int)sizeof(path) - 1; _i++) {
                if (copy_from_user_nofault(&path[_i],
                                           (const char __user *)usrc + _i, 1))
                    return 0;
                if (!path[_i])
                    break;
            }
        }
        path[sizeof(path) - 1] = 0;
    }'''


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
        print("usage: apply_execwrap_read.py <KernelSU dir>")
        return 2
    p = os.path.join(sys.argv[1], "kernel", "hook", "arm64", "syscall_hook.c")
    s, crlf = load(p)
    if MARK in s:
        print("[execwrap-read] already")
        return 0
    if OLD not in s:
        print("[execwrap-read] anchor not found")
        return 1
    s = s.replace(OLD, NEW, 1)
    save(p, s, crlf)
    print("[execwrap-read] patched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
