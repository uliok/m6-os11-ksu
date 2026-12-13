#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""放开 sucompat 的两道 allowlist 门，让未授权 App 也能"看见并请求" su。

2026-12-12 真机：应用报"识别不到 root"。原因：
- execwrap 在改写前就 `!__ksu_is_allow_uid_for_current()` → return 0，
  未授权 App 的 execve("su") 保持 /system/bin/su → ENOENT；
- su-check 探针也在伪造前做同样的 allowlist 判断 → stat 也是 ENOENT。
于是 App 认为手机没 root，连 ksud/管理器授权弹窗都触发不到（死锁）。

不 commit 的版本里，改写本身不再等于提权（由 ksud 走 GRANT_ROOT 决定），
所以这两道门应该收窄为「只拦 shell(2000)」，其余交给 ksud/管理器。

用法: python3 apply_relax_gates.py <KernelSU 源码根目录>
"""
import os
import sys

MARK = "m6: relax sucompat gates"

EXEC_OLD = '''    if (strcmp(path, "su") && strcmp(path, "/system/bin/su"))
        return 0;
    if (current_uid().val != 0 && !__ksu_is_allow_uid_for_current(current_uid().val))
        return 0;'''
EXEC_NEW = '''    if (strcmp(path, "su") && strcmp(path, "/system/bin/su"))
        return 0;
    /* m6: relax sucompat gates. 不 commit 了，改写不再等于提权；
     * 是否授权由 ksud/管理器决定。这里只拦 adb shell。 */
    if (current_uid().val == 2000)
        return 0;'''

CHECK_OLD = '''    mgr = (u == 0) || ((ksu_su_mgr_appid > 0) && ((u % 100000) == (uid_t)ksu_su_mgr_appid));
    if (!mgr && !__ksu_is_allow_uid_for_current(u))
        return 0;'''
# 2026-12-13：这道门**不能**放开。放开等于让任何 App（包括检测工具）都能 stat 到
# /system/bin/su，而且拿到的是伪造 inode —— 隐藏性直接崩掉。正确语义：
# 未授权 App 走原路径 → ENOENT（跟没 root 一样）；只有 allowlist 里的 App 才看得见。
CHECK_NEW = '''    mgr = (u == 0) || ((ksu_su_mgr_appid > 0) && ((u % 100000) == (uid_t)ksu_su_mgr_appid));
    /* m6: keep the allowlist gate — unauthorized apps must not see su at all. */
    if (!mgr && !__ksu_is_allow_uid_for_current(u))
        return 0;'''

CHECK_PATH_OLD = 'char __user *np = ksu_su_push_path(ksu_su_path, usp);'
CHECK_PATH_MARK = "m6: stat/access visibility only; execution remains ksud-authorized."
CHECK_PATH_NEW = '''/* m6: stat/access visibility only; execution remains ksud-authorized. */
        char __user *np = ksu_su_push_path("/system/bin/sh", usp);'''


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
        print("usage: apply_relax_gates.py <KernelSU dir>")
        return 2
    p = os.path.join(sys.argv[1], "kernel", "hook", "arm64", "syscall_hook.c")
    s, crlf = load(p)
    if MARK in s:
        if CHECK_PATH_MARK not in s:
            if s.count(CHECK_PATH_OLD) != 1:
                print("[relax-gates] stat/access path anchor not found uniquely")
                return 1
            s = s.replace(CHECK_PATH_OLD, CHECK_PATH_NEW, 1)
            save(p, s, crlf)
            print("[relax-gates] stat/access probe uses public sh path")
        else:
            print("[relax-gates] already")
        return 0
    if EXEC_OLD not in s:
        print("[relax-gates] exec gate anchor not found")
        return 1
    s = s.replace(EXEC_OLD, EXEC_NEW, 1)
    if CHECK_OLD not in s:
        print("[relax-gates] check gate anchor not found")
        return 1
    s = s.replace(CHECK_OLD, CHECK_NEW, 1)
    s = s.replace("if (current_uid().val == 2000)", "if (current_uid().val == 2000) /* m6: relax sucompat gates */", 1)
    save(p, s, crlf)
    print("[relax-gates] patched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
