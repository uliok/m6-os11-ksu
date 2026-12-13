#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""让「已授权 App」的 su 真正落地：恢复 commit_creds + 恢复 allowlist 门。

背景（2026-12-13）：
- `apply_execwrap_direct.py` 去掉了 execwrap 的 commit_creds（当时 ksu_cred 是
  uid0+caps0 的半成品，直接 commit 会得到残废 root）。之后 `m6: ksu_cred 补满 caps`
  已经把 ksu_cred 修成 uid0 + 全 caps + ksu 域（dmesg 里 `eff=ffffffff bset=ffffffff`），
  所以现在 commit 是安全的。
- 去掉 commit 后，`su` 被改写成 `/data/adb/ksud` 却是以 App 自己的 uid 去 exec，
  而 `/data/adb` 是 0700 root —— 结果就是 EACCES(13)，App 永远拿不到 root。
- 用 `chmod 711 /data/adb` 能绕过，但那是**可被 root 检测发现的异常权限**，不可接受。

所以改成：execwrap 恢复 commit（进程以 uid0+全caps+ksu 域去 exec ksud），
同时把门收回 allowlist —— 只有管理器里授权过的 App 才走这条路，未授权 App 依旧
拿不到 root。逐应用授权语义不变，也不动 /data/adb 权限。

用法: python3 apply_execwrap_commit_allowlist.py <KernelSU 源码根目录>
"""
import os
import sys

MARK = "m6: execwrap commit for allowlisted"

GATE_OLD = '''    /* m6: relax sucompat gates. 不 commit 了，改写不再等于提权；
     * 是否授权由 ksud/管理器决定。这里只拦 adb shell。 */
    if (current_uid().val == 2000) { /* m6: relax sucompat gates */
        ksu_ew_diag[7]++;
        return 0;
    }'''
GATE_NEW = '''    /* m6: execwrap commit for allowlisted. 可见性已经单独放开（stat/access 走
     * 公共路径），这里必须收回成 allowlist：只有管理器授权过的 App 才允许把 su
     * 改写成 ksud 并以 root 身份 exec。 */
    if (current_uid().val != 0 && !__ksu_is_allow_uid_for_current(current_uid().val)) {
        ksu_ew_diag[7]++;
        return 0;
    }'''

COMMIT_OLD = '''    /* m6: execwrap no commit. 落点若是 ksud，由它自己 GRANT_ROOT 提权
     * （caps/groups/域都正确）；这里 commit ksu_cred 只会得到 uid0+caps0。 */'''
COMMIT_NEW = '''    /* m6: execwrap commit for allowlisted. ksu_cred 已被 `补满 caps` 修成
     * uid0 + 全 caps + ksu 域，commit 之后 App 才能以 root 身份 exec
     * /data/adb/ksud（否则 /data/adb 的 0700 会直接 EACCES）。
     * exec 失败时由 kretprobe 还原，不会把进程留在 root。 */
    ksu_su_saved_cred = get_cred(current->real_cred);
    ksu_su_saved_pid = current->pid;
    commit_creds((struct cred *)get_cred(ksu_cred));'''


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
    if len(sys.argv) != 2:
        print("usage: apply_execwrap_commit_allowlist.py <KernelSU dir>", file=sys.stderr)
        return 2
    p = os.path.join(sys.argv[1], "kernel", "hook", "arm64", "syscall_hook.c")
    s, crlf = load(p)
    if MARK in s:
        print("[execwrap-commit] already")
        return 0
    if s.count(GATE_OLD) != 1:
        print(f"[execwrap-commit] gate anchor x{s.count(GATE_OLD)}", file=sys.stderr)
        return 1
    if s.count(COMMIT_OLD) != 1:
        print(f"[execwrap-commit] commit anchor x{s.count(COMMIT_OLD)}", file=sys.stderr)
        return 1
    s = s.replace(GATE_OLD, GATE_NEW, 1)
    s = s.replace(COMMIT_OLD, COMMIT_NEW, 1)
    save(p, s, crlf)
    print("[execwrap-commit] patched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
