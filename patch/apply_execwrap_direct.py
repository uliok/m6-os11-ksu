#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""execwrap 只改路径，不再 commit ksu_cred；顺带打印 ksu_cred 的 caps。

2026-12-12 真机（finasu202rp，已含 caps 补丁）：
  `su -c 'grep CapEff /proc/self/status'` → CapEff=0，/storage 被 DAC 拒；
  而同机 `ksud debug su` 的 shell → CapEff=1ffffffffff，/storage 正常。
说明 execwrap 里 commit 的那份 ksu_cred 不是一套完整 creds（prepare_creds()
拷贝自装载进程：uid 0 但 caps 0、groups 也是别人的）。

正确语义（上游 KernelSU）：su 落点就是 ksud，由 ksud 自己走
GRANT_ROOT → escape_with_root_profile，uid/gid/caps/域/groups 全部正确。
所以这里去掉 commit（保留 seccomp 处理和路径改写），并在 setup_ksu_cred()
里打一行诊断，方便下一轮确认 ksu_cred 的实际 caps。

用法: python3 apply_execwrap_direct.py <KernelSU 源码根目录>
"""
import os
import sys

MARK = "m6: execwrap no commit"
OLD = '''    ksu_su_saved_cred = get_cred(current->real_cred);
    ksu_su_saved_pid = current->pid;
    commit_creds((struct cred *)get_cred(ksu_cred));'''
NEW = '''    /* m6: execwrap no commit. 落点若是 ksud，由它自己 GRANT_ROOT 提权
     * （caps/groups/域都正确）；这里 commit ksu_cred 只会得到 uid0+caps0。 */'''

DBG_MARK = "m6: ksu_cred caps dbg"
DBG_OLD = '''        c->cap_bset = CAP_FULL_SET;
    }'''
DBG_NEW = '''        c->cap_bset = CAP_FULL_SET;
        pr_info("m6: ksu_cred caps dbg eff=%llx bset=%llx uid=%d\\n",
                (unsigned long long)c->cap_effective.cap[0],
                (unsigned long long)c->cap_bset.cap[0],
                c->uid.val);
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
        print("usage: apply_execwrap_direct.py <KernelSU dir>")
        return 2
    root = sys.argv[1]
    hook = os.path.join(root, "kernel", "hook", "arm64", "syscall_hook.c")
    s, crlf = load(hook)
    if MARK not in s:
        if OLD not in s:
            print("[execwrap-direct] commit anchor not found")
            return 1
        s = s.replace(OLD, NEW, 1)
        save(hook, s, crlf)
        print("[execwrap-direct] commit removed")
    else:
        print("[execwrap-direct] already")

    sel = os.path.join(root, "kernel", "selinux", "selinux.c")
    s2, crlf2 = load(sel)
    if DBG_MARK not in s2:
        if DBG_OLD not in s2:
            print("[execwrap-direct] caps dbg anchor not found")
            return 1
        s2 = s2.replace(DBG_OLD, DBG_NEW, 1)
        save(sel, s2, crlf2)
        print("[execwrap-direct] caps dbg added")
    else:
        print("[execwrap-direct] dbg already")
    return 0


if __name__ == "__main__":
    sys.exit(main())
