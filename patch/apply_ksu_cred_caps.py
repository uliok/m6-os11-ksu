#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""给 ksu_cred 补满 capabilities。

2026-12-12 真机：execwrap 的 `commit_creds(ksu_cred)` 之后
`CapEff: 0000000000000000` —— uid 0 但没有 caps，于是
`cd /storage/emulated/0` / `ls -ld /storage/emulated/0` 被 DAC 拒
（目录是 media_rw:media_rw 0770，root 靠 CAP_DAC_OVERRIDE 才能进）。
根因：ksu_cred 来自 `prepare_creds()`，拷贝的是当时装载进程的 creds，
99491 链里那个进程的 caps 可能已经被打空。

这里在 setup_ksu_cred() 里补满四个 cap 集（CAP_FULL_SET 的写法在
syscall_hook.c:730 已经验证过能编）。

用法: python3 apply_ksu_cred_caps.py <KernelSU 源码根目录>
"""
import os
import sys

MARK = "m6: ksu_cred full caps"
OLD = '''void setup_ksu_cred(void)
{
    if (transive_to_domain(KERNEL_SU_CONTEXT, ksu_cred, false)) {
        pr_err("setup ksu cred failed.\\n");
    }
}'''
NEW = '''void setup_ksu_cred(void)
{
    /* m6: ksu_cred full caps. prepare_creds() 拷贝的是装载进程的 creds，
     * 99491 链里那个进程可能没有 caps，导致 root 进程进不了 /storage。 */
    if (ksu_cred) {
        struct cred *c = (struct cred *)ksu_cred;

        c->cap_inheritable = CAP_FULL_SET;
        c->cap_permitted = CAP_FULL_SET;
        c->cap_effective = CAP_FULL_SET;
        c->cap_bset = CAP_FULL_SET;
    }
    if (transive_to_domain(KERNEL_SU_CONTEXT, ksu_cred, false)) {
        pr_err("setup ksu cred failed.\\n");
    }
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
        print("usage: apply_ksu_cred_caps.py <KernelSU dir>")
        return 2
    p = os.path.join(sys.argv[1], "kernel", "selinux", "selinux.c")
    s, crlf = load(p)
    if MARK in s:
        print("[ksu-cred-caps] already")
        return 0
    if OLD not in s:
        print("[ksu-cred-caps] anchor not found")
        return 1
    if "linux/capability.h" not in s:
        s = s.replace('#include "linux/cred.h"',
                      '#include "linux/cred.h"\n#include <linux/capability.h>', 1)
    s = s.replace(OLD, NEW, 1)
    save(p, s, crlf)
    print("[ksu-cred-caps] patched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
