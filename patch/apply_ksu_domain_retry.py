#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""给 setup_selinux() 加「策略被重载后重新打 rules」的兜底。

背景（2026-12-12 CLI 实测）：99491 late-load 链里 ksu_repair_selinux() 会用
load_policy 把 init 时 apply_kernelsu_rules() 打进去的 u:r:ksu:s0 换掉。之后
GRANT_ROOT -> escape_with_root_profile() -> setup_selinux() 解析不到 ksu 域
（security_secctx_to_secid 失败），root shell 停在 shell 域，管理器
`libksud.so module list` 读 /data/adb 直接 EACCES（module list failed: code=1）。

修法：首次失败时重打一次 apply_kernelsu_rules() 再试；只做一次，幂等。

用法: python3 apply_ksu_domain_retry.py <KSU 源码根目录>
"""
import io
import os
import sys

MARK = "m6: ksu domain retry"
OLD = '''void setup_selinux(const char *domain, struct cred *cred)
{
    if (transive_to_domain(domain, cred, false)) {
        pr_err("transive domain failed.\\n");
        return;
    }
}'''
NEW = '''void setup_selinux(const char *domain, struct cred *cred)
{
    if (transive_to_domain(domain, cred, false)) {
        /* m6: ksu domain retry. */
        static bool m6_retried;
        pr_err("transive domain failed.\\n");
        if (!m6_retried) {
            m6_retried = true;
            pr_info("m6: re-apply kernelsu rules after policy reload\\n");
            apply_kernelsu_rules();
            if (!transive_to_domain(domain, cred, false)) {
                pr_info("m6: transive domain ok after re-apply\\n");
                return;
            }
        }
        pr_err("transive domain still failed after re-apply.\\n");
        return;
    }
}'''


def main():
    if len(sys.argv) < 2:
        print("usage: apply_ksu_domain_retry.py <KernelSU dir>")
        return 2
    path = os.path.join(sys.argv[1], "kernel", "selinux", "selinux.c")
    s = io.open(path, encoding="utf-8").read()
    if MARK in s:
        print("[m6-domain] already patched")
        return 0
    if OLD not in s:
        print("[m6-domain] anchor not found in", path)
        return 1
    s = s.replace(OLD, NEW, 1)
    io.open(path, "w", encoding="utf-8").write(s)
    print("[m6-domain] setup_selinux patched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
