#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""execwrap 二修：清 sp 的 MTE tag + 打诊断计数器。

2026-12-12 真机：finasu202y（读名已逐字节）执行 /system/bin/su 仍 RC=127，
说明改写这一步没落地。两个嫌疑：
  a) v6 的落点写入 `sp = (char __user *)uregs->sp - n` 没清 MTE 高字节 tag，
     raw_copy_to_user 在 access_ok 就被拒（10-23 已证实 App 指针带 tag）；
  b) handler 在某个门提前 return。
本脚本：清 tag 再写；并加 5 个只读计数器（m6_dbg_e/r/m/w/u），
下一轮直接 `cat /sys/module/kernelsu/parameters/m6_dbg_*` 就知道卡在哪一门。

用法: python3 apply_execwrap_fix2.py <KernelSU 源码根目录>
"""
import os
import sys

MARK = "m6: execwrap tag mask"
COUNTERS = '''static int m6_dbg_e, m6_dbg_r, m6_dbg_m, m6_dbg_w, m6_dbg_u;
module_param_named(m6_dbg_e, m6_dbg_e, int, 0444);
module_param_named(m6_dbg_r, m6_dbg_r, int, 0444);
module_param_named(m6_dbg_m, m6_dbg_m, int, 0444);
module_param_named(m6_dbg_w, m6_dbg_w, int, 0444);
module_param_named(m6_dbg_u, m6_dbg_u, int, 0444);

'''

P1_OLD = '''static int ksu_execwrap_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct pt_regs *uregs;'''
P1_NEW = COUNTERS + '''static int ksu_execwrap_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct pt_regs *uregs;
    m6_dbg_e++;
    m6_dbg_u = (int)current_uid().val;'''

P2_OLD = '''        path[sizeof(path) - 1] = 0;
    }'''
P2_NEW = '''        path[sizeof(path) - 1] = 0;
    }
    m6_dbg_r++;'''

P3_OLD = '''    if (current_uid().val != 0 && !__ksu_is_allow_uid_for_current(current_uid().val))
        return 0;

    n = strlen(ksu_su_path) + 1;
    sp = (char __user *)uregs->sp - n;'''
P3_NEW = '''    if (current_uid().val != 0 && !__ksu_is_allow_uid_for_current(current_uid().val))
        return 0;
    m6_dbg_m++;

    n = strlen(ksu_su_path) + 1;
    /* m6: execwrap tag mask. 用户 sp 可能带 MTE 高字节 tag，access_ok 会拒；
     * 先清 tag（顺带 16 对齐）再写。 */
    sp = (char __user *)(((unsigned long)uregs->sp - n) & ~0xFF00000000000000UL);'''

P4_OLD = '''    *fn = sp;
'''
P4_NEW = '''    *fn = sp;
    m6_dbg_w++;
'''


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
        print("usage: apply_execwrap_fix2.py <KernelSU dir>")
        return 2
    p = os.path.join(sys.argv[1], "kernel", "hook", "arm64", "syscall_hook.c")
    s, crlf = load(p)
    if MARK in s:
        print("[execwrap-fix2] already")
        return 0
    for old, new in ((P1_OLD, P1_NEW), (P2_OLD, P2_NEW), (P3_OLD, P3_NEW), (P4_OLD, P4_NEW)):
        if old not in s:
            print("[execwrap-fix2] anchor not found:", old.splitlines()[0][:60])
            return 1
    s = s.replace(P1_OLD, P1_NEW, 1)
    s = s.replace(P2_OLD, P2_NEW, 1)
    s = s.replace(P3_OLD, P3_NEW, 1)
    s = s.replace(P4_OLD, P4_NEW, 1)
    save(p, s, crlf)
    print("[execwrap-fix2] patched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
