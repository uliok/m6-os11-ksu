#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""给 ksu_execwrap_pre 加「每个早退点」的计数器，暴露它到底卡在哪。

execwrap 是零 printk 设计（原子上下文里 printk 会拖死 qcom_wdt），真机上只能
看到「没生效」。改成 module_param 数组后，root 通道里
`cat /sys/module/kernelsu/parameters/ew_diag` 就能读：

    [0] 进入次数          [1] 最后一次 uid
    [2] bail: 参数/cred 为空   [3] bail: uregs 空
    [4] bail: fn 为空          [5] bail: 路径读取失败
    [6] bail: 不是 su          [7] bail: uid==2000
    [8] bail: copy_to_user 失败 [9] 交给原生 sucompat
    [10] 已改写路径            [11] 已 commit_creds

CI 里前面几个补丁（execwrap_read/fix2/direct）会改写同一段代码，所以这里每个
站点都是「能匹配就装，匹配不到就试短锚点，实在没有就跳过并打印」，只把关键
站点（进入/uid/不是 su/uid2000）设为必须。

用法: python3 apply_execwrap_diag.py <KernelSU 源码根目录>
"""
import os
import sys

MARK = "m6: execwrap diagnostics"

DECL_OLD = '#include "../patch_memory.h"'
DECL_NEW = '''#include "../patch_memory.h"

/* m6: execwrap diagnostics */
static int ksu_ew_diag[12] = { 0 };
module_param_array_named(ew_diag, ksu_ew_diag, int, NULL, 0444);'''

# (标签, 主锚点, 主替换, 短锚点/备用, 备用替换, 是否必须)
SITES = [
    ("entry",
     "    if (!ksu_su_check_on || !ksu_su_path || !ksu_su_path[0] || !ksu_cred)\n        return 0;",
     "    ksu_ew_diag[0]++;\n    ksu_ew_diag[1] = (int)current_uid().val;\n"
     "    if (!ksu_su_check_on || !ksu_su_path || !ksu_su_path[0] || !ksu_cred) {\n"
     "        ksu_ew_diag[2]++;\n        return 0;\n    }",
     None, None, True),

    ("uregs",
     "    uregs = (struct pt_regs *)regs->regs[0];\n    if (!uregs)\n        return 0;",
     "    uregs = (struct pt_regs *)regs->regs[0];\n    if (!uregs) {\n"
     "        ksu_ew_diag[3]++;\n        return 0;\n    }",
     None, None, False),

    ("fn_null",
     "    fn = (const char __user **)&uregs->regs[0];\n    if (!*fn)\n        return 0;",
     "    fn = (const char __user **)&uregs->regs[0];\n    if (!*fn) {\n"
     "        ksu_ew_diag[4]++;\n        return 0;\n    }",
     None, None, False),

    ("path_read",
     "                if (copy_from_user_nofault(&path[_i],\n"
     "                                           (const char __user *)usrc + _i, 1))\n"
     "                    return 0;",
     "                if (copy_from_user_nofault(&path[_i],\n"
     "                                           (const char __user *)usrc + _i, 1)) {\n"
     "                    ksu_ew_diag[5]++;\n                    return 0;\n                }",
     None, None, False),

    ("not_su",
     "    if (strcmp(path, \"su\") && strcmp(path, \"/system/bin/su\"))\n        return 0;",
     "    if (strcmp(path, \"su\") && strcmp(path, \"/system/bin/su\")) {\n"
     "        ksu_ew_diag[6]++;\n        return 0;\n    }",
     None, None, True),

    ("uid2000",
     "    if (current_uid().val == 2000) /* m6: relax sucompat gates */\n        return 0;",
     "    if (current_uid().val == 2000) { /* m6: relax sucompat gates */\n"
     "        ksu_ew_diag[7]++;\n        return 0;\n    }",
     None, None, True),

    ("bridge",
     "    if (current_uid().val != 0 && ksu_syscall_table && ksu_syscall_table[__NR_execveat])\n"
     "        return ksu_handle_execve_sucompat(fn, __NR_execve, uregs);",
     "    if (current_uid().val != 0 && ksu_syscall_table && ksu_syscall_table[__NR_execveat]) {\n"
     "        ksu_ew_diag[9]++;\n"
     "        return ksu_handle_execve_sucompat(fn, __NR_execve, uregs);\n    }",
     None, None, False),

    ("copy_to_user",
     "    if (copy_to_user_nofault(sp, ksu_su_path, n))\n        return 0;\n    *fn = sp;",
     "    if (copy_to_user_nofault(sp, ksu_su_path, n)) {\n"
     "        ksu_ew_diag[8]++;\n        return 0;\n    }\n    *fn = sp;\n"
     "    ksu_ew_diag[10]++;",
     "    *fn = sp;",
     "    *fn = sp;\n    ksu_ew_diag[10]++;",
     False),

    ("commit",
     "    commit_creds((struct cred *)get_cred(ksu_cred));\n    return 0;",
     "    commit_creds((struct cred *)get_cred(ksu_cred));\n"
     "    ksu_ew_diag[11]++;\n    return 0;",
     "    commit_creds((struct cred *)get_cred(ksu_cred));",
     "    commit_creds((struct cred *)get_cred(ksu_cred));\n    ksu_ew_diag[11]++;",
     False),
]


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
        print("usage: apply_execwrap_diag.py <KernelSU dir>", file=sys.stderr)
        return 2
    p = os.path.join(sys.argv[1], "kernel", "hook", "arm64", "syscall_hook.c")
    s, crlf = load(p)
    if MARK in s:
        print("[execwrap-diag] already")
        return 0
    if s.count(DECL_OLD) != 1:
        print(f"[execwrap-diag] decl anchor x{s.count(DECL_OLD)}", file=sys.stderr)
        return 1
    s = s.replace(DECL_OLD, DECL_NEW, 1)

    missing = []
    for label, old, new, alt, alt_new, required in SITES:
        if s.count(old) == 1:
            s = s.replace(old, new, 1)
            print(f"[execwrap-diag] {label}: ok")
        elif alt and s.count(alt) == 1:
            s = s.replace(alt, alt_new, 1)
            print(f"[execwrap-diag] {label}: ok (short anchor)")
        else:
            print(f"[execwrap-diag] {label}: SKIP (anchor x{s.count(old)})")
            if required:
                missing.append(label)
    if missing:
        print(f"[execwrap-diag] required sites missing: {missing}", file=sys.stderr)
        return 1
    save(p, s, crlf)
    print("[execwrap-diag] patched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
