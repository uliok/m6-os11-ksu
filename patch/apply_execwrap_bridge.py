#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 execwrap 对「非 0 uid」的 su 处理桥接到原生 sucompat。

背景（2026-12-13 真机）：
- 这台内核装不上 syscall 表分发器（`sys_call_table` 只读，写入静默失败），
  所以 `ksu_hook_execve()` → `ksu_handle_execve_sucompat()` 这条原生通路**从来没跑过**：
  `/sys/module/kernelsu/parameters/su_diag` 恒为 `0,0,0,0,0,0`。
- 唯一活着的 exec 通路是自定义 `ksu_execwrap_pre`（kprobe `__arm64_sys_execve`），
  它自己改写路径 + `commit_creds(ksu_cred)`；uid 0 能用，非 0 uid 的 App 走到这里会
  `EACCES`（拿不到 root）。
- 原生 sucompat 的实现是「用 ksu_cred 打开 ksud 拿 O_PATH fd → 把 regs 改写成
  execveat(fd, "", argv, envp, AT_EMPTY_PATH) → escape_with_root_profile() → 执行」，
  授权判断在它内部的 allowlist 门里，正是我们要的语义。

做法：在 execwrap 判断出路径是 su 之后，**非 0 uid 直接调用原生 handler**，
uid 0 保持原来的 commit_creds 路径不动（原生 handler 对 uid 0 的 allowlist 判定不成立）。

用法: python3 apply_execwrap_bridge.py <KernelSU 源码根目录>
"""
import os
import sys

MARK = "m6: execwrap bridge to native sucompat"

INC_OLD = '#include "../patch_memory.h"'
INC_NEW = '''#include "../patch_memory.h"
#include "feature/sucompat.h"  /* m6: execwrap bridge to native sucompat */'''

BODY_OLD = "    n = strlen(ksu_su_path) + 1;"
BODY_NEW = '''    /* m6: execwrap bridge to native sucompat.
     * 非 0 uid 走原生 handler（open ksud fd + execveat AT_EMPTY_PATH +
     * escape_with_root_profile），授权仍由它内部的 allowlist 门决定；
     * uid 0 保留下面的 legacy commit_creds 路径。
     * ★ 必须确认 ksu_syscall_table 可用：handler 内部用
     *   ksu_syscall_table[__NR_execveat] 执行真正的 exec，表为 NULL 时直接
     *   调用就是空指针解引用（panic）。表由 loader 的 sc_table 参数注入，
     *   注入不到就退回 legacy 路径。 */
    if (current_uid().val != 0 && ksu_syscall_table && ksu_syscall_table[__NR_execveat])
        return ksu_handle_execve_sucompat(fn, __NR_execve, uregs);

    n = strlen(ksu_su_path) + 1;'''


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
        print("usage: apply_execwrap_bridge.py <KernelSU dir>", file=sys.stderr)
        return 2
    p = os.path.join(sys.argv[1], "kernel", "hook", "arm64", "syscall_hook.c")
    s, crlf = load(p)
    if MARK in s:
        print("[execwrap-bridge] already")
        return 0
    if s.count(INC_OLD) != 1:
        print(f"[execwrap-bridge] include anchor x{s.count(INC_OLD)}", file=sys.stderr)
        return 1
    if s.count(BODY_OLD) != 1:
        print(f"[execwrap-bridge] body anchor x{s.count(BODY_OLD)}", file=sys.stderr)
        return 1
    s = s.replace(INC_OLD, INC_NEW, 1)
    s = s.replace(BODY_OLD, BODY_NEW, 1)
    save(p, s, crlf)
    print("[execwrap-bridge] patched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
