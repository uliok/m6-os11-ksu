# 2026-12-12 · FinaSU v2.0.2 四份 KO（os11 / os11sp7 × 原版 / 去探针）

## 上游与代次

- 仓库：`LyraVoid/FinaSU`，tag **v2.0.2**（2026-12-11 release）
- APK：`FinaSU_v2.0.2_33394-release.apk`，包名 `me.yuki.fina`，versionCode **33394**，versionName v2.0.2
- **uapi 6 → 7**：2.0.2 移植了上游 UID 策略快照 + 变更通知 fd；管理器侧要求驱动同代，
  2.0.0/2.0.1 的 ko 配 2.0.2 管理器会提示「需要新内核」。
- 配置入表：`config/managers.json` → `finasu202`（uapi 7 / apc_vc 33394 / sc_inject true）。

## 分支口径（重要）

| 变体 | 分支 | 说明 |
|---|---|---|
| 原版 | `av-filter` | 生产口径；6 个 su-check 探针保留 |
| 去探针 | `test/noprobe` | `apply_sc_inject.py` 里把 6 个 `register_kprobe` 改成 `_rc = 0` |

不要用 `su-clean`（`su_patch=false` 原生 sucompat 的对照分支）或 `feat/*`（11-21 已证会写坏 SELinux 策略）。

构建参数（两条分支一致）：`hook_mode=manual`、`ksu_debug=true`、`no_modversions=true`、
`selinux_patch=true`、`mgr_pkg=me.yuki.fina`、`ksu_version=33394`、目标 `os11` / `os11sp7`。
`test/noprobe` 的 `sp_table` 走默认 `1`（与 1.8.4 那批一致）。

## 产物

| 变体 | 内核 | 大小 | md5 | run |
|---|---|---|---|---|
| 原版 | `g84ffa64b710b` | 755,872 | `cc0f73e9fc7fc0b42467fc5c07c0fcdf` | 48933487353 |
| 去探针 | `g84ffa64b710b` | 752,272 | `8ed4b9038dd0bcc2ba308e1dafbbb733` | 48934843568 |
| 原版 | `g7db56fb8f741` | 755,872 | `b0658a93771cf4e2e0ebf0232aebbe70` | 48934835727 |
| 去探针 | `g7db56fb8f741` | 752,272 | `b0be8955971441e3cf473ed23bb2380c` | 48934851732 |

归档：`dist/fin202-48933487353/`、`dist/fin202np-48934843568/`、
`dist/fin202sp7-48934835727/`、`dist/fin202npsp7-48934851732/`（各含 buildlog）。

## 校验

- vermagic 逐字：
  - os11：`6.1.157-android14-11-g84ffa64b710b SMP preempt mod_unload modversions aarch64`
  - sp7：`6.1.157-android14-11-g7db56fb8f741 SMP preempt mod_unload modversions aarch64`
- `__versions` 条目 0（strip_versions.py 清空）
- 二进制含 `me.yuki.fina`（M6_MGR_PKG 已写进 Kbuild）、含 `selinux_setprocattr`，
  不含 `fops work start`
- CI 补丁痕迹：`[sc-inject] hook : patched(11)` / `mgr : patched` / `init : patched`、
  `[mgr-pkgs] OK`、`[backend-ready] patched`、`kernel_umount` 注册、HOOKTRACE / DIRECTSTORE 落地
- 去探针版比原版小 3,600 B（1.8.4 那批是 3,528 B），与「6 个注册变空操作」的改动量同量级
- 上游 pre-flight：v2.0.2 源码上本地把 av-filter 全套 `apply_*.py` 预演一遍，全部 rc=0
  （11 个 sc-inject 注入点、commit_creds 路径、selinux direct-store 均命中）

## 注意

- uapi 7 只配 **FinaSU 2.0.2** 管理器。M6Shell（`ksu-app`）里 `Deployer.KO_UAPI` 仍写死
  `me.yuki.fina → 6`，并会在开火前比对 ksud 的 uapi；要上真机必须先把它改成 7、
  同时替换 `assets/variants/me.yuki.fina/` 里的 ko（**本次未做**）。
- 99491 路线的 ko 符号表（`route99491/ko-syms-*`）也要按这份新 ko 重生成，否则 `MISSING` 判不过。
