# 2026-12-09 · FinaSU v1.8.4 双内核档 KO（原版 / 去探针）

## 分支口径（重要）

| 变体 | 分支 | 说明 |
|---|---|---|
| 原版 | `av-filter` | 生产口径；6 个 su-check 探针保留 |
| 去探针 | `test/noprobe` | 只把 `register_kprobe` 循环改成 `_rc = 0`（6 个探针不注册） |

不要用 `su-clean`（那是 `su_patch=false` 原生 sucompat 的对照分支）或 `feat/*`（11-21 已证会写坏 SELinux 策略）。

构建参数（两条分支一致）：`hook_mode=manual`、`ksu_debug=true`、`no_modversions=true`、
`selinux_patch=true`、`mgr_pkg=me.yuki.fina`、`ksu_version=33261`、目标 `os11` / `os11sp7`。

上游：`LyraVoid/FinaSU` **v1.8.4**（release APK `FinaSU_v1.8.4_33261-release.apk`，
versionCode `30000+3261=33261`，uapi 6）。

## 产物

| 变体 | 内核 | 大小 | md5 | run |
|---|---|---|---|---|
| 原版 | `g84ffa64b710b` | 732,440 | `94617a7db0754ec3554ac9472c3be274` | 48324074662 |
| 去探针 | `g84ffa64b710b` | 728,912 | `3b0046f6b9aa20e9c564efdfab4ae6c8` | 48324093907 |
| 原版 | `g7db56fb8f741` | 732,440 | `d7d41748659630faa7ca21448f186040` | 48326287027 |
| 去探针 | `g7db56fb8f741` | 728,912 | `50d9df4cdd8379f04630c3a96fd61ac4` | 48326323600 |

归档：`dist/fin184-<runid>/`、`dist/fin184np-<runid>/`、`dist/fin184sp7-<runid>/`、`dist/fin184npsp7-<runid>/`。

## 校验（CI 内自动 + 本地复核）

- vermagic 逐字：
  - os11：`6.1.157-android14-11-g84ffa64b710b SMP preempt mod_unload modversions aarch64`
  - sp7：`6.1.157-android14-11-g7db56fb8f741 SMP preempt mod_unload modversions aarch64`
- `__versions` 条目 0（strip_versions.py 清空）
- 二进制含 `me.yuki.fina`（`M6_MGR_PKG` 已写进 Kbuild）
- 含 `selinux_setprocattr`，不含 `fops work start`（App 的 `checkKoAssets` 正向/负向标记都过）
- `[sc-inject] hook : patched(11)` / `mgr : patched` / `init : patched`；
  `HOOKTRACE` / `DIRECTSTORE` 补丁落地
- 去探针版比原版小 3,528 B，符合“6 个注册变空操作”的改动量

## 备注

- `HONOR_SRC_URL_OS11` 仍未配置，CI 退回 MagicOS10 的 6.1.128 树（SUBLEVEL/LOCALVERSION 强制成 os11）。
  与之前所有 os11 ko 同一口径；因为 `no_modversions=true` 清空了 `__versions`，CRC 门不参与。
- 上一版（FinaSU 1.6.5）的四个 ko 已备份到 `ksu-app/_removed/me.yuki.fina-165/`。
- App 侧 9.72：BakaSU 支持移除；去探针只保留 FinaSU；nova / ksunext 的 noprobe 资产移除
  （备份在 `ksu-app/_removed/`）。
