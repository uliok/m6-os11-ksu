# m6-os11-ksu（已归档）

> **这个方案已经不再使用。** 本仓库归档，不再维护、不再跑构建，补丁与符号清单也不再更新。

这里曾是「按内核档位在 CI 里编 KernelSU 系 `manager.ko`」的构建夹具：给荣耀 Magic6 Pro（BVL-AN16）的两档内核
（`os11` = `6.1.157-android14-11-g84ffa64b710b`、`os11sp7` = `6.1.157-android14-11-g7db56fb8f741`），
用 GitHub Actions 编 SukiSU / FinaSU / KernelSU-Next / BakaSU / 官方 KernelSU 的 LKM，
其中 SukiSU / FinaSU / KernelSU-Next 三条线带 SELinux 隐藏补丁；产物由 App 侧 `ko_patch2` 补符号后 `insmod`。

## 为什么停用

- **一份内核一个 ko**：`vermagic` 逐字比对，两档内核就得两份产物，换内核要重编一轮（单发 25–40 分钟）。
- **得跟着管理器跑**：每家管理器一个 uapi，管理器升级就要再编，补丁锚点和符号清单都得同步维护。
- **已被运行时方案取代**：现在在手机上从已安装管理器 APK 里 carve 出同版本的 `manager.ko`，
  用 `kopatch` 按当次 KASLR slide 现改符号、`patchvermagic` 对齐 `uname -r`，
  管理器换版本直接跟着管理器走，不需要为每个内核档位预编 ko。

## 现在用什么

统一在 **m6forge**（机内动态 LKM 提权 App，覆盖 98260 / 99235 / 99491-v2 / 99490 / 143204 五条路线，私有仓库）。
各路线源仓：`m6-os11-98260`、`m6-os11-99235`、`m6-os11-99491-v2`、`m6-os11-99490`、`m6-os11-143204`。

## 仓库里剩下什么

`config/`、`patch/`、`scripts/`、`tools/`、`.github/workflows/` 保留原样，只作历史参考
（`rel-150` 是当年 CI 实际 checkout 的构建分支）。`docs/` 的逐次取证实录已清理，
需要时用 git 历史找回：`git log -- docs/`。
