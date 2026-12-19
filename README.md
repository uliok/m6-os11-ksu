# m6-os11-ksu（已归档）

> **这个方案已经不再使用。** 本仓库归档，不再维护、不再跑构建，补丁与符号清单也不再更新。

这里曾是「按内核档位在 CI 里编 KernelSU 系 `manager.ko`」的构建夹具：给荣耀 Magic6 Pro（BVL-AN16）的两档内核
（`os11` = `6.1.157-android14-11-g84ffa64b710b`、`os11sp7` = `6.1.157-android14-11-g7db56fb8f741`），
用 GitHub Actions 编 SukiSU / FinaSU / KernelSU-Next / BakaSU / 官方 KernelSU 的 LKM，
其中 SukiSU / FinaSU / KernelSU-Next 三条线带 SELinux 隐藏补丁；产物由 App 侧 `ko_patch2` 补符号后 `insmod`。
