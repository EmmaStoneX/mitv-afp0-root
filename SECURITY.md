# 安全披露（Disclosure）

## 本仓库涉及什么

- 利用的漏洞：**CVE-2020-0466**（Android 4.9 内核 `fs/eventpoll.c` 的 epoll UAF）。
  这条 CVE 已由 Android 安全公告在 **2020-10** 公开并有 AOSP 修复；本仓库**不含 0day**。
- 本仓库的内容是：**在一台具体设备（Xiaomi MiTV-AZFP0 / S905X3 / Android 9 / 4.9.113）上的完整
  利用链 + 落地方式**（fake LSM hook / ptrace init 注入 / loop+ext4+xattr → finit_module /
  persistent rc）。这些是我们自己的研究结论。

## 时间线与披露

- 研究时间：2026-11 ～ 2026-12（设备为自己所有）。
- 在公开前：没有向 Xiaomi / Amlogic / Android 报告的状态（CVE-2020-0466 早已公开且已修；本仓库
  的“新”内容仅是这个设备上的组装方式）。
- 如果读者是厂商或安全响应方：欢迎指正/联系（开 issue）。

## 使用边界

- 只针对**你自己拥有**的设备。
- 我们不发**设备标识**（序列号、MAC、个人路径、Wi-Fi、账号、密钥）——请你也别往 issue/PR 里贴。
- 本仓库对因使用/误用造成的损失不负责（见 `LICENSE` 与 README 的免责声明）。

## 已知未处理的“风险面”

- 持久化后：**tcp 2323 是无认证 root shell**（`u:r:su:s0`），且 SELinux 是 **Permissive**。
  这不是一个“隐蔽的”后门，只适合在你自己可控的环境使用；不想用它就删 `lcs_root` 段。
- `lcs_adb.sh` 会把 adb 一直保持在开的状态。
- 改 `/vendor`：整机升级/刷机会覆盖掉（重复 persist 即可）。
