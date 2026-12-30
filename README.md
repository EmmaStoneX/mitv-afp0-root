# mitv-azfp0-root — CVE-2020-0466 → 内核模块 → 持久 root（小米盒子 MiTV-AZFP0）

> 一个针对 **Xiaomi MiTV-AZFP0 / MDZ-26-AA（Amlogic S905X3，Android 9，kernel 4.9.113 armv7l）** 的
> 完整本地提权链研究：从 `adb shell`（uid 2000）到**重启后仍然生效的 uid 0 root shell**。
> 全部步骤在真机实测过、并在重启后验证过。研究时间：2026-11 ～ 2026-12。

[English README](README.en.md)

**English tl;dr** — A full local privilege-escalation chain for the Xiaomi MiTV-AZFP0 TV box
(Amlogic S905X3 / Android 9 / kernel 4.9.113 armv7l). From an unprivileged `adb shell` (uid 2000) to a
persistent `uid 0` shell across reboots: CVE-2020-0466 epoll UAF → arbitrary 32-bit `list_del` write →
fake `security_hook_list` on `ptrace_access_check` → ptrace-based code injection into the `init`
process → kernel module load via a self-made ext4 image carrying the right SELinux xattr
(`finit_module`) → module flips `selinux_enforcing` → write an init rc service (with `seclabel`) into
`/vendor` → reboot → permissive + root shell on tcp/2323.

---

## ⚠️ 免责声明 / Disclaimer

- 本仓库只用于**自己拥有的设备的**安全研究、教学与可复现性记录。
- 其中的技术对任何同型号设备都生效；请勿用于他人设备。
- 利用了 **CVE-2020-0466**（AOSP 已经公开的漏洞，2020-09 修复，2020-10 Android 补丁）。本仓库不包含
  0day；本仓库的新内容是**这台设备上的完整利用链与落地方式**。
- 我们**不提供**设备序列号、MAC、个人路径、账号、密钥或任何设备标识。
- 作者不对任何误用、变砖、保修失效负责。

---

## 目标设备（写这篇时的实测环境）

| 项 | 值 |
|---|---|
| 机型 | Xiaomi MiTV-AZFP0 / MDZ-26-AA |
| SoC | Amlogic S905X3（`androidboot.mi.cpu=Cortex-A55`），armv7l 32-bit Android |
| OS | Android 9（API 28），build 2023-05-10，SPL 2022-01-01，`ro.build.type=user` |
| 内核 | Linux **4.9.113** armv7l（`4.9.113-g0fb98da2bcfb-dirty`），无 KASLR |
| SELinux | 默认 **Enforcing**；`ro.secure=1`；无 `oem_unlock_enabled` 等 AVB 属性 |
| 内存 | ≈3.6 GiB RAM |
| 入口 | `adb shell` = uid 2000，`u:r:shell:s0`；adb 每次开机被 `com.xiaomi.mitv.settings` 置 0 |
| 中间人 | `service call TvService 3 s16 "<cmd>"` = system_app uid 1000 |
| 直达 uid0 | `setprop vendor.misysdiagnose.cmd.arguments <path>` + `setprop vendor.misysdiagnose.cmd.code s` → `/vendor/bin/misysdiagnose`（**uid 0，`u:r:misysdiagnose:s0`，全 caps**） |

> 设备/固件的细节（ip、序列号、窗口路径）以 `docs/01-recon.md` 的“占位符”版本给出；自己做复现时
> 用你自己的值替换。

---

## 利用链总览（已实测）

```
① adb shell (uid 2000)
   └─ CVE-2020-0466 epoll UAF
      → 全控 list_del 双写 (两笔 32-bit 任意写)
      → 假 security_hook_list 挂到 security_hook_heads.ptrace_access_check
        (hook = .text 里的 `mov r0,#0; bx lr` gadget；返回值恒 0)

② PTRACE_SEIZE / INTERRUPT / GETREGS 对 /init (pid 1)
   → 只改 PC (SETREGS 只改 nr[15]) → 注入 /init 尾部零区 0x15d3a8
   → PTRACE_SYSCALL entry/exit 停点 (ARM 4.9 无 single-step)
   → SETREGS 恢复原快照 + cave 清回 0 → DETACH
   ⟹ 代码在 init 域执行 (uid 0, CapEff 0x3fffffffff, u:r:init:s0)

③ init 域 payload（recon70.c，≤3160 B）：
   /data/diagnosis/lcs_perm.img (自制 ext4，inode xattr=security.selinux:u:object_r:vendor_file:s0)
   → open image → /dev/block/loopN → LOOP_SET_FD → mount(loopN,"/metadata","ext4",MS_RDONLY)
   → open /metadata/lcs_perm.ko → finit_module(fd, "", 0)

④ lcs_perm.ko：
   __symbol_get("kallsyms_lookup_name") → lookup("selinux_enforcing")
   → WRITE_ONCE(*p, 0)  ⟹ SELinux Permissive

⑤ 同一 payload fork()+execve("/system/bin/sh", "/data/diagnosis/persist5.sh")
   → uid 0 + permissive 写 /vendor:
       /vendor/lib/modules/lcs_perm.ko
       /vendor/etc/init/lcs_perm.rc  (early-init insmod + lcs_root + lcs_adb)
       /vendor/bin/lcs_adb.sh
     chcon u:object_r:vendor_file:s0 → remount ro

⑥ 重启：
   on early-init / insmod /vendor/lib/modules/lcs_perm.ko → Permissive
   service lcs_root → busybox nc -ll -p 2323 -e /system/bin/sh （netcat root shell）
   service lcs_adb  → 循环 `cmd settings put global adb_enabled 1`
   ⟹ 重启后：5555 adb 自动开；tcp 2323 = uid=0 root (context u:r:su:s0)
```

**判据（payload 日志）**
```
img1=11 loop=0 setfd=0 mount=0 xattr=26 [u:object_r:vendor_file:s0] kofd=14 finit_module=0
```
- `xattr=26` 读回的 `security.selinux` = `u:object_r:vendor_file:s0`
- `finit_module=0` 模块加载成功（init 自己*看*到的文件标签就是 vendor_file，绕过了 SELinux 的
  “内核读文件” 检查）
- 之后 `getenforce` → `Permissive`；`/proc/modules` 出现 `lcs_perm`

---

## 仓库结构

```
mitv-azfp0-root/
├── README.md                       ← 本文件
├── docs/
│   ├── 00-chain.md                 ← 链条总览与时间线
│   ├── 01-recon.md                 ← 设备/权限矩阵/域侦察
│   ├── 02-epoll-uaf-write.md       ← ① CVE-2020-0466 → 全控 list_del 双写
│   ├── 03-lsm-hook-ptrace-init.md  ← ①b 假 LSM hook + ② ptrace 注入 init 域
│   ├── 04-loop-ext4-finit_module.md← ③ loop+ext4+xattr → finit_module
│   ├── 05-module-and-persistence.md← ④ lcs_perm.ko + ⑤⑥ 持久化
│   ├── 06-verification-rollback.md ← 验证/回滚/踩过的坑
│   ├── 07-dead-ends.md             ← 被实测判死的方向（省你时间）
│   ├── 08-iot-kernel-root-methodology.md ← 通用方法论（可迁移到其他 IoT 设备）
│   ├── 09-proc-root-recon-20261230.md    ← root 域 /proc 侦察增量（pagetrace 泄漏 / 页地图 / adb 5555）
│   └── appendix-20261221-final-report.md  ← 当时的中文最终报告原文
└── artifacts/
    ├── lcs_device_symvers.txt      ← 从设备 .ko 收割的 803 条 CRC（MODVERSIONS 用）
    ├── box-kallsyms-20261230.txt.gz ← 设备全量 kallsyms（158,089 符号，gzip；kptr_restrict=0 时读出）
    └── box-vmallocinfo-20261230.txt ← /proc/vmallocinfo 314 行（同上，带地址）

> ⚠️ `exploit/`、`module/`、`scripts/` 的代码**暂不公开**（文档正文中对这些路径的引用保留）。
```

## 复现（代码暂不公开）

方法是公开的（见 `docs/`），但 **exploit / module / helper 脚本目前暂不公开**，所以“快速开始”的命令先不放。
解禁时会补回：`exploit/`（probe70.c + payload）、`module/`（lcs_perm.c 等）、`scripts/`（fire/persist/rc）。
关键数字与做法在 `docs/` 里都有说明。

## 已知限制 / 副作用

- 0466 是**概率触发**（~1/5–1/9）；命中后 `tfile_check_list` 会自环 → `epmutex` 永久卡住 → 这一轮
  不能再打第二次 → 必须重启（持久化前）。
- SELinux 变 Permissive（`lcs_perm.ko` 是 early-init insmod，每次开机都生效）。
- tcp 2323 是**无认证的 root shell**（`u:r:su:s0`）——只建议在可信 LAN 用；不想用就别装。
- 改了 `/vendor`（设备无 dm-verity / OTA，无系统更新担心）。**备份请见 `docs/06-verification-rollback.md`**。

## 致谢 / 参考

- CVE-2020-0466：Android Security Bulletin 2020-10，AOSP 修复；公开的 epoll UAF 分析。
- 本设备上被引用过的 kernel 结构/符号：`security_hook_heads`, `init_uts_ns`, `selinux_enforcing`,
  `kallsyms_lookup_name`, `finit_module`。
- 同类研究：kernel 4.9 epoll UAF 公开 PoC；Linux LSM hook 列表结构。
- 本仓库是作者自己在 2026-11 ～ 12 月一台自己设备上的记录，不基于任何厂商内部资料。

## License

MIT（见 `LICENSE`）。文档 CC-BY-4.0（可选）。
