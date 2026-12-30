# 09 · root 域 /proc 侦察增量（2026-12-30）

> 2026-12-21 拿到持久 root 之后，12-30 用 2323 root shell（uid0 / `u:r:su:s0` /
> `CapEff=0x3fffffffff` / SELinux Permissive）把 `/proc` 全量重扫了一遍。
> 下面是**之前没记 / 没注意到**的增量。

## 1. 一览

| 文件 | root 可读？ | 拿到什么 | 备注 |
|---|---|---|---|
| `/proc/pagetrace` | ✅ `-r--r--r--`（**世界可读**） | 分配点地址 + 符号名，164 行 | **无视 `kptr_restrict`** |
| `/proc/kpageflags` · `/proc/kpagecount` | ✅ (`0600 root`) | 各 7,340,032 B = 917,504 页 × 8 B | `CONFIG_PROC_PAGE_MONITOR=y` |
| `/proc/iomem` | ✅ | System RAM / Kernel code / Kernel data / 外设区间 | 见 §3 |
| `/proc/1/maps` · `/proc/1/mem` | ✅ | init 地址空间、可直接 `pread` | root 的直接结果 |
| `/proc/kallsyms` | ✅ | **158,089 符号 / 5,359,565 B**（`kptr_restrict=0` 时） | 默认 `kptr_restrict=2` → 地址全 `00000000` |
| `/proc/vmallocinfo` | ✅ | 314 行，vmalloc 段 + 调用者 | 需 `kptr=0` 才有地址 |
| `/proc/slabinfo` · `/proc/modules` · `/proc/kmsg` | ✅ | — | 早已知道 |
| `/proc/kcore` | ❌ 不存在 | — | — |
| `/dev/mem` · `/dev/kmem` | ❌ 不存在 | `CONFIG_DEVMEM` / `CONFIG_DEVKMEM` 未开 | **无物理内存文件入口** |

sysctl 快照：`kptr_restrict=2`、`dmesg_restrict=0`、`perf_event_paranoid=3`。

## 2. 重点一：`/proc/pagetrace` 是 `kptr_restrict` 的绕过

- 权限 `-r--r--r--` —— **任何域可读**；164 行，格式 `count(KB), kaddr, function`。
- 实测在 `kptr_restrict=2`（kallsyms 地址全打码）的状态下，它**仍给真地址**：

```
   21204,  c0c42890, __kmalloc_reserve.constprop.17
    6996,  c02263cc, copy_process.part.5
    5120,  c020f80c, module_alloc
    4656,  c05318c8, selinux_inode_alloc_security
     976,  c024eb58, prepare_creds
    1920,  bf0c679c, fw_pre_load [firmware]      ← 模块内地址 + 符号都漏
```

→ 不写 `kptr_restrict`、不要 root，也能从它拿到内核文本/模块的地址与对应符号。
写它没有效果（`echo test > /proc/pagetrace` rc=0，无副作用）。

## 3. 重点二：物理页地图 & 物理布局

- `kpageflags` / `kpagecount`：各 **7,340,032 B = 917,504 页 × 8 B**（≈3.5 GB RAM 的每一页）
  加上 `/proc/self/pagemap` 的 PFN → 全物理页状态位图 + 引用计数；
- `/proc/iomem`：

```
System RAM   0x00000000 - 0xdfffffff
Kernel code  0x00108000 - 0x014fffff
Kernel data  0x01600000 - 0x0189ac0f
```

  与虚拟基址 `0xc0000000` 是 1:1 映射（`stext 0xc0108000` ↔ 0x00108000）→ 算物理地址直接用这张表；
- **没有** `/proc/kcore`、**没有** `/dev/mem` / `/dev/kmem` → 没有「按物理地址直接读写内存」的文件入口；
- 编译开关：`CONFIG_KASAN` 未开、`CONFIG_MODULE_SIG` 未开、`CONFIG_DEBUG_RODATA=y`、`CONFIG_KALLSYMS_ALL=y`。

## 4. kallsyms 全量dump

- 5,359,565 B / 158,089 行（`kptr_restrict=0` 时）；gzip 后 1,263,646 B
  → `artifacts/box-kallsyms-20261230.txt.gz`；
- `vmallocinfo` 314 行 → `artifacts/box-vmallocinfo-20261230.txt`；
- 流程：

```sh
echo 0 > /proc/sys/kernel/kptr_restrict
cat /proc/kallsyms > /data/local/tmp/ks.txt
chmod 644 /data/local/tmp/ks.txt
echo 2 > /proc/sys/kernel/kptr_restrict     # 记得改回
# 然后 adb pull /data/local/tmp/ks.txt
```

> ⚠️ 若把 `cat` 直接打到 2323 连接上、中途被掐，后面的 `echo 2` 不会执行 →
> `kptr_restrict` 留在 0。先写文件、最后还原，别在流里做。

## 5. 大文件传出来：别用 2323，用 adb 5555

- 2323（`nc -e sh`）**一次传 >1 MB 会断**（实测 base64 到 372 KB 被切）；
- 5555 默认是关的（`init.svc.adbd=stopped`）；在 2323 root shell 里：

```sh
cmd settings put global adb_enabled 1    # ~3 s 后 init.svc.adbd=running，:::5555 LISTEN
```

  （`service.adb.tcp.port` 已是 5555；`stop adbd; start adbd` 单独无效）
- 沙盒 `adb connect 192.168.1.11:5555` → OK；
- **adb shell 仍是 uid 2000 / `u:r:shell:s0`** → 读不了受限 /proc →
  必须 root 先把文件写到 `/data/local/tmp` 并 `chmod 644`，再 `adb pull`；
- 实测速度：**5.36 MB / 0.93 s（5.5 MB/s）**，对比 2323 的 370 KB 断。

## 6. 顺带确认

- `/proc/1/mem` 从 offset 0 读报 `EIO` 是正常的（地址 0 未映射），不是 ptrace 被挡；
- `dmesg_restrict=0`（谁都能 `dmesg`）；`perf_event_paranoid=3`；
- `adb shell` 身份 = uid 2000 / shell 域（`adb root` 不生效，见 `docs/06-verification-rollback.md`）。
