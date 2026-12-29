# 00 · 链条总览

## 1. 起点与终点

| | |
|---|---|
| 起点 | `adb shell` → `uid=2000(shell)`，`context=u:r:shell:s0`，selinux Enforcing，cap 全 0 |
| 中间 | `service call TvService 3 …` → `system_app` uid 1000；`setprop vendor.misysdiagnose.cmd.*` → `misysdiagnose` **uid 0, all caps**（但 SELinux 域权限很小） |
| 终点 | 重启后仍然保持：`SELinux Permissive`；tcp 2323 = `uid=0 root` 的 interactive shell；adb 5555 自动开 |

## 2. 六步链

```
 (a)  user-controlled 特权执行:  misysdiagnose 域 (uid 0 + CapEff 0x3fffffffff)
        └ 没有它的话：shell 域连 CAP_SYS_PTRACE 都没有（任何 uid 检查都过不了）
 (b)  0466 epoll UAF → 全控 list_del 双写
        └ 两笔 32-bit 任意写：*(prev)=next 与 *(next+4)=prev
 (c)  假 security_hook_list 挂进 security_hook_heads.ptrace_access_check
        └ head->next = 假节点(在 init_uts_ns.nodename) ; 节点 next=head, hook= ret0 gadget
        └ 原 SELinux hook 被摘掉 → ptrace_access_check 恒 0 → 可以 PTRACE_SEIZE init
 (d)  PTRACE_SEIZE/INTERRUPT/GETREGS/… 对 /init(pid 1) 做“只改 PC”的代码注入
        └ 代码写进 /init 尾部 3160 B 零区 (0x15d3a8)，跑完恢复原字节并 detach
        └ 代码在 init 域执行 (uid 0, u:r:init:s0, CapEff 0x3fffffffff)
 (e)  init 域 payload: loop + ext4(自造, xattr vendor_file) → finit_module(lcs_perm.ko)
        └ lcs_perm.ko: kallsyms_lookup_name → selinux_enforcing → WRITE_ONCE(0)
        └ SELinux Permissive
 (f)  payload fork+exec persist5.sh：写 /vendor 的 ko + rc + lcs_adb.sh（chcon vendor_file）
        └ rc: early-init insmod + lcs_root(2323 nc shell) + lcs_adb(循环开 adb)
        └ 重启 → Permissive + root shell + 自动 adb
```

## 3. 每一步为什么必须这么做

| 步 | 约束 | 为什么选这个办法 |
|---|---|---|
| 入口 | shell 域连 `CAP_SYS_PTRACE` 都没有；唯一能到达 uid0 的是 misysdiagnose 链 | 走 `TvService 3`（system_app）→ 属性 → `misysdiagnose`（uid0, all caps） |
| (b) 0466 | 4.9.113 上沿用 Android 4.9 内核，CVE-2020-0466 未修（Android 2020-10 才修） | 这是唯一在 shell 域可达、且能变成「任意写」的洞 |
| (c) hook | 我们要 ptrace init，但 SELinux 的 `ptrace_access_check` 会拒（cap 够了、SELinux 还不够） | 把 hook 列表替换成假节点（只留我们的 ret0 gadget），原来的 SELinux hook 被摘掉 |
| (d) ptrace | 内核 `panic_on_oops=1`，一步错就重启；ARM 4.9 无 `PTRACE_SINGLESTEP`（-EIO） | 只改 PC、不碰栈/寄存器；用 PTRACE_SYSCALL entry/exit 停点做“停住”的锚；跑完 `SETREGS(原快照)` + 把 cave 写回 0 + DETACH |
| (e) finit_module | SELinux 的 `kernel_read_file` 看的是**文件 inode 的 label**；/data 里的文件是 `system_data_file`，init 读它会被拒 | 做一份 ext4 镜像，把 ko 的 inode 带上 `security.selinux=u:object_r:vendor_file:s0` xattr → loop 挂起来再 `finit_module`（内核看到的就是 vendor_file） |
| (f) 持久化 | /vendor 是只读挂载（但可 remount rw）；init 起的 service 必须能“域转换” | `remount rw → 写 → chcon vendor_file → sync → remount ro`；rc 里 `seclabel u:r:su:s0` + `class core` |

## 4. 关键数字（由设备实测得到，供对照）

| 名字 | 值 |
|---|---|
| `security_hook_heads.ptrace_access_check` | `0xc1647bc0` |
| `security_hook_heads.capable` | `0xc1647be0` |
| `init_uts_ns.nodename`（我们放假节点的地方） | `0xc160e4e1` |
| return-0 gadget `mov r0,#0; bx lr`（`__get_user_1+0x10`） | `0xc05a71f0` |
| `/init` 尾部零区（cave） | `0x15d3a8`，长度 **3160 B**（到 0x15e000） |
| `/init` 唯一 r-xp 段 | `00008000-0015e000`（静态链接） |
| `init` 的 CapEff / CapPrm / CapBnd | `0x3fffffffff`，Threads=1 |
| `init` 的 cave 里“return word”偏移 | +0x1c（0x15d3c4） |
| loop 设备 | `/dev/block/loop0..7`（7:x） |
| `LOOP_SET_FD` / `LOOP_CLR_FD` | `0x4C00` / `0x4C01` |
| `finit_module` | arm __NR=379 |

## 5. 时间线（研究实际发生的顺序）

- **11 月**：设备盘点（SELinux 矩阵、可用域、攻击面）；大量 CVE 排查（`docs/07-dead-ends.md`）。
- **11-25 ～ 12-01**：CVE-2020-0466 分析 → 第一次命中（`POLL cleared=1`）→ 卡在 "清 hook 打不出去"。
- **12-15 ～ 12-20**：四锁环 + EDEADLK 构造；**全控双写**（`tfile_check_list` 唯一节点）→ 假
  `security_hook_list` 装成功（先是 capable → 再改 ptrace_access_check）；发现 .data 页 XN，
  改用 `.text` 的 `mov r0,#0; bx lr` gadget。
- **12-20**：ptrace init 注入（只改 PC）；init 域 payload（recon58→recon63 表驱动 ≤3160 B）；
  loop + ext4 + xattr → `finit_module` 成功 → `lcs_perm.ko` → Permissive。
- **12-20 晚 ～ 12-21 早**：持久化迭代 persist.sh → persist5.sh（`seclabel` 是最后钥匙），
  重启后 `5555` + `2323 uid0` 均成立。**闭环。**
- **12-21 ～ 12-23**：收尾（Tool 层：ad 净化 / 监督脚本 / 把 SELinux-DAC 挡住的东西再全部验证一遍）。
