# 07 · 死路清单（都实测过，省你时间）

> 这份表里的每一条都是「在这台 4.9.113 armv7 / Android 9 上试过、判死」的。
> 判死依据：本机实测 / 反汇编 / 源码比较 / SELinux 策略闭包。**不是所有死路都死得绝对**——
> 若你换了域（比如拿到 init 域之后）请再测一次。

## 1. 已修 / 不适用（别再花时间）

| 洞 | 结论 |
|---|---|
| CVE-2018-17182（vmacache seqnum 溢出 UAF） | 已修（`vmacache_valid_mm()` 存在，seqnum==0 flush_all） |
| CVE-2017-11176（mq_notify 双释放） | 已修（sock=NULL 在 retry 前赋值） |
| CVE-2017-6001（perf 上下文切换竞态） | 已修（is_active 检查 + goto again） |
| CVE-2022-1729（perf_event_open 竞态） | 无增量（perf_event_paranoid=3） |
| CVE-2017-7308 / CVE-2016-8655（AF_PACKET） | SELinux 不可达（无 packet_socket 规则） |
| CVE-2026-98260（exec/posix-cpu-timers UAF） | **不适用**：引入于 5.7，4.9 无 `begin_new_exec`，`cpu` 还是 task 引用不是 pid |
| 6 个 binder CVE | 实测全修复 |
| timerfd `cancel_lock` / unix socket GC / Mali 3 个 | 修复 / 无原语 / 4.9 不受影响 |

## 2. 结构上走不通

| 方向 | 死因 |
|---|---|
| **CVE-2021-0920**（unix socket GC） | 4.9 的“整环存活”语义 → 死结 |
| **CVE-2021-1048** | 缺内核读原语 |
| **CVE-2020-29661**（tty race UAF） | 触发 OK，但 `pid_cachep` 不可 spray；转 PTE 重占被 HIGHPTE 隔（HIGHMEM vs ZONE_NORMAL）挡住；`unix_address` 重占 level≥21 → `put_pid` OOB 崩 |
| **GhostLock / CVE-2026-43499**（rtmutex `pi_blocked_on` 悬垂） | 触发 OK（`EDEADLK` 回滚每次都走）；但「悬垂 waiter 上写受控值」没载体：`WAIT_REQUEUE_PI` 的 EDEADLK 把 `rt_waiter` 清 0 → `pi_blocked_on` 从未非 NULL；`LOCK_PI` 读到的永远是 owner 自己栈上的 waiter。**循环依赖**。另：扫全 .text 390 个 ≥200B 栈帧函数，找不到 depth+可控性皆 | 
| **CVE-2023-5717**（perf_event OOB） | 原语成到 slab，但卡在 SLUB `c->page`（同 CPU 反复分配总是拿 c->page 的槽，碰不到 partial 里的洞） |
| **CVE-2022-36449 / 2022-46395 / 2021-29256 / 2023-26083** | 三路径全封 / 已封 / 泄漏无用 |
| **mali ioctl**（含 28663）/ **amstream GET_PTR** / 其它 `/dev` 节点 | `access_ok` 全覆盖 / 栈塑形失败 / AMLSECU 容器 | 
| **bpf / kcore / kallsyms / AF_PACKET / netfilter / keyctl** | SELinux 类级封（后来在 permissive 下都开了，但那时已不需要） |
| **debugfs `%p`** / **pagemap highmem** | 无触发 / highmem 无 VA |
| **`/dev/mem`、`/dev/kmem`、`/proc/kcore`** | 节点不存在（配置没开/被删） |
| **fastboot / USB 烧录 / boot.img 重打包** | 都没验证过可用的通道；boot.img 是 `AMLSECU!` 加密容器，重打包必死（先不试） |

## 3. 被证明“不是 SELinux 挡的”（重要教训）

| 现象 | 我们一开始以为 | 实际 |
|---|---|---|
| `mq_open("/name")` EACCES | SELinux 封 | 是 `lookup_one_len2` 对名字里 `/` 返回 `-EACCES`；**名字不带 `/` 就成功** |
| `TIOCGSID` EACCES | SELinux | 其实是 `tty->session==NULL` 的 ENOTTY（`uart_ops` 没有 .tiocmget 之类） |
| `mkdir /sys/kernel/config/<x>` EPERM | SELinux | configfs 根只认已注册 subsystem（sdcardfs/usb_gadget） |
| `add_key` / `bpf` / `perf` / `AF_PACKET` / `NETLINK_GENERIC` 等 | SELinux 挡 | **permissive 后全部放行**（`docs` 里另见 12-22 closeout） |
| 以为 `CONFIG_ARM_LPAE` 未设 ⇒ 无 PXN ⇒ 数据页可执行 | — | 错：ARMv7 短描述符自带 XN；实测 .data 取指 fault `8000000d` |

> 教训：**别把「被策略拒」当成「内核没能力」**。先 per-domain + permissive 对照重测再下结论。
