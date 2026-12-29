# 02 · CVE-2020-0466：epoll UAF → 全控 list_del 双写

## 0. 背景

**CVE-2020-0466**（Android ID A-147802970，2020-10 的 Android 安全公告）：
Linux 4.9 `fs/eventpoll.c` 的 `ep_loop_check_proc()` / `clear_tfile_check_list()` 在
「嵌套 epoll 循环检查 + 并发 close」时对 `struct file` 的 `f_tfile_llink` 存在 UAF。
Android 4.9 内核在 2020-10 之后才有修复 → 本机 4.9.113（2023 构建）**仍然未修**。

触发路径大致：

```
线程A: epoll_ctl(ep_parent, ADD, ep_child)
        └ 持 epmutex … ep_loop_check → ep_loop_check_proc → 遍历到 victim 的 file
          → file 的 f_tfile_llink 为空 → list_add() 挂进全局 tfile_check_list
线程B: 对同一个 victim(socket/epoll) DEL + close
        └ file 释放 (rcu 延迟) → 再 spray 把同一 slab 占回 → 覆盖 f_tfile_llink 的 next/prev
线程A 结束: clear_tfile_check_list()
        └ list_del(&file->f_tfile_llink)  ← 对已经被我们改写的节点做 list_del！
```

`__list_del(prev, next)` 的语义是两笔 32-bit 写：

```
*(next + 4) = prev        // next->prev = prev
*(prev)     = next        // prev->next = next
```

**所以如果 `next/prev` 完全由我们控制，就得到两笔任意 32-bit 写。**

## 1. 要把“可控”做成“全控”的两个前提（实测踩出来的）

1. **`tfile_check_list` 里只能有 victim 这一个节点**。如果前面还有别的 file 节点，
   `clear_tfile_check_list` 会先 `list_del_init` 它，把 `victim->f_tfile_llink.prev` 改写成
   `list head`，那我们的 prev 就丢了。
   - 做法：`e_outer` 里只放 **1 个 inner epoll**，inner 里 1 个 victim + 5000 个**空 epoll 子项**
     （空 epoll 不进 tfile 链，只用来把 A 持 `I->mtx` 的窗口拖长）。
   - `e_outer` 再挂 20000 个空 epoll，把 ep_loop_check 的总时长拉长，给 RCU + spray 留 gap。
2. **A 的 ADD 必须走 EEXIST 路径**（`ep_loop_check → ep_find → EEXIST → clear`），
   不要走 `reverse_path_check`（它会引入别的 tfile 节点）。
   - 做法：先把 `e_outer` 预挂到 `e_parent`（`pre-add`）。

## 2. 判定“A 正在遍历 inner”的探针线程

盲扫 delay 命中率不稳。改成一个**探针线程 th_P**：循环
`epoll_ctl(g_inner[0], DEL, dummy)`；单次耗时 >200µs ⇒ A 正在遍历 inner（持 `I->mtx`）
→ 置 `g_probe_hit` → 主线程立刻做「DEL victim + close」→ S 线程 6ms 后 MCAST spray。

## 3. spray：MCAST 重占 `struct file`

- `struct file` 由 `filp_cachep` 分配（专用 kmem_cache，不与其他 size 合并）。
- 重占对象：**MCAST**（`sendmmsg` 到组播组，多线程 + 1200 个 pre-opened socket）。
- payload：在 `struct file` 的 `f_tfile_llink` 偏移处放 `next/prev` —— 对应 MCAST 报文里的
  `e9+8` / `e9+12`（即 offset 160 / 164 of struct file；不同固件要自己确认）。
- `MCAST n=11`：每次命中尝试丢 11 个 skb。

## 4. 全控双写成立（实测证据）

观测点：`init_uts_ns.nodename`（U = 0xc160e4e1，`uname` 可直接读）。

| (next, prev) | 结果 | 证据（nodename 字节） |
|---|---|---|
| (U, U) | ✅ | `e1e460c1 e1e460c1` |
| (U+4, U) | ✅ | `e5e460c1`@0, `e1e460c1`@8 |
| (U+8, U) | ✅ | `e9e460c1`@0, `e1e460c1`@12 |
| (U+12, U) | ✅ | `ede460c1`@0, `e1e460c1`@16 |
| (U+16, U) | ✅（先失败 2 次后成功）| `f1e460c1`@0, `e1e460c1`@20 |
| (U+4, head) | ✅ | nod[8..12)=head |

→ 两笔写 `*(prev)=next` 与 `*(next+4)=prev` 都确实可控。
**失败是概率性的**（RCU/spray 时机），不是“值形态”的边界。

## 5. “一次命中之后这一轮就结束了”

成功写后 `tfile_check_list.next` 仍然是 victim 自己（我们的写没有动 tfile head），
`list_del_init(V)` 之后 V 自环 → `clear_tfile_check_list()` 的循环**无限转** →
A 线程永远留在内核 → **`epmutex` 被永久占住** (probe 的 `DIAG res: -999 -999`)。
⇒ 一次命中后不能再打第二次，必须重启（持久化落地前就靠“发射 → 命中 → 重启”）。

顺带：A 死后 init 的 misysdiagnose exec 链也会断（父子关系里的 `misysdiagnose` 卡 `pipe_wait`）。

## 6. 从「两笔写」到「假 LSM hook」

两笔 32-bit 写最自然的目标是 LSM 钩子表（详见 `docs/03-lsm-hook-ptrace-init.md`）：

- 4.9 的 `struct security_hook_list` 是 **16 字节**：

```c
struct security_hook_list {
    struct list_head list;       // +0  next, +4 prev   (4.9 是 list_head，不是 hlist)
    struct list_head *head;      // +8
    union security_list_options hook; // +12  (函数指针)
};
```

- `call_int_hook(FUNC, IRC, ...)` 用的是 `list_for_each_entry(P, &security_hook_heads.FUNC, list)`
  —— 列表遍历是普通的 list。
- 把 `security_hook_heads.<FUNC>.next` 改成指向「我们放的假节点」，
  假节点的 `list.next = head`（回到表头 → 遍历结束）、`list.prev` 随便、`hook = 一个返回 0 的 gadget`：
  → 原来那串 hook（SELinux 的 etc.）**被从链表里摘掉** → `call_int_hook` 只剩我们 → 恒返回 0。

假节点放在哪：`init_uts_ns.nodename`（U，可写、可读、不常用）。
- 写 1：`*(head + 0) = U+4`（`head->next` → 假节点）；
- 写 2：`*(U + 8) = head`（假节点的 `list.prev`，也可以当作“写入成功”的观测）。

用我们的两笔写可以直接拼出这两笔（分别是 `*(prev)=next` 和 `*(next+4)=prev`）。

## 7. 踩过的大坑

1. **.data 页是 XN**：一开始以为「ARM_LPAE 未设 ⇒ 无 PXN ⇒ 可以把 shellcode 放在 nodename 里」。
   实测 Oops `8000000d permission fault`（ARMv7 短描述符自带 XN，`CONFIG_DEBUG_RODATA=y`）→
   **不能用数据页跑代码**，要换成 `.text` 的 return-0 gadget（见 03）。
2. **写完立刻 `sethostname()` 会把假节点冲掉**：曾经用 `sethostname('A'*64)` 做“触发”，
   结果把 nodename 里的假节点（hook 指针）也刷成 'A' → 别的进程下一次 capable() 跳到
   `0x41414140` → panic。**写成功后绝不能再碰 nodename 的内容**（触发用别的 capable/调用）。
3. **Thumb 奇数指针**：ARM 函数指针 +1 表示 Thumb；`hook` 字段如果写成 uint 地址要小心
   `U+4` 之类会变成奇数 → 走 Thumb 语义 → 地址被对齐到 2 字节/取指错位。
4. `CONFIG_DEBUG_LIST` / `DEBUG_OBJECTS` 都没开 → list 校验不参与（不然 list_del 会自检 panic）。
5. **观测变慢**：`/data/log/1035_apanic_*` 是新 panic 的现场文件（`console-ramoops-0`），
   `dmesg-ramoops-0` 可能还是旧数据。
