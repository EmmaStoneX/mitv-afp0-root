# artifacts/

| 文件 | 说明 |
|---|---|
| `lcs_device_symvers.txt` | 从**设备上 30 个 vendor `.ko` 的 `__versions` 段**收割出来的 803 条符号 CRC，标准 `Module.symvers` 格式（`0xCRC<tab>symbol<tab>vmlinux<tab>EXPORT_SYMBOL`）。编 `lcs_perm.ko` 时把它当 `Module.symvers` → `CONFIG_MODVERSIONS` 的 CRC 才能对上。 |
| `box-kallsyms-20261230.txt.gz` | 设备 `/proc/kallsyms` 全量（`kptr_restrict=0` 时读出）：**158,089 符号 / 5,359,565 B**，gzip 1,263,646 B。解压 `zcat` 即标准 kallsyms 文本（`c0108000 T stext` …）。 |
| `box-vmallocinfo-20261230.txt` | 设备 `/proc/vmallocinfo`（314 行，带地址与调用者，同上 `kptr_restrict=0` 时）。 |

关键条目：

```
module_layout            0x3e622b5c
printk                   0x27e1a049
__aeabi_unwind_cpp_pr1   0x2e5810c6
__symbol_get             0x868784cb
```

## 怎么自己收割

设备上 `ls /vendor/lib/modules/*.ko`（还有别处的 30 个 vendor .ko）→ 读出每个 `.ko` 的
`__versions` 段（`struct modversion_info { unsigned long crc; char name[64]; }`）→ 去掉重复
→ 写成 `Module.symvers`。一个 `python` 小脚本用 `struct` 直接解析 ELF section `__versions` 即可。

> 为什么要这样：自己编出来的 vmlinux 的 CRC 与厂商固件的不一样（配置/链接顺序不同）→
> 用自编 vmlinux 的 symvers 编译出来的模块，设备会报 CRC mismatch。
