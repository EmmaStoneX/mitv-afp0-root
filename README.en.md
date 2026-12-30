# mitv-azfp0-root — CVE-2020-0466 → kernel module → persistent root (Xiaomi MiTV-AZFP0)

> A complete local privilege-escalation chain for the **Xiaomi MiTV-AZFP0 / MDZ-26-AA** TV box
> (Amlogic S905X3, Android 9, kernel 4.9.113 armv7l): from an unprivileged `adb shell` (uid 2000)
> to a **uid 0 shell that survives reboots**. Every step was tested on a real device and verified
> across reboot. Research period: Nov–Dec 2026.

[中文 README](README.md)

---

## ⚠️ Disclaimer

- For **security research on devices you own** — only.
- Uses **CVE-2020-0466** (a publicly known AOSP kernel bug, fixed 2020-09, Android bulletin 2020-10).
  This repository contains **no 0day**; the new content is the device-specific chain.
- No serial numbers, MACs, personal paths, accounts, or keys are included in this repository.
- No responsibility for misuse, bricked devices, or voided warranties.

---

## Target device (as tested)

| | |
|---|---|
| Model | Xiaomi MiTV-AZFP0 / MDZ-26-AA |
| SoC | Amlogic S905X3 (Cortex-A55), armv7l 32-bit Android |
| OS | Android 9 (API 28), build 2023-10-05, SPL 2022-01-01, `ro.build.type=user` |
| Kernel | Linux **4.9.113** armv7l, no KASLR |
| SELinux | Enforcing by default; `ro.secure=1`; no AVB/bootloader-lock properties |
| RAM | ~3.6 GiB |
| Entry | `adb shell` = uid 2000, `u:r:shell:s0`; adb is disabled at every boot by `com.xiaomi.mitv.settings` |
| Pivot | `service call TvService 3 s16 "<cmd>"` = system_app uid 1000 |
| uid 0 pivot | `setprop vendor.misysdiagnose.cmd.arguments <path>` + `.cmd.code s` → `/vendor/bin/misysdiagnose` (uid 0, all caps, `u:r:misysdiagnose:s0`) |

---

## Chain overview (all tested)

```
① adb shell (uid 2000)
   └─ CVE-2020-0466 epoll UAF
      → full-control list_del double write (two 32-bit writes)
      → fake security_hook_list on security_hook_heads.ptrace_access_check
        (hook = a `mov r0,#0; bx lr` gadget in .text; always returns 0)

② PTRACE_SEIZE / INTERRUPT / GETREGS against /init (pid 1)
   → change ONLY pc (SETREGS sets nr[15] only) → inject into /init tail zero area 0x15d3a8
   → PTRACE_SYSCALL entry/exit stops (ARM 4.9 has no single-step)
   → SETREGS restore original snapshot + zero the cave → DETACH
   ⟹ code runs in init domain (uid 0, CapEff 0x3fffffffff, u:r:init:s0)

③ init-domain payload (recon71.c, ≤3160 B):
   /data/diagnosis/lcs_perm.img (self-made ext4, inode xattr security.selinux:u:object_r:vendor_file:s0)
   → open image → /dev/block/loopN → LOOP_SET_FD → mount(loopN,"/metadata","ext4",MS_RDONLY)
   → open /metadata/lcs_perm.ko → finit_module(fd, "", 0)

④ lcs_perm.ko:
   __symbol_get("kallsyms_lookup_name") → lookup("selinux_enforcing")
   → WRITE_ONCE(*p, 0)  ⟹ SELinux Permissive

⑤ same payload fork()+execve("/system/bin/sh", "/data/diagnosis/persist5.sh")
   → uid 0 + permissive writes /vendor:
       /vendor/lib/modules/lcs_perm.ko
       /vendor/etc/init/lcs_perm.rc  (early-init insmod + lcs_root + lcs_adb)
       /vendor/bin/lcs_adb.sh
     chcon u:object_r:vendor_file:s0 → remount ro

⑥ Reboot:
   on early-init / insmod /vendor/lib/modules/lcs_perm.ko → Permissive
   service lcs_root → busybox nc -ll -p 2323 -e /system/bin/sh (netcat root shell)
   service lcs_adb  → loops `cmd settings put global adb_enabled 1`
   ⟹ after reboot: adb 5555 auto-enabled; tcp 2323 = uid 0 root (context u:r:su:s0)
```

**Pass criterion (payload log)**

```
img1=11 loop=0 setfd=0 mount=0 xattr=26 [u:object_r:vendor_file:s0] kofd=14 finit_module=0
```

- `xattr=26` — readback of `security.selinux` is exactly `u:object_r:vendor_file:s0`
- `finit_module=0` — module loaded (the file's SELinux label seen by init is `vendor_file`)
- afterwards `getenforce` → `Permissive`; `/proc/modules` shows `lcs_perm`

---

## Repository layout

```
mitv-azfp0-root/
├── README.md / README.en.md
├── LICENSE (MIT) · SECURITY.md · .gitignore
├── docs/
│   ├── 00-chain.md                 chain overview, why-each-step, key numbers, timeline
│   ├── 01-recon.md                 device / domain matrix / TvService + property chain
│   ├── 02-epoll-uaf-write.md       CVE-2020-0466 → full-control list_del write
│   ├── 03-lsm-hook-ptrace-init.md  fake LSM hook + ptrace injection into init
│   ├── 04-loop-ext4-finit_module.md loop + ext4 + xattr → finit_module
│   ├── 05-module-and-persistence.md lcs_perm.ko + persistence (seclabel / class core)
│   ├── 06-verification-rollback.md verification / re-run / rollback / pitfalls
│   ├── 07-dead-ends.md             dead ends (tested negative results)
│   ├── 08-iot-kernel-root-methodology.md  general methodology (portable to other IoT devices)
│   ├── 09-proc-root-recon-20261230.md     root-domain /proc recon (pagetrace leak, page maps, adb 5555)
│   └── appendix-20261221-final-report.md   original Chinese final report
└── artifacts/ lcs_device_symvers.txt · box-kallsyms-20261230.txt.gz · box-vmallocinfo-20261230.txt

> ⚠️ The code in `exploit/`, `module/`, `scripts/` is **withheld for now**
> (doc references to those paths remain).
```

## Reproduction (code withheld for now)

The method is public in `docs/`, but the **exploit / module / helper scripts are withheld for now**.
They will be restored later: `exploit/` (probe70.c + payload), `module/` (lcs_perm.c etc.),
`scripts/` (fire / persist / rc). Key numbers and the approach are all in `docs/`.

## Known limitations / side effects

- CVE-2020-0466 is **probabilistic** (~1/5–1/9). After a hit `tfile_check_list` self-loops →
  `epmutex` stays held → no second attempt in the same boot → reboot to retry (pre-persistence).
- SELinux becomes **Permissive** (`lcs_perm.ko` is loaded at early-init, every boot).
- tcp 2323 is an **unauthenticated root shell** (`u:r:su:s0`) — LAN only, per your own risk.
  Remove the `lcs_root` service if you don't want it.
- `/vendor` is modified (no dm-verity / OTA concerns on this device). Backups: see
  `docs/06-verification-rollback.md`.

## Credits / references

- CVE-2020-0466 — Android Security Bulletin 2020-10, fixed in AOSP; public epoll UAF analyses.
- Kernel structures/symbols referenced on this device: `security_hook_heads`, `init_uts_ns`,
  `selinux_enforcing`, `kallsyms_lookup_name`, `finit_module`.
- This repository is a record of one's own research on one's own device (Nov–Dec 2026); it is not
  based on any vendor-internal material.

## License

MIT (see `LICENSE`). Docs: CC-BY-4.0 (optional).
