# PlayStation 5 Firmware 14.00 → 14.42 SDK Parity & Security Dossier

**Lead Systems Security Researcher:** Adrián García Casado (`@adri22235`)  
**Research Entity:** García Casado Security Research (García Casado Cyber Lab)  
**Standard Compliance:** ISO/IEC 29147 (Coordinated Vulnerability Disclosure) & ISO/IEC 30111  
**Snapshot Date:** December 26, 2026

---

> [!IMPORTANT]
> ### DEFENSIVE SCOPE & COMPLIANCE NOTICE (FW 14.00 – 14.42)
> This dossier tracks strictly verified upstream SDK offset parity, memory-safety patches, and non-destructive preflight checks across **PlayStation 5 System Software `14.00` through `14.42`**.  
> All analysis is conducted under **ISO/IEC 29147** (Coordinated Vulnerability Disclosure) and **ISO/IEC 30111** (Vulnerability Handling). No exploit blobs, proprietary binaries, or circumvention payloads are hosted.

---

## 1. December 2026 Firmware & Ecosystem Evolution (`14.22` → `14.42`)

| Component / Milestone | Upstream Commit / Release | Firmware Scope | Verified Defensive Technical Summary |
| :--- | :--- | :--- | :--- |
| **`ps5-payload-dev/sdk` `14.23`** | [`6dfb63e`](https://github.com/ps5-payload-dev/sdk/commit/6dfb63e) *(Nov 27, 2026)* | `0x14230000` | Added `case 0x14230000:` in `crt/kernel.c` sharing the unified `14.00` kernel data/proc/vmspace layout. |
| **`ps5-payload-dev/sdk` `14.40`** | [`d981b98`](https://github.com/ps5-payload-dev/sdk/commit/d981b98) *(Dec 7, 2026)* | `0x14400000` | Added `case 0x14400000:` in `crt/kernel.c`; layout invariance preserved relative to `KERNEL_ADDRESS_DATA_BASE`. |
| **`ps5-payload-dev/sdk` Safety Fixes** | [`1af8c2c`](https://github.com/ps5-payload-dev/sdk/commit/1af8c2c), [`d7782fc`](https://github.com/ps5-payload-dev/sdk/commit/d7782fc), [`c733146`](https://github.com/ps5-payload-dev/sdk/commit/c733146) *(Dec 16, 2026)* | SDK runtime (`crt` / `kernel`) | Remediated potential buffer overflows in `kernel_proc_copyin` / `kernel_proc_copyout` and dangling list entries when closing libraries in `crt`. |
| **`ps5-payload-dev/sdk` `14.42`** | [`dfcd88c`](https://github.com/ps5-payload-dev/sdk/commit/dfcd88c) *(Dec 18, 2026)* | `0x14420000` | Added `case 0x14420000:` in `crt/kernel.c` maintaining identical relative offsets to `14.00–14.40`. |
| **Userland Entry Surface (`BreadJS/elnino`)** | [`d5c21ce`](https://github.com/BreadJS/elnino/commit/d5c21ce), [`a32162c`](https://github.com/BreadJS/elnino/commit/a32162c) *(Dec 24, 2026)* | `14.00` – `14.42` | Covers `14.00`, `14.10`, `14.20`, `14.22`, `14.23`, `14.40`, and `14.42` (boot/font ranges and `elfldr.elf` boundary). |
| **`kstuff-ng` / `ElKerninoStuff` (`14.xx`)** | `Fenix46/kstuff-ng-14.xx`, `EchoStretch/kstuff-ng`, `ReSo72/kstuff-1440`, `PoxiiTV/kstuff-14.23-fixed` *(Dec 23–26, 2026)* | `14.00` – `14.42` | Community `no-TF` minimal kernel adaptation + alias-L2 timing refinements; linked with master `crt1.o` to eliminate early `SIGILL` before `main` seen on older `14.23` builds. |

---

## 2. Verified Kernel Offset Invariance Table (`crt/kernel.c`)

Direct audit of [`ps5-payload-dev/sdk/crt/kernel.c`](https://github.com/ps5-payload-dev/sdk/blob/master/crt/kernel.c) confirms that **all seven `14.xx` revisions** (`0x14000000`, `0x14100000`, `0x14200000`, `0x14220000`, `0x14230000`, `0x14400000`, `0x14420000`) fall through to a single constant descriptor relative to `KERNEL_ADDRESS_DATA_BASE`:

| Symbol / Struct Field | FW `13.60` (`0x13600000`) | FW `14.00`–`14.42` (`0x14000000`–`0x14420000`) | Delta (`14.xx - 13.60`) |
| :--- | :--- | :--- | :--- |
| `KERNEL_ADDRESS_TEXT_BASE` | `DATA_BASE - 0x0CC0000` | `DATA_BASE - 0x0CE0000` | `-0x20000` (`.data` shift) |
| `KERNEL_ADDRESS_ALLPROC` | `DATA_BASE + 0x28C9E80` | `DATA_BASE + 0x28D9EA0` | `+0x10020` |
| `KERNEL_ADDRESS_SECURITY_FLAGS` | `DATA_BASE + 0x0D9C064` | `DATA_BASE + 0x0DA4064` | `+0x8000` |
| `KERNEL_ADDRESS_ROOTVNODE` | `DATA_BASE + 0x314B510` | `DATA_BASE + 0x315B510` | `+0x10000` |
| `KERNEL_ADDRESS_BUS_DATA_DEVICES` | `DATA_BASE + 0x2098228` | `DATA_BASE + 0x20A8878` | `+0x10650` |
| `KERNEL_OFFSET_VMSPACE_P_ROOT` | `0x1d0` | `0x1d0` | `0x0` (invariant) |
| `KERNEL_OFFSET_VMSPACE_VM_PMAP` | `0x2e8` | `0x2e8` | `0x0` (invariant) |

### Derived Security Flag Offsets (Invariant Across `13.60` and `14.00–14.42`)

* `KERNEL_ADDRESS_TARGETID` = `KERNEL_ADDRESS_SECURITY_FLAGS + 0x09`
* `KERNEL_ADDRESS_QA_FLAGS` = `KERNEL_ADDRESS_SECURITY_FLAGS + 0x24`
* `KERNEL_ADDRESS_UTOKEN_FLAGS` = `KERNEL_ADDRESS_SECURITY_FLAGS + 0x8C`

---

## 3. Defensive Toolchain & Runtime Findings (ISO/IEC 30111 RCA)

1. **`crt1.o` Pre-`main` `SIGILL` Root Cause (`14.23` → `14.42`):** Community relinking fixes (e.g. `kstuff-14.23-fixed`) highlight that linking payloads against older `crt1.o` startup objects triggers `SIGILL` prior to `main()` on `14.23+` ELF loaders. Always build against `ps5-payload-dev/sdk` post-`dfcd88c` so `__kernel_init()` recognizes `0x14230000`–`0x14420000` cleanly rather than returning `-ENOSYS`.
2. **SDK Copy Helper Bounds (`1af8c2c`, `d7782fc`):** `kernel_proc_copyin` and `kernel_proc_copyout` received explicit bounds hardening to prevent length overflow / over-copy across user-kernel boundary helpers.
3. **Dangling Shared-Library Nodes (`c733146`):** Closing dynamically opened libraries in `crt` now unlinks list entries safely to prevent stale list traversal on teardown.
4. **Alias-L2 Timing & Hardware Variance:** Late-December `kstuff-ng` / `ElKerninoStuff` builds (`14.40` / `14.42`) still report hardware/model variance (PS5 Fat / Slim / Pro, Rest Mode sensitivity), reinforcing the need for static preflight verification before testing.

---

## 4. Automated Preflight Verification in This Repository

Run both the C ABI/geometry suite and the Python `14.00–14.42` SDK parity auditor:

```bash
make -C tests run
python3 tools/prospero_fw_auditor.py
python3 -m unittest discover -s tests -v
```

* [`tools/prospero_fw_auditor.py`](tools/prospero_fw_auditor.py) — Deterministic static preflight verifier checking firmware switch completeness (`0x14000000..0x14420000`), `DATA_BASE`-relative offset invariants, `13.60 -> 14.xx` delta constraints, derived flag displacements, and `copyin`/`copyout` bounds-validation logic.
* [`tests/test_prospero_fw_auditor.py`](tests/test_prospero_fw_auditor.py) — Unit tests covering all supported `14.xx` firmware IDs, `13.60` baseline deltas, unsupported firmware `-ENOSYS` rejection, and copy bounds checks.
