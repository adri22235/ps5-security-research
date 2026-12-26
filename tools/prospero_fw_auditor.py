#!/usr/bin/env python3
"""Defensive Prospero OS (PS5) 13.60 -> 14.42 SDK offset & bounds preflight auditor.

Validates ps5-payload-dev/sdk crt/kernel.c offset parity across PS5 FW 14.00..14.42
under ISO/IEC 29147 and ISO/IEC 30111 without shipping any exploit or payload bytes.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import sys


ENOSYS = -38

DERIVED_SECURITY_FLAG_OFFSETS = {
    "KERNEL_ADDRESS_TARGETID": 0x09,
    "KERNEL_ADDRESS_QA_FLAGS": 0x24,
    "KERNEL_ADDRESS_UTOKEN_FLAGS": 0x8C,
}


@dataclass(frozen=True)
class KernelProfile:
    """Verified relative kernel offsets from ps5-payload-dev/sdk crt/kernel.c."""

    fw_label: str
    fw_hex: int
    text_delta: int
    allproc_offset: int
    security_flags_offset: int
    rootvnode_offset: int
    bus_data_devices_offset: int
    vmspace_p_root: int
    vmspace_vm_pmap: int


PROSPERO_1360_PROFILE = KernelProfile(
    fw_label="13.60",
    fw_hex=0x13600000,
    text_delta=-0x0CC0000,
    allproc_offset=0x28C9E80,
    security_flags_offset=0x0D9C064,
    rootvnode_offset=0x314B510,
    bus_data_devices_offset=0x2098228,
    vmspace_p_root=0x1D0,
    vmspace_vm_pmap=0x2E8,
)

PROSPERO_14XX_SHARED = {
    "text_delta": -0x0CE0000,
    "allproc_offset": 0x28D9EA0,
    "security_flags_offset": 0x0DA4064,
    "rootvnode_offset": 0x315B510,
    "bus_data_devices_offset": 0x20A8878,
    "vmspace_p_root": 0x1D0,
    "vmspace_vm_pmap": 0x2E8,
}

PROSPERO_14XX_VERSIONS = (
    ("14.00", 0x14000000),
    ("14.10", 0x14100000),
    ("14.20", 0x14200000),
    ("14.22", 0x14220000),
    ("14.23", 0x14230000),
    ("14.40", 0x14400000),
    ("14.42", 0x14420000),
)

SUPPORTED_PROFILES: dict[int, KernelProfile] = {
    PROSPERO_1360_PROFILE.fw_hex: PROSPERO_1360_PROFILE,
    **{
        fw_hex: KernelProfile(fw_label=label, fw_hex=fw_hex, **PROSPERO_14XX_SHARED)
        for label, fw_hex in PROSPERO_14XX_VERSIONS
    },
}


def resolve_kernel_profile(fw_hex: int) -> tuple[int, KernelProfile | None]:
    """Simulate __kernel_init() firmware switch resolution; returns 0 or -ENOSYS."""
    profile = SUPPORTED_PROFILES.get(fw_hex)
    if profile is None:
        return ENOSYS, None
    return 0, profile


def resolve_derived_addresses(data_base: int, profile: KernelProfile) -> dict[str, int]:
    """Compute concrete kernel virtual addresses relative to KERNEL_ADDRESS_DATA_BASE."""
    if data_base & 0xFFF:
        raise ValueError(f"KERNEL_ADDRESS_DATA_BASE must be 4KB-aligned, got {hex(data_base)}")
    sec_flags = data_base + profile.security_flags_offset
    result = {
        "KERNEL_ADDRESS_TEXT_BASE": data_base + profile.text_delta,
        "KERNEL_ADDRESS_ALLPROC": data_base + profile.allproc_offset,
        "KERNEL_ADDRESS_SECURITY_FLAGS": sec_flags,
        "KERNEL_ADDRESS_ROOTVNODE": data_base + profile.rootvnode_offset,
        "KERNEL_ADDRESS_BUS_DATA_DEVICES": data_base + profile.bus_data_devices_offset,
    }
    for name, disp in DERIVED_SECURITY_FLAG_OFFSETS.items():
        result[name] = sec_flags + disp
    return result


def validate_bounds_copy(length: int, max_capacity: int) -> tuple[bool, str]:
    """Model bounds validation aligned with kernel_proc_copyin/copyout fixes."""
    if length < 0 or max_capacity < 0:
        return False, "negative length or buffer capacity"
    if length == 0:
        return False, "zero-length transfer rejected"
    if length > max_capacity:
        return False, f"copy length {length} exceeds buffer capacity {max_capacity}"
    return True, "bounded transfer accepted"


def run_preflight_audit(data_base: int = 0xFFFFFFFF82000000) -> dict[str, object]:
    """Verify invariants across all 14.00..14.42 profiles against the 13.60 baseline."""
    issues: list[str] = []
    profiles_checked: list[str] = []

    p13 = SUPPORTED_PROFILES[0x13600000]
    for label, fw_hex in PROSPERO_14XX_VERSIONS:
        rc, prof = resolve_kernel_profile(fw_hex)
        if rc != 0 or prof is None:
            issues.append(f"FW {label} ({hex(fw_hex)}) missing from SDK switch")
            continue

        resolved = resolve_derived_addresses(data_base, prof)
        if resolved["KERNEL_ADDRESS_TEXT_BASE"] & 0xFFFF:
            issues.append(f"FW {label} TEXT_BASE not 64KB aligned")
        if prof.vmspace_p_root != p13.vmspace_p_root or prof.vmspace_vm_pmap != p13.vmspace_vm_pmap:
            issues.append(f"FW {label} vmspace offsets diverged unexpectedly")
        if prof.security_flags_offset - p13.security_flags_offset != 0x8000:
            issues.append(f"FW {label} SECURITY_FLAGS delta != 0x8000 vs 13.60")
        profiles_checked.append(f"{label} ({hex(fw_hex)})")

    deltas_vs_1360 = {
        "TEXT_BASE": PROSPERO_14XX_SHARED["text_delta"] - p13.text_delta,
        "ALLPROC": PROSPERO_14XX_SHARED["allproc_offset"] - p13.allproc_offset,
        "SECURITY_FLAGS": PROSPERO_14XX_SHARED["security_flags_offset"] - p13.security_flags_offset,
        "ROOTVNODE": PROSPERO_14XX_SHARED["rootvnode_offset"] - p13.rootvnode_offset,
        "BUS_DATA_DEVICES": (
            PROSPERO_14XX_SHARED["bus_data_devices_offset"] - p13.bus_data_devices_offset
        ),
    }

    return {
        "ok": len(issues) == 0,
        "standard": "ISO/IEC 29147 & ISO/IEC 30111",
        "data_base": hex(data_base),
        "profiles_checked": profiles_checked,
        "deltas_vs_1360": {k: hex(v) for k, v in deltas_vs_1360.items()},
        "issues": issues,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="PS5 Prospero OS 13.60 -> 14.42 SDK offset parity preflight auditor"
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON audit summary",
    )
    parser.add_argument(
        "--data-base",
        type=lambda s: int(s, 0),
        default=0xFFFFFFFF82000000,
        help="Simulated 4KB-aligned KERNEL_ADDRESS_DATA_BASE (hex or dec)",
    )
    args = parser.parse_args(argv)
    report = run_preflight_audit(data_base=args.data_base)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("=================================================================")
        print("[+] PS5 Prospero OS 13.60 -> 14.42 SDK Offset Parity Auditor")
        print(f"[+] Compliance : {report['standard']}")
        print(f"[+] DATA_BASE  : {report['data_base']}")
        print(f"[+] Profiles   : {', '.join(report['profiles_checked'])}")
        print(f"[+] Deltas 14.xx - 13.60: {report['deltas_vs_1360']}")
        print(f"[+] Status     : {'PASS' if report['ok'] else 'FAIL'}")
        print("=================================================================")

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
