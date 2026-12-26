"""Unit tests for PS5 Prospero OS 13.60 -> 14.42 SDK offset & bounds preflight auditor."""

import unittest

from tools.prospero_fw_auditor import (
    ENOSYS,
    PROSPERO_14XX_VERSIONS,
    resolve_derived_addresses,
    resolve_kernel_profile,
    run_preflight_audit,
    validate_bounds_copy,
)


class TestProsperoFirmwareAuditor(unittest.TestCase):
    """Verify Prospero OS 14.00..14.42 offset invariants and defensive checks."""

    def test_all_14xx_versions_share_unified_layout(self) -> None:
        base_code, p1400 = resolve_kernel_profile(0x14000000)
        self.assertEqual(base_code, 0)
        assert p1400 is not None

        for label, fw_hex in PROSPERO_14XX_VERSIONS:
            with self.subTest(firmware=label):
                rc, prof = resolve_kernel_profile(fw_hex)
                self.assertEqual(rc, 0)
                assert prof is not None
                self.assertEqual(prof.text_delta, p1400.text_delta)
                self.assertEqual(prof.allproc_offset, p1400.allproc_offset)
                self.assertEqual(prof.security_flags_offset, p1400.security_flags_offset)
                self.assertEqual(prof.rootvnode_offset, p1400.rootvnode_offset)
                self.assertEqual(prof.bus_data_devices_offset, p1400.bus_data_devices_offset)
                self.assertEqual(prof.vmspace_p_root, 0x1D0)
                self.assertEqual(prof.vmspace_vm_pmap, 0x2E8)

    def test_1442_resolved_derived_flags(self) -> None:
        rc, p1442 = resolve_kernel_profile(0x14420000)
        self.assertEqual(rc, 0)
        assert p1442 is not None

        addrs = resolve_derived_addresses(0xFFFFFFFF82000000, p1442)
        sec = addrs["KERNEL_ADDRESS_SECURITY_FLAGS"]
        self.assertEqual(addrs["KERNEL_ADDRESS_TEXT_BASE"], 0xFFFFFFFF81320000)
        self.assertEqual(addrs["KERNEL_ADDRESS_TARGETID"], sec + 0x09)
        self.assertEqual(addrs["KERNEL_ADDRESS_QA_FLAGS"], sec + 0x24)
        self.assertEqual(addrs["KERNEL_ADDRESS_UTOKEN_FLAGS"], sec + 0x8C)

    def test_unaligned_data_base_rejected(self) -> None:
        _, p1442 = resolve_kernel_profile(0x14420000)
        assert p1442 is not None
        with self.assertRaises(ValueError):
            resolve_derived_addresses(0xFFFFFFFF82000001, p1442)

    def test_unknown_firmware_returns_enosys(self) -> None:
        rc, prof = resolve_kernel_profile(0x15000000)
        self.assertEqual(rc, ENOSYS)
        self.assertIsNone(prof)

    def test_bounds_copy_guard(self) -> None:
        self.assertEqual(validate_bounds_copy(64, 128), (True, "bounded transfer accepted"))
        self.assertFalse(validate_bounds_copy(0, 128)[0])
        self.assertFalse(validate_bounds_copy(256, 128)[0])
        self.assertFalse(validate_bounds_copy(-1, 128)[0])

    def test_full_preflight_audit_passes(self) -> None:
        report = run_preflight_audit()
        self.assertTrue(report["ok"], msg=report["issues"])
        self.assertEqual(len(report["profiles_checked"]), 7)
        self.assertEqual(report["deltas_vs_1360"]["SECURITY_FLAGS"], "0x8000")
        self.assertEqual(report["deltas_vs_1360"]["ROOTVNODE"], "0x10000")


if __name__ == "__main__":
    unittest.main()
