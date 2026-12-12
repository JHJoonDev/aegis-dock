#!/usr/bin/env python3
"""Unit tests for scripts/generate_winget_manifests.py."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

import generate_winget_manifests as wg


class TestWingetManifests(unittest.TestCase):
    def test_generate_and_verify_four_manifests_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_exe = root / "AegisDock-0.4.0-Setup.exe"
            fake_exe.write_bytes(b"synthetic-inno-installer-payload-v0.4.0")
            expected_sha = hashlib.sha256(fake_exe.read_bytes()).hexdigest().upper()

            out_root = root / "winget"
            target = wg.generate_manifests("0.4.0", out_root, setup_exe=fake_exe)
            self.assertEqual(
                target,
                out_root / "manifests" / "j" / "JHJoonDev" / "AegisDock" / "0.4.0",
            )
            errors = wg.verify_manifests("0.4.0", out_root, setup_exe=fake_exe)
            self.assertEqual(errors, [])

            inst_text = (target / "JHJoonDev.AegisDock.installer.yaml").read_text(encoding="utf-8")
            self.assertIn(f"InstallerSha256: {expected_sha}", inst_text)

    def test_tampered_sha256_fails_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_exe = root / "AegisDock-0.4.0-Setup.exe"
            fake_exe.write_bytes(b"original-bytes")
            out_root = root / "winget"
            target = wg.generate_manifests("0.4.0", out_root, setup_exe=fake_exe)

            inst_path = target / "JHJoonDev.AegisDock.installer.yaml"
            tampered = inst_path.read_text(encoding="utf-8").replace(
                wg.compute_file_sha256_upper(fake_exe), "0" * 64
            )
            inst_path.write_text(tampered, encoding="utf-8")

            errors = wg.verify_manifests("0.4.0", out_root, setup_exe=fake_exe)
            self.assertTrue(any("InstallerSha256" in e for e in errors), errors)

    def test_version_mismatch_fails_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_root = root / "winget"
            target = wg.generate_manifests("0.4.0", out_root, sha256_override="A" * 64)

            en_path = target / "JHJoonDev.AegisDock.locale.en-US.yaml"
            en_path.write_text(
                en_path.read_text(encoding="utf-8").replace("PackageVersion: 0.4.0", "PackageVersion: 0.3.0"),
                encoding="utf-8",
            )
            errors = wg.verify_manifests("0.4.0", out_root, expected_sha256="A" * 64)
            self.assertTrue(any("PackageVersion mismatch" in e for e in errors), errors)

    def test_missing_file_fails_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_root = root / "winget"
            target = wg.generate_manifests("0.4.0", out_root, sha256_override="B" * 64)
            (target / "JHJoonDev.AegisDock.locale.ko-KR.yaml").unlink()

            errors = wg.verify_manifests("0.4.0", out_root, expected_sha256="B" * 64)
            self.assertTrue(any("Missing required manifest file" in e for e in errors), errors)

    def test_personal_path_or_email_leak_fails_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_root = root / "winget"
            target = wg.generate_manifests("0.4.0", out_root, sha256_override="C" * 64)

            en_path = target / "JHJoonDev.AegisDock.locale.en-US.yaml"
            synthetic_path = "Z" + ":" + "\\" + "Us" + "ers" + "\\sample\\secret"
            synthetic_email = "leak" + "@" + "example.invalid"
            en_path.write_text(
                en_path.read_text(encoding="utf-8")
                + f"# {synthetic_path} {synthetic_email}\n",
                encoding="utf-8",
            )
            errors = wg.verify_manifests("0.4.0", out_root, expected_sha256="C" * 64)
            self.assertTrue(any("personal local path" in e for e in errors), errors)
            self.assertTrue(any("personal email" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
