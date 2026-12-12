#!/usr/bin/env python3
"""Deterministic WinGet 1.6.0 multi-file manifest generator and verifier for AegisDock.

Generates the 4 official WinGet manifest files under:
    <output-dir>/manifests/j/JHJoonDev/AegisDock/<version>/
without submitting any external PR or touching network sockets.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

PACKAGE_ID = "JHJoonDev.AegisDock"
PUBLISHER = "JHJoonDev"
PACKAGE_NAME = "AegisDock"
MANIFEST_VERSION = "1.6.0"
REPO_URL = "https://github.com/JHJoonDev/aegis-dock"

SHA256_UPPER_RE = re.compile(r"^[0-9A-F]{64}$")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
EMAIL_RE = re.compile(r"(?<![\w.+-])[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,63}\b")
DRIVE_PATH_RE = re.compile(r"(?i)(?<![a-z])[a-z]:[\\/]+[^\r\n\"'`<>|]*")
PROFILE_PATH_RE = re.compile(r"(?i)(?:[a-z]:)?[\\/]+Users[\\/]+[^\\/\s\"'<>]+")


def manifest_dir(output_dir: Path, version: str) -> Path:
    return output_dir / "manifests" / "j" / PUBLISHER / PACKAGE_NAME / version


def expected_installer_url(version: str) -> str:
    return f"{REPO_URL}/releases/download/v{version}/AegisDock-{version}-Setup.exe"


def compute_file_sha256_upper(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().upper()


def render_manifests(version: str, sha256_upper: str) -> dict[str, str]:
    if not SEMVER_RE.match(version):
        raise ValueError(f"Invalid version format: {version}")
    if not SHA256_UPPER_RE.match(sha256_upper):
        raise ValueError("SHA-256 must be 64 uppercase hexadecimal characters")

    url = expected_installer_url(version)

    version_yaml = (
        f"# yaml-language-server: $schema=https://aka.ms/winget-manifest.version.{MANIFEST_VERSION}.schema.json\n"
        f"PackageIdentifier: {PACKAGE_ID}\n"
        f"PackageVersion: {version}\n"
        f"DefaultLocale: en-US\n"
        f"ManifestType: version\n"
        f"ManifestVersion: {MANIFEST_VERSION}\n"
    )

    installer_yaml = (
        f"# yaml-language-server: $schema=https://aka.ms/winget-manifest.installer.{MANIFEST_VERSION}.schema.json\n"
        f"PackageIdentifier: {PACKAGE_ID}\n"
        f"PackageVersion: {version}\n"
        f"InstallerType: inno\n"
        f"Scope: user\n"
        f"UpgradeBehavior: install\n"
        f"Installers:\n"
        f"  - Architecture: x64\n"
        f"    InstallerUrl: {url}\n"
        f"    InstallerSha256: {sha256_upper}\n"
        f"ManifestType: installer\n"
        f"ManifestVersion: {MANIFEST_VERSION}\n"
    )

    en_locale_yaml = (
        f"# yaml-language-server: $schema=https://aka.ms/winget-manifest.defaultLocale.{MANIFEST_VERSION}.schema.json\n"
        f"PackageIdentifier: {PACKAGE_ID}\n"
        f"PackageVersion: {version}\n"
        f"PackageLocale: en-US\n"
        f"Publisher: {PUBLISHER}\n"
        f"PublisherUrl: https://github.com/{PUBLISHER}\n"
        f"PackageName: {PACKAGE_NAME}\n"
        f"PackageUrl: {REPO_URL}\n"
        f"License: MIT\n"
        f"LicenseUrl: {REPO_URL}/blob/main/LICENSE\n"
        f"ShortDescription: Local-only AI Coding Agent Firewall, Rewind time machine, MCP stdio proxy, and native Windows dock.\n"
        f"Description: >-\n"
        f"  AegisDock is a zero-telemetry, zero-network-socket Windows security dock and firewall\n"
        f"  for local AI coding agents. It provides 10-agent permission auditing, MCP & skill\n"
        f"  supply-chain scanning, non-destructive Git pre-push secret/billing protection,\n"
        f"  session-safe cache GC, offline token ledger analytics, .git-untouched CAS Rewind\n"
        f"  snapshots, and a local stdio MCP firewall proxy.\n"
        f"Tags:\n"
        f"  - ai\n"
        f"  - security\n"
        f"  - firewall\n"
        f"  - mcp\n"
        f"  - dock\n"
        f"  - developer-tools\n"
        f"ManifestType: defaultLocale\n"
        f"ManifestVersion: {MANIFEST_VERSION}\n"
    )

    ko_locale_yaml = (
        f"# yaml-language-server: $schema=https://aka.ms/winget-manifest.locale.{MANIFEST_VERSION}.schema.json\n"
        f"PackageIdentifier: {PACKAGE_ID}\n"
        f"PackageVersion: {version}\n"
        f"PackageLocale: ko-KR\n"
        f"Publisher: {PUBLISHER}\n"
        f"PackageName: {PACKAGE_NAME}\n"
        f"ShortDescription: 100% 로컬 AI 코딩 에이전트 방화벽, Rewind 타임머신, MCP stdio 프록시 및 네이티브 Windows 독.\n"
        f"Description: >-\n"
        f"  AegisDock은 네트워크 소켓과 텔레메트리가 전혀 없는 로컬 전용 Windows AI 에이전트 방화벽 및\n"
        f"  네이티브 런처입니다. 10대 AI 에이전트 권한 감사, MCP·스킬 공급망 검사, 비파괴 Git pre-push\n"
        f"  차단, 세션 보호 캐시 정리, 오프라인 토큰 원장, .git 무오염 Rewind 스냅샷, 로컬 stdio MCP\n"
        f"  실시간 방화벽 중계기를 제공합니다.\n"
        f"ManifestType: locale\n"
        f"ManifestVersion: {MANIFEST_VERSION}\n"
    )

    return {
        f"{PACKAGE_ID}.yaml": version_yaml,
        f"{PACKAGE_ID}.installer.yaml": installer_yaml,
        f"{PACKAGE_ID}.locale.en-US.yaml": en_locale_yaml,
        f"{PACKAGE_ID}.locale.ko-KR.yaml": ko_locale_yaml,
    }


def generate_manifests(
    version: str,
    output_dir: Path,
    setup_exe: Path | None = None,
    sha256_override: str | None = None,
) -> Path:
    if sha256_override is not None:
        sha256_upper = sha256_override.strip().upper()
    elif setup_exe is not None and setup_exe.is_file():
        sha256_upper = compute_file_sha256_upper(setup_exe)
    else:
        raise FileNotFoundError(
            f"Setup installer not found and --sha256 not provided: {setup_exe}"
        )

    files = render_manifests(version, sha256_upper)
    target_dir = manifest_dir(output_dir, version)
    target_dir.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        (target_dir / name).write_text(content, encoding="utf-8", newline="\n")
    return target_dir


def _extract_field(text: str, key: str) -> str | None:
    m = re.search(rf"(?m)^\s*{re.escape(key)}:\s*(.+?)\s*$", text)
    return m.group(1).strip() if m else None


def verify_manifests(
    version: str,
    output_dir: Path,
    setup_exe: Path | None = None,
    expected_sha256: str | None = None,
) -> list[str]:
    """Return a list of verification error messages (empty list means PASS)."""
    errors: list[str] = []
    target_dir = manifest_dir(output_dir, version)
    expected_files = [
        f"{PACKAGE_ID}.yaml",
        f"{PACKAGE_ID}.installer.yaml",
        f"{PACKAGE_ID}.locale.en-US.yaml",
        f"{PACKAGE_ID}.locale.ko-KR.yaml",
    ]

    contents: dict[str, str] = {}
    for fname in expected_files:
        fpath = target_dir / fname
        if not fpath.is_file():
            errors.append(f"Missing required manifest file: {fname}")
            continue
        text = fpath.read_text(encoding="utf-8")
        contents[fname] = text

        if _extract_field(text, "ManifestVersion") != MANIFEST_VERSION:
            errors.append(f"{fname}: ManifestVersion must be {MANIFEST_VERSION}")
        if _extract_field(text, "PackageIdentifier") != PACKAGE_ID:
            errors.append(f"{fname}: PackageIdentifier must be {PACKAGE_ID}")
        if _extract_field(text, "PackageVersion") != version:
            errors.append(f"{fname}: PackageVersion mismatch (expected {version})")

        if EMAIL_RE.search(text):
            errors.append(f"{fname}: personal email address detected")
        if DRIVE_PATH_RE.search(text) or PROFILE_PATH_RE.search(text):
            errors.append(f"{fname}: personal local path detected")

    inst = contents.get(f"{PACKAGE_ID}.installer.yaml")
    if inst is not None:
        url = _extract_field(inst, "InstallerUrl")
        if url != expected_installer_url(version):
            errors.append(
                f"installer.yaml: InstallerUrl mismatch (got {url!r}, expected {expected_installer_url(version)!r})"
            )
        sha = _extract_field(inst, "InstallerSha256") or ""
        if not SHA256_UPPER_RE.match(sha):
            errors.append("installer.yaml: InstallerSha256 must be 64 uppercase hex chars")
        else:
            if expected_sha256 is not None and sha != expected_sha256.strip().upper():
                errors.append("installer.yaml: InstallerSha256 does not match --sha256")
            if setup_exe is not None and setup_exe.is_file():
                actual = compute_file_sha256_upper(setup_exe)
                if sha != actual:
                    errors.append(
                        f"installer.yaml: InstallerSha256 ({sha}) != setup_exe SHA-256 ({actual})"
                    )
        if _extract_field(inst, "InstallerType") != "inno":
            errors.append("installer.yaml: InstallerType must be inno")
        if _extract_field(inst, "Scope") != "user":
            errors.append("installer.yaml: Scope must be user")
        if _extract_field(inst, "UpgradeBehavior") != "install":
            errors.append("installer.yaml: UpgradeBehavior must be install")

    en = contents.get(f"{PACKAGE_ID}.locale.en-US.yaml")
    if en is not None:
        if _extract_field(en, "License") != "MIT":
            errors.append("locale.en-US.yaml: License must be MIT")
        if _extract_field(en, "Publisher") != PUBLISHER:
            errors.append(f"locale.en-US.yaml: Publisher must be {PUBLISHER}")
        if _extract_field(en, "PackageName") != PACKAGE_NAME:
            errors.append(f"locale.en-US.yaml: PackageName must be {PACKAGE_NAME}")

    ko = contents.get(f"{PACKAGE_ID}.locale.ko-KR.yaml")
    if ko is not None:
        if _extract_field(ko, "PackageLocale") != "ko-KR":
            errors.append("locale.ko-KR.yaml: PackageLocale must be ko-KR")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate and verify WinGet 1.6.0 manifests for AegisDock."
    )
    parser.add_argument("--version", default="0.4.0", help="Release version (default: 0.4.0)")
    parser.add_argument(
        "--setup-exe",
        type=Path,
        default=None,
        help="Path to AegisDock-<ver>-Setup.exe (default: dist/AegisDock-<ver>-Setup.exe)",
    )
    parser.add_argument(
        "--sha256",
        default=None,
        help="Optional 64-char SHA-256 hex override instead of reading --setup-exe",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("dist/winget"),
        help="Root output directory (default: dist/winget)",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify manifests after generation (or verify existing manifests if setup-exe and --sha256 are absent)",
    )
    args = parser.parse_args(argv)

    setup_exe = args.setup_exe or Path(f"dist/AegisDock-{args.version}-Setup.exe")
    can_generate = args.sha256 is not None or setup_exe.is_file()

    if can_generate:
        out_dir = generate_manifests(
            version=args.version,
            output_dir=args.output_dir,
            setup_exe=setup_exe if setup_exe.is_file() else None,
            sha256_override=args.sha256,
        )
        print(f"Generated WinGet {MANIFEST_VERSION} manifests in: {out_dir}")
    elif not args.verify:
        print(
            f"ERROR: Setup installer not found ({setup_exe}) and --sha256 not provided.",
            file=sys.stderr,
        )
        return 2

    if args.verify:
        errs = verify_manifests(
            version=args.version,
            output_dir=args.output_dir,
            setup_exe=setup_exe if setup_exe.is_file() else None,
            expected_sha256=args.sha256,
        )
        if errs:
            for e in errs:
                print(f"FAIL: {e}", file=sys.stderr)
            return 1
        print(f"Verified WinGet {MANIFEST_VERSION} manifests: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
