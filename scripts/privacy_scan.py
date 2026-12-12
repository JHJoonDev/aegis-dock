#!/usr/bin/env python3
"""Check Git's tracked + nonignored candidates without printing matched private data.

Run from any directory. Optional --private-rules points to a LOCAL, ignored JSON
file: {"terms": ["private alias", "personal application name", "personal name"]}.
Only generic, narrowly scoped exceptions belong in privacy_allowlist.json.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import zlib

ROOT = Path(__file__).resolve().parents[1]
LIMIT = 2 * 1024 * 1024
PATTERNS = {
    "email": re.compile(r"(?<![\w.+-])[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,63}\b"),
    "profile-path": re.compile(r"(?i)(?:[a-z]:)?[\\/]+Users[\\/]+[^\\/\s\"'<>]+"),
    "absolute-drive-path": re.compile(r"(?i)(?<![a-z])[a-z]:[\\/]+[^\r\n\"'`<>|]*"),
    "account-label": re.compile(r"(?i)(?:codex|claude)[-_ ]?(?:account|accounts|계정)\s*[:=/#\\-]?\s*[\w@.-]+"),
    "machine-label": re.compile(r"(?i)(?:computername|machine_name|hostname)\s*[:=]\s*[\w.-]+"),
    "window-dump": re.compile(r"(?:RDIconWnd|RDTitleWnd|ROCKETDOCK):(?:0x[0-9a-fA-F]+|\d{3,}):[-\d,]+"),
    "registry-dump": re.compile(r"(?im)^Windows Registry Editor Version|^\[HKEY_|^\s*\d+-(?:Command|WorkingDirectory|FileName|Title)\s*="),
    "named-person": re.compile(r"(?:작성자|담당자|성명|이름)\s*[:=]\s*[가-힣]{2,4}(?![가-힣])"),
}


def candidate_files() -> list[Path]:
    result = subprocess.run(
        ["git", "-c", "core.quotepath=false", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=ROOT, check=True, capture_output=True,
    )
    return [ROOT / os.fsdecode(p) for p in sorted(set(result.stdout.split(b"\0"))) if p]


GENERIC_PARENT_NAMES = {
    "users", "home", "root", "var", "tmp", "temp", "opt", "mnt", "srv", "etc",
    "work", "workspace", "workspaces", "runner", "runners", "actions",
    "github", "git", "repos", "repo", "projects", "project", "dev", "code",
    "src", "source", "sources", "build", "builds", "ci", "scratch", "sandbox",
    "test", "tests", "agents", "agent", "apps", "app", "desktop", "documents",
    "downloads", "local", "public", "shared", "brain", "openbot",
    "program files", "program files (x86)", "programdata", "appdata",
    "runneradmin", "actions-runner", "github-runner", "roaming", "antigravity",
}


def local_terms(extra: Path | None, root: Path = ROOT) -> set[str]:
    """Environment + optional ignored inventory; never put these values in output."""
    auto_terms = {os.environ.get("COMPUTERNAME", ""), os.environ.get("USERNAME", "")}
    # Machine-specific parent directory names are checked, excluding generic OS/CI/workspace segments
    # and the repository's own folder name (e.g. GitHub Actions checks out into <work>/<repo>/<repo>).
    repo_self = root.name.casefold()
    auto_terms.update(p.name for p in root.parents if len(p.name) >= 3)
    terms = {
        v.casefold()
        for v in auto_terms
        if len(v.strip()) >= 3
        and v.casefold() not in GENERIC_PARENT_NAMES
        and v.casefold() != repo_self
    }
    if extra:
        terms.update(
            v.casefold()
            for v in json.loads(extra.read_text(encoding="utf-8"))["terms"]
            if len(v.strip()) >= 3
        )
    return terms


def png_metadata(data: bytes) -> list[tuple[str, bytes]]:
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("invalid PNG signature")
    result = []
    offset = 8
    while offset + 12 <= len(data):
        length = int.from_bytes(data[offset:offset + 4], "big")
        tag = data[offset + 4:offset + 8]
        end = offset + 12 + length
        if end > len(data):
            raise ValueError("truncated PNG chunk")
        payload = data[offset + 8:end - 4]
        if tag == b"tEXt":
            result.append(("png-text", payload))
        elif tag == b"zTXt":
            _, rest = payload.split(b"\0", 1)
            if not rest or rest[0] != 0:
                raise ValueError("unsupported PNG text compression")
            result.append(("png-text", inflate(rest[1:])))
        elif tag == b"iTXt":
            _, rest = payload.split(b"\0", 1)
            if len(rest) < 2 or rest[0] not in (0, 1) or rest[1] != 0:
                raise ValueError("invalid PNG international text")
            compressed, rest = rest[0], rest[2:]
            _, _, text = rest.split(b"\0", 2)
            result.append(("png-text", inflate(text) if compressed else text))
        elif tag == b"eXIf":
            result.append(("image-exif", payload))
        offset = end
        if tag == b"IEND":
            if offset != len(data):
                raise ValueError("unexpected PNG trailing bytes")
            return result
    raise ValueError("missing PNG end")


def inflate(data: bytes) -> bytes:
    decoder = zlib.decompressobj()
    result = decoder.decompress(data, LIMIT + 1)
    if len(result) > LIMIT or decoder.unconsumed_tail or not decoder.eof:
        raise ValueError("invalid or oversized compressed metadata")
    return result


def image_metadata(data: bytes, suffix: str) -> list[tuple[str, bytes]]:
    if suffix == ".png":
        return png_metadata(data)
    if len(data) < 6 or data[:4] != b"\0\0\1\0":
        raise ValueError("invalid ICO header")
    count = int.from_bytes(data[4:6], "little")
    if count == 0 or 6 + count * 16 > len(data):
        raise ValueError("invalid ICO directory")
    result = []
    for index in range(count):
        start = 6 + index * 16
        length, offset = struct.unpack_from("<II", data, start + 8)
        if offset < 6 + count * 16 or offset + length > len(data):
            raise ValueError("invalid ICO frame bounds")
        payload = data[offset:offset + length]
        if payload.startswith(b"\x89PNG"):
            result.extend(png_metadata(payload))
        else:
            result.append(("ico-bitmap", payload))
    return result


def font_metadata(data: bytes) -> list[str]:
    """Read SFNT name records, including licenses and build machine metadata."""
    if len(data) < 12 or data[:4] not in (b"\x00\x01\x00\x00", b"OTTO", b"true"):
        raise ValueError("unsupported font container")
    tables = struct.unpack_from(">H", data, 4)[0]
    if 12 + tables * 16 > len(data):
        raise ValueError("invalid font directory")
    for i in range(tables):
        tag, _, offset, length = struct.unpack_from(">4sIII", data, 12 + i * 16)
        if tag != b"name":
            continue
        table = data[offset:offset + length]
        if len(table) != length or length < 6:
            raise ValueError("invalid font names")
        _, count, storage = struct.unpack_from(">HHH", table)
        result = []
        for j in range(count):
            platform, _, _, _, size, start = struct.unpack_from(">HHHHHH", table, 6 + j * 12)
            raw = table[storage + start:storage + start + size]
            if len(raw) != size:
                raise ValueError("invalid font name bounds")
            result.append(raw.decode("utf-16-be" if platform in (0, 3) else "mac_roman", errors="replace"))
        return result
    return []


def gif_metadata(data: bytes) -> list[bytes]:
    """Validate GIF87a/GIF89a container and extract comment/plain-text/application extension blocks."""
    if len(data) < 14 or not data.startswith((b"GIF87a", b"GIF89a")):
        raise ValueError("invalid GIF header")
    offset = 13
    lsd_packed = data[10]
    if lsd_packed & 0x80:
        offset += 3 * (1 << ((lsd_packed & 0x07) + 1))
    if offset > len(data):
        raise ValueError("truncated GIF global color table")
    blocks: list[bytes] = []
    while offset < len(data):
        introducer = data[offset]
        offset += 1
        if introducer == 0x3B:  # Trailer
            return blocks
        if introducer == 0x2C:  # Image Descriptor + LZW raster sub-blocks
            if offset + 9 > len(data):
                raise ValueError("truncated GIF image descriptor")
            packed = data[offset + 8]
            offset += 9
            if packed & 0x80:
                offset += 3 * (1 << ((packed & 0x07) + 1))
            if offset >= len(data):
                raise ValueError("truncated GIF LZW header")
            offset += 1  # LZW minimum code size
            while offset < len(data):
                size = data[offset]
                offset += 1
                if size == 0:
                    break
                if offset + size > len(data):
                    raise ValueError("truncated GIF image sub-block")
                offset += size
            continue
        if introducer == 0x21:  # Extension block
            if offset >= len(data):
                raise ValueError("truncated GIF extension")
            label = data[offset]
            offset += 1
            chunks = []
            while offset < len(data):
                size = data[offset]
                offset += 1
                if size == 0:
                    break
                if offset + size > len(data):
                    raise ValueError("truncated GIF extension sub-block")
                chunks.append(data[offset:offset + size])
                offset += size
            if label in (0xFE, 0xFF, 0x01) and chunks:
                blocks.append(b"".join(chunks))
            continue
        raise ValueError(f"unexpected GIF block 0x{introducer:02x}")
    raise ValueError("missing GIF trailer")


def inspect_text(text: str, terms: set[str]) -> list[tuple[int, str, str]]:
    found = []
    for line, value in enumerate(text.splitlines(), 1):
        for kind, pattern in PATTERNS.items():
            for match in pattern.finditer(value):
                # A generic example elsewhere on the line must not exempt a
                # different absolute path or address on that same line.
                candidate = match.group(0) if kind in ("email", "profile-path", "absolute-drive-path") else value
                found.append((line, kind, candidate))
        folded = value.casefold()
        if any(re.search(r"(?<!\w)" + re.escape(term) + r"(?!\w)", folded) for term in terms):
            found.append((line, "local-private-term", value))
    return found


def scan_file(path: Path, terms: set[str]) -> list[tuple[int, str, str]]:
    relative = path.relative_to(ROOT).as_posix()
    if relative.startswith(("analysis-work/", "dist/", "target/", "tools/rea/")):
        return [(0, "private-or-build-artifact", "")]
    if (path.name.startswith(".env") or path.suffix.lower() in (".reg", ".pem", ".key")
            or path.name in ("auth.json", "frames.csv", "results.json")
            or path.name.endswith(".geometry.json")
            or re.search(r"(?:rocketdock_rest|^f\d{4}\.png$)", path.name, re.I)):
        return [(0, "private-or-credential-artifact", "")]
    if path.is_symlink():
        return [(0, "symlink-review", "")]
    data = path.read_bytes()
    suffix = path.suffix.lower()
    if suffix in (".pyc", ".pyo", ".exe", ".dll", ".pdb"):
        return [(0, "generated-binary", "")]
    if suffix in (".png", ".ico"):
        found = []
        for kind, raw in image_metadata(data, suffix):
            if kind == "image-exif":
                found.append((0, kind, ""))
            found.extend(inspect_text(raw.decode("utf-8", errors="replace"), terms))
            found.extend(inspect_text(raw.decode("utf-16-le", errors="replace"), terms))
        return found
    if suffix in (".ttf", ".otf"):
        return inspect_text("\n".join(font_metadata(data)), terms)
    if suffix == ".gif":
        found = []
        for block in gif_metadata(data):
            found.extend(inspect_text(block.decode("utf-8", errors="replace"), terms))
        return found
    if suffix == ".mp4":
        if len(data) < 12 or data[4:8] != b"ftyp":
            raise ValueError("invalid MP4 container")
        ascii_runs = re.findall(rb"[\x20-\x7e]{8,}", data)
        return inspect_text("\n".join(r.decode("ascii", errors="ignore") for r in ascii_runs), terms)
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return inspect_text(data.decode("utf-16"), terms)
    if b"\0" in data:
        return [(0, "unknown-binary-review", "")]
    return inspect_text(data.decode("utf-8-sig"), terms)


def allowed(path: str, kind: str, value: str, rules: list[dict]) -> bool:
    return any(rule.get("reason") and fnmatch.fnmatchcase(path, rule["path"])
               and kind == rule["kind"] and re.search(rule["pattern"], value)
               for rule in rules)


def self_test() -> None:
    private_path = "Z:" + "/" + "Users/Example/private"
    assert {x[1] for x in inspect_text(private_path, set())} == {"profile-path", "absolute-drive-path"}
    assert inspect_text("sample" + "@" + "example.invalid", set())[0][1] == "email"
    assert inspect_text("private-alias", {"private-alias"})[0][1] == "local-private-term"
    assert inspect_text("RDIconWnd:" + "1234:1,2,3,4", set())[0][1] == "window-dump"
    def chunk(tag: bytes, payload: bytes) -> bytes:
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", zlib.crc32(tag + payload))
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"zTXt", b"key\0\0" + zlib.compress(private_path.encode())) + chunk(b"IEND", b"")
    assert b"Users" in png_metadata(png)[0][1]
    ico = b"\0\0\1\0\1\0" + b"\x01\x01\0\0\1\0\x20\0" + struct.pack("<II", len(png), 22) + png
    assert image_metadata(ico, ".ico") == png_metadata(png)
    exif_png = b"\x89PNG\r\n\x1a\n" + chunk(b"eXIf", b"synthetic") + chunk(b"IEND", b"")
    assert png_metadata(exif_png)[0][0] == "image-exif"
    comment = private_path.encode()
    gif = b"GIF89a\x01\x00\x01\x00\x00\x00\x00\x21\xfe" + bytes([len(comment)]) + comment + b"\x00\x3b"
    assert b"Users" in gif_metadata(gif)[0]
    assert not allowed("src/real.rs", "profile-path", private_path, [])
    assert inspect_text("name = safe", set()) == []
    assert allowed("tests/demo.rs", "absolute-drive-path", private_path,
                   [{"path": "tests/*", "kind": "absolute-drive-path", "pattern": "Example", "reason": "synthetic"}])
    ci_terms = local_terms(None, Path(*("Users", "runner", "Agents", "scratch", "aegis-dock")))
    assert not ({"users", "runner", "agents", "scratch"} & ci_terms)
    custom_terms = local_terms(None, Path(*("CustomPrivateOwner", "MyWorkspace", "aegis-dock")))
    assert "customprivateowner" in custom_terms
    gha_terms = local_terms(None, Path(*("a", "aegis-dock", "aegis-dock")))
    assert "aegis-dock" not in gha_terms and "runneradmin" not in gha_terms
    print("privacy_scan self-test: PASS")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allowlist", type=Path, default=ROOT / "scripts/privacy_allowlist.json")
    parser.add_argument("--private-rules", type=Path)
    parser.add_argument("--json", type=Path, help="write redacted findings to an ignored local path")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    rules = json.loads(args.allowlist.read_text(encoding="utf-8"))["rules"]
    terms = local_terms(args.private_rules)
    findings = []
    paths = candidate_files()
    for path in paths:
        if not path.exists() and not path.is_symlink():
            continue
        relative = path.relative_to(ROOT).as_posix()
        try:
            for line, kind, value in scan_file(path, terms):
                if not allowed(relative, kind, value, rules):
                    findings.append({"path": relative, "line": line, "kind": kind})
        except (OSError, ValueError, UnicodeError, struct.error, KeyError, zlib.error):
            findings.append({"path": relative, "line": 0, "kind": "unreadable-or-invalid-file"})
    result = {"status": "FAIL" if findings else "PASS", "candidate_files": len(paths), "findings": findings}
    if args.json:
        args.json.write_text(json.dumps(result, indent=2), encoding="utf-8")
    for finding in findings:
        print("{path}:{line}: {kind}".format(**finding))
    print(f"privacy_scan: {result['status']} ({len(paths)} candidates, {len(findings)} findings)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
