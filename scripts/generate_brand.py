"""Render our original SVG to Windows icons and local review previews. Python 3.11+."""
from __future__ import annotations

import argparse
import io
import os
from pathlib import Path
import struct
import xml.etree.ElementTree as ET

from PIL import Image, ImageDraw, ImageFont
import resvg_py

ROOT = Path(__file__).resolve().parent.parent
SIZES = (16, 20, 24, 32, 48, 64, 128, 256)
NS = "{http://www.w3.org/2000/svg}"


def raster(svg: str, size: int) -> Image.Image:
    png = resvg_py.svg_to_bytes(svg_string=svg, width=size, height=size, skip_system_fonts=True)
    return Image.open(io.BytesIO(png)).convert("RGBA")


def tray_svg(source: str, color: str) -> str:
    root = ET.fromstring(source)
    for child in list(root):
        if child.tag != NS + "g":
            root.remove(child)
    root.set("viewBox", "32 32 192 192")
    for shape in root.iter(NS + "rect"):
        shape.set("fill", color)
    return ET.tostring(root, encoding="unicode")


def write_ico(path: Path, svg: str) -> None:
    # PNG entries are supported by our Windows 11 target, including the 256 frame.
    payloads = []
    for size in SIZES:
        stream = io.BytesIO()
        raster(svg, size).save(stream, format="PNG", compress_level=9)
        payloads.append(stream.getvalue())
    offset = 6 + len(SIZES) * 16
    directory = bytearray(struct.pack("<HHH", 0, 1, len(SIZES)))
    for size, payload in zip(SIZES, payloads):
        dimension = 0 if size == 256 else size
        directory.extend(struct.pack("<BBBBHHII", dimension, dimension, 0, 0, 1, 32, len(payload), offset))
        offset += len(payload)
    path.write_bytes(directory + b"".join(payloads))
    verify_ico(path)


def verify_ico(path: Path) -> None:
    data = path.read_bytes()
    assert struct.unpack_from("<HHH", data) == (0, 1, len(SIZES))
    for index, expected in enumerate(SIZES):
        width, height, _, _, _, depth, length, offset = struct.unpack_from("<BBBBHHII", data, 6 + index * 16)
        assert (width or 256, height or 256, depth) == (expected, expected, 32)
        payload = data[offset:offset + length]
        assert payload.startswith(b"\x89PNG\r\n\x1a\n")
        assert Image.open(io.BytesIO(payload)).size == (expected, expected)


def preview(source: str, light: str, dark: str, directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    raster(source, 512).save(directory / "jdock.png")
    sheet = Image.new("RGB", (1080, 520), "#eef1f6")
    draw = ImageDraw.Draw(sheet)
    font_path = Path(os.environ.get("WINDIR", "")) / "Fonts/segoeui.ttf"
    font = ImageFont.truetype(str(font_path), 21) if font_path.exists() else ImageFont.load_default()
    small = ImageFont.truetype(str(font_path), 15) if font_path.exists() else font
    for x, label, background, icon in [
        (24, "AegisDock", "#e3e8f0", source),
        (376, "Light taskbar / dark glyph", "#fafbfe", light),
        (728, "Dark taskbar / light glyph", "#151a25", dark),
    ]:
        draw.rounded_rectangle((x, 24, x + 328, 334), 24, fill=background)
        foreground = "#eef3ff" if x == 728 else "#1d2738"
        draw.text((x + 20, 46), label, font=small, fill=foreground)
        sheet.paste(raster(icon, 192), (x + 68, 106), raster(icon, 192))
        draw.rounded_rectangle((x, 348, x + 328, 426), 16, fill=background)
        for index, size in enumerate((16, 20, 24, 32, 48, 64)):
            at = (x + 17 + index * 51, 386 - size // 2)
            glyph = raster(icon, size)
            sheet.paste(glyph, at, glyph)
            draw.text((x + 17 + index * 51, 438), str(size), font=small, fill="#40516a")
    draw.text((24, 484), "Original vector artwork | ICO frames: 16 / 20 / 24 / 32 / 48 / 64 / 128 / 256", font=small, fill="#40516a")
    sheet.save(directory / "brand-preview.png")
    for name, svg in [("tray-light", light), ("tray-dark", dark)]:
        raster(svg, 256).save(directory / f"{name}.png")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preview-dir", type=Path, default=ROOT / "analysis-work/t175/brand")
    args = parser.parse_args()
    directory = ROOT / "assets/brand"
    source = (directory / "aegis-dock.svg").read_text(encoding="utf-8")
    light, dark = tray_svg(source, "#1d2738"), tray_svg(source, "#f1f5ff")
    for name, svg in [("jdock", source), ("tray-light", light), ("tray-dark", dark)]:
        path = directory / f"{name}.ico"
        write_ico(path, svg)
        print(f"{path.name}: {len(SIZES)} verified PNG frames")
    preview(source, light, dark, args.preview_dir.resolve())
    print(f"Previews: {args.preview_dir.resolve()}")


if __name__ == "__main__":
    main()
