"""Verify generated payload hashes, PNGs and geometry without accessing installed skins."""
import hashlib
from pathlib import Path
import tomllib
from PIL import Image

root = Path(__file__).resolve().parents[2] / "assets/themes"
manifest = tomllib.loads((root / "manifest.toml").read_text(encoding="utf-8"))
assert len(manifest["themes"]) == 8
total = 0
for entry in manifest["themes"]:
    directory = root / entry["id"]
    for name in ("background.png", "separator.png", "theme.toml"):
        payload = (directory / name).read_bytes()
        assert hashlib.sha256(payload).hexdigest() == entry[name.replace(".", "_") + "_sha256"]
    spec = tomllib.loads((directory / "theme.toml").read_text(encoding="utf-8"))
    for name, expected in [("background.png", (256, 128)), ("separator.png", (2, 128))]:
        with Image.open(directory / name) as image:
            assert image.size == expected and image.mode == "RGBA"
            image.verify()
        total += (directory / name).stat().st_size
    assert spec["asset_scale"] == 2 and spec["slice_includes_outside"]
    assert spec["slice"]["left"] + spec["slice"]["right"] < 256
    assert spec["slice"]["top"] + spec["slice"]["bottom"] < 128
assert Image.open(root / "minimal/background.png").getpixel((128, 64))[3] == 0
print(f"Verified 8 original themes, 24 SHA256 payloads, 16 RGBA PNGs; {total} embedded bytes")
