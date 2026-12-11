"""Read installed skin backgrounds and report alpha-weighted HSV saturation; never copy artwork."""
import argparse
import configparser
from pathlib import Path
import os
from PIL import Image


def saturation_metrics(path):
    weighted, total, samples = 0.0, 0, []
    for red, green, blue, alpha in Image.open(path).convert("RGBA").get_flattened_data():
        if not alpha:
            continue
        high, low = max(red, green, blue), min(red, green, blue)
        saturation = (high - low) / high if high else 0.0
        weighted += saturation * alpha
        total += alpha
        samples.append((saturation, alpha))
    if not total:
        return 0.0, 0.0
    cumulative, percentile = 0, 0.0
    for value, weight in sorted(samples):
        cumulative += weight
        if cumulative >= total * 0.95:
            percentile = value
            break
    return weighted / total, percentile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    base = os.environ.get("ProgramFiles(x86)") or os.environ.get("ProgramFiles")
    parser.add_argument("--root", type=Path, default=Path(base or ".") / "RocketDock/Skins")
    parser.add_argument("--output", type=Path, default=Path(__file__).resolve().parents[2] / "analysis-work/t175/themes/vivid.md")
    args = parser.parse_args()
    rows = []
    for folder in sorted(args.root.iterdir(), key=lambda p: p.name.casefold()):
        if not folder.is_dir():
            continue
        ini = next((p for p in folder.iterdir() if p.name.casefold() == "background.ini"), None)
        if not ini:
            continue
        raw = ini.read_bytes()
        config = configparser.ConfigParser(interpolation=None, strict=False)
        config.read_string(raw.decode("utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"))
        section = next(s for s in config.sections() if s.casefold() == "background")
        image = folder / config[section]["image"].strip()
        mean, p95 = saturation_metrics(image)
        rows.append((folder.name, mean, p95))
    # A broad saturated body plus a saturated upper tail; isolated colored pixels do not hide a skin.
    hidden = [name for name, mean, p95 in rows if mean >= 0.18 and p95 >= 0.35]
    lines = ["# Installed skin saturation", "", "Alpha-weighted HSV saturation; transparent pixels excluded.",
             "Default hidden threshold: mean >= 0.18 AND weighted p95 >= 0.35. No files modified or copied.", "",
             "| Skin | Mean saturation | Weighted p95 | Default hidden |", "|---|---:|---:|---|"]
    for name, mean, p95 in rows:
        lines.append(f"| {name} | {mean:.4f} | {p95:.4f} | {'yes' if name in hidden else 'no'} |")
    lines += ["", "Hidden: " + ", ".join(hidden), ""]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text("\n".join(lines), encoding="utf-8")
    print("Hidden:", ", ".join(hidden))
    print("Report:", args.output)


if __name__ == "__main__":
    main()
