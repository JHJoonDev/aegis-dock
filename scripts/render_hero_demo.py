"""Render AegisDock's 10-second 100%-synthetic hero demo video (MP4 + GIF).

Uses a purely synthetic Obsidian desktop backdrop and genuine `aegis-dock.exe --capture-hud`
native tiny-skia HUD renders. Never captures the real desktop, user files, or personal apps.
"""
from __future__ import annotations

import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
W, H = 1280, 720
FPS = 30
TOTAL_FRAMES = 300  # 10.0 seconds


def find_ffmpeg() -> str:
    found = shutil.which("ffmpeg")
    if found:
        return found
    winget_root = Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft/WinGet/Packages"
    if winget_root.is_dir():
        for exe in winget_root.rglob("ffmpeg.exe"):
            return str(exe)
    raise RuntimeError("ffmpeg.exe not found")


def find_dock_exe() -> Path:
    for rel in (
        "target/x86_64-pc-windows-msvc/release/aegis-dock.exe",
        "target/release/aegis-dock.exe",
        "target/debug/aegis-dock.exe",
    ):
        p = ROOT / rel
        if p.is_file():
            return p
    raise RuntimeError("aegis-dock.exe not built")


def load_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = [
        ROOT / ("assets/fonts/inter/Bold.ttf" if bold else "assets/fonts/inter/Regular.ttf"),
        ROOT / ("assets/fonts/jetbrainsmono/Bold.ttf" if bold else "assets/fonts/jetbrainsmono/Regular.ttf"),
    ]
    for c in candidates:
        if c.is_file():
            return ImageFont.truetype(str(c), size)
    return ImageFont.load_default()


def ease_out(t: float) -> float:
    t = max(0.0, min(1.0, t))
    return 1.0 - (1.0 - t) ** 3


def build_backdrop() -> Image.Image:
    """Pure obsidian monochrome grid backdrop (no real wallpaper or desktop artifacts)."""
    img = Image.new("RGBA", (W, H), (11, 13, 16, 255))
    draw = ImageDraw.Draw(img)
    # Subtle architectural grid
    for x in range(0, W, 64):
        draw.line([(x, 0), (x, H)], fill=(255, 255, 255, 8), width=1)
    for y in range(0, H, 64):
        draw.line([(0, y), (W, y)], fill=(255, 255, 255, 8), width=1)
    # Subtle synthetic code editor window silhouette (purely geometric, zero real text)
    draw.rounded_rectangle((110, 68, 720, 520), radius=14, fill=(19, 22, 27, 235), outline=(255, 255, 255, 22), width=1)
    draw.line([(110, 106), (720, 106)], fill=(255, 255, 255, 18), width=1)
    for idx, col in enumerate(((239, 68, 68, 160), (245, 158, 11, 160), (34, 197, 94, 160))):
        draw.ellipse((130 + idx * 18, 82, 140 + idx * 18, 92), fill=col)
    mono = load_font(14, bold=False)
    draw.text((196, 79), "workspace/demo-app — AI Agent Session", font=mono, fill=(139, 148, 163, 220))
    # Synthetic abstract code bars
    bars = [
        (136, 132, 220, (139, 148, 163, 95)),
        (156, 158, 340, (241, 243, 246, 80)),
        (156, 184, 290, (34, 197, 94, 110)),
        (156, 210, 380, (241, 243, 246, 70)),
        (136, 248, 250, (139, 148, 163, 95)),
        (156, 274, 410, (241, 243, 246, 85)),
        (156, 300, 310, (245, 158, 11, 105)),
        (156, 326, 360, (241, 243, 246, 70)),
        (136, 364, 200, (139, 148, 163, 95)),
        (156, 390, 330, (34, 197, 94, 110)),
        (156, 416, 270, (241, 243, 246, 75)),
    ]
    for bx, by, bw, color in bars:
        draw.rounded_rectangle((bx, by, bx + bw, by + 11), radius=4, fill=color)
    return img


def draw_dock_bar(
    img: Image.Image,
    hover_idx: float,
    shield_warn: bool,
    shield_pulse: float,
) -> tuple[int, int]:
    """Draw the Obsidian Monochrome dock rail + magnified synthetic icons + Shield Pill."""
    draw = ImageDraw.Draw(img)
    dock_w, dock_h = 650, 74
    dx = (W - dock_w) // 2
    dy = H - dock_h - 24
    # Drop shadow + Obsidian Monochrome glass pill
    draw.rounded_rectangle((dx - 4, dy + 4, dx + dock_w + 4, dy + dock_h + 6), radius=20, fill=(0, 0, 0, 110))
    draw.rounded_rectangle((dx, dy, dx + dock_w, dy + dock_h), radius=18, fill=(14, 17, 22, 242), outline=(255, 255, 255, 30), width=1)

    labels = ["Term", "Code", "Git", "Docs", "Files", "Logs"]
    glyphs = [">_", "{}", "git", "MD", "[]", "::"]
    f_glyph = load_font(16, bold=True)
    f_pill = load_font(13, bold=True)
    base_x = dx + 32
    for i, (lbl, gl) in enumerate(zip(labels, glyphs)):
        dist = abs(i - hover_idx)
        boost = max(0.0, 1.0 - dist / 1.8)
        sz = int(round(44 + 18 * boost))
        cx = base_x + i * 74 + 22
        cy = dy + dock_h // 2 - int(round(12 * boost))
        r = sz // 2
        fill = (32, 38, 48, 255) if boost > 0.2 else (24, 28, 36, 255)
        outline = (241, 243, 246, int(120 + 120 * boost))
        draw.rounded_rectangle((cx - r, cy - r, cx + r, cy + r), radius=11, fill=fill, outline=outline, width=1)
        draw.text((cx - 10, cy - 9), gl, font=f_glyph, fill=(241, 243, 246, 255))
        if i in (0, 1):
            draw.ellipse((cx - 3, dy + dock_h - 9, cx + 3, dy + dock_h - 3), fill=(241, 243, 246, 210))

    # Divider
    sep_x = dx + dock_w - 178
    draw.line([(sep_x, dy + 16), (sep_x, dy + dock_h - 16)], fill=(255, 255, 255, 36), width=1)

    # Shield Pill capsule on right end
    px0, py0, px1, py1 = sep_x + 16, dy + 17, dx + dock_w - 16, dy + dock_h - 17
    pill_outline = (245, 158, 11, int(140 + 90 * shield_pulse)) if shield_warn else (34, 197, 94, 190)
    pill_fill = (27, 32, 40, 255)
    draw.rounded_rectangle((px0, py0, px1, py1), radius=20, fill=pill_fill, outline=pill_outline, width=2)
    dot_col = (245, 158, 11, 255) if shield_warn else (34, 197, 94, 255)
    draw.ellipse((px0 + 14, py0 + 15, px0 + 24, py0 + 25), fill=dot_col)
    pill_txt = "1 WARN" if shield_warn else "PROTECTED"
    draw.text((px0 + 34, py0 + 12), pill_txt, font=f_pill, fill=(241, 243, 246, 255))
    return (px0 + px1) // 2, dy


def render_closing_card(alpha: float) -> Image.Image:
    card = Image.new("RGBA", (W, H), (11, 13, 16, int(round(255 * alpha))))
    draw = ImageDraw.Draw(card)
    title_f = load_font(54, bold=True)
    sub_f = load_font(22, bold=False)
    badge_f = load_font(16, bold=True)
    a = int(round(255 * alpha))
    draw.text((W // 2 - 148, 225), "AegisDock", font=title_f, fill=(241, 243, 246, a))
    draw.text((W // 2 - 252, 300), "AI Coding Agent Firewall & Desktop Dock", font=sub_f, fill=(139, 148, 163, a))
    pills = ["Pure Rust + Win32", "Zero Electron", "Zero Telemetry", "MIT Open Source"]
    total_w = len(pills) * 185 - 15
    sx = (W - total_w) // 2
    for idx, text in enumerate(pills):
        x0 = sx + idx * 185
        draw.rounded_rectangle((x0, 372, x0 + 170, 412), radius=20, fill=(19, 22, 27, a), outline=(255, 255, 255, int(45 * alpha)), width=1)
        draw.text((x0 + 18, 383), text, font=badge_f, fill=(241, 243, 246, a))
    draw.text((W // 2 - 165, 458), "github.com/JHJoonDev/aegis-dock", font=badge_f, fill=(34, 197, 94, a))
    return card


def main() -> None:
    ffmpeg = find_ffmpeg()
    dock_exe = find_dock_exe()
    out_dir = ROOT / "docs/media"
    out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="aegis-hero-") as tmp:
        tmp_path = Path(tmp)
        hud_pngs: dict[str, Image.Image] = {}
        for state in ("warn", "armed", "cleaned"):
            out_png = tmp_path / f"hud-{state}.png"
            subprocess.run(
                [str(dock_exe), "--capture-hud", str(out_png), "--capture-hud-state", state],
                check=True,
            )
            # Resize 2x render cleanly to 392x472 (360x440 + shadow)
            raw = Image.open(out_png).convert("RGBA")
            hud_pngs[state] = raw.resize((raw.width // 2, raw.height // 2), Image.Resampling.LANCZOS)

        backdrop = build_backdrop()
        cap_f = load_font(15, bold=True)
        frames_dir = tmp_path / "frames"
        frames_dir.mkdir()

        for frame_idx in range(TOTAL_FRAMES):
            t = frame_idx / FPS
            frame = backdrop.copy()
            # Shot 1 (0.0 - 2.5s): Dock magnification wave & Shield Pill focus
            if t < 2.5:
                hover_pos = 0.5 + 4.5 * ease_out(t / 2.2)
                shield_pulse = 0.5 + 0.5 * math.sin(t * 7.0)
                draw_dock_bar(frame, hover_pos, shield_warn=True, shield_pulse=shield_pulse)
                caption = "Shot 1 · Native Win32 Dock + Monochrome Shield Pill"
            # Shot 2 (2.5 - 5.5s): HUD drawer slides up -> Arm Missing Repos (7/7 Protected)
            elif t < 5.5:
                local = t - 2.5
                armed = local >= 1.6
                px, dock_top = draw_dock_bar(frame, 10.0, shield_warn=not armed, shield_pulse=0.4)
                slide = ease_out(min(1.0, local / 0.35))
                hud_img = hud_pngs["armed" if armed else "warn"]
                hx = min(W - hud_img.width - 28, px - hud_img.width // 2)
                hy = int(round(dock_top - hud_img.height + (1.0 - slide) * 28))
                frame.alpha_composite(hud_img, (hx, hy))
                caption = (
                    "Shot 2 · One-Click Pre-Push Git Guard Armed (7/7 Repos)"
                    if armed
                    else "Shot 2 · Native Shield HUD (Zero WebView2 · 4 AI Agents)"
                )
            # Shot 3 (5.5 - 8.5s): Session-Safe Cache GC (Active Session Locked -> Stage 1 Safe Clean)
            elif t < 8.5:
                local = t - 5.5
                cleaned = local >= 1.4
                px, dock_top = draw_dock_bar(frame, 10.0, shield_warn=False, shield_pulse=0.2)
                hud_img = hud_pngs["cleaned" if cleaned else "armed"]
                hx = min(W - hud_img.width - 28, px - hud_img.width // 2)
                hy = dock_top - hud_img.height
                frame.alpha_composite(hud_img, (hx, hy))
                caption = (
                    "Shot 3 · Stage 1 Cache Cleaned (310 MB -> Recycle Bin)"
                    if cleaned
                    else "Shot 3 · Fail-Closed Active Session Lock (2 Agents Protected)"
                )
            # Shot 4 (8.5 - 10.0s): Closing Title Card
            else:
                local = t - 8.5
                px, dock_top = draw_dock_bar(frame, 10.0, shield_warn=False, shield_pulse=0.0)
                hud_img = hud_pngs["cleaned"]
                hx = min(W - hud_img.width - 28, px - hud_img.width // 2)
                frame.alpha_composite(hud_img, (hx, dock_top - hud_img.height))
                fade = ease_out(min(1.0, local / 0.45))
                frame.alpha_composite(render_closing_card(fade))
                caption = ""

            if caption:
                d = ImageDraw.Draw(frame)
                d.rounded_rectangle((28, 22, 540, 52), radius=8, fill=(19, 22, 27, 225), outline=(255, 255, 255, 26), width=1)
                d.text((42, 29), caption, font=cap_f, fill=(241, 243, 246, 240))

            frame.convert("RGB").save(frames_dir / f"frame_{frame_idx:04d}.png", format="PNG")

        mp4_path = out_dir / "aegisdock-hero.mp4"
        gif_path = out_dir / "aegisdock-hero.gif"
        palette_path = tmp_path / "palette.png"

        # Encode compact H.264 MP4 with faststart (< 2 MB)
        subprocess.run(
            [
                ffmpeg,
                "-y",
                "-framerate",
                str(FPS),
                "-i",
                str(frames_dir / "frame_%04d.png"),
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
                "-crf",
                "23",
                "-preset",
                "slow",
                "-movflags",
                "+faststart",
                "-map_metadata",
                "-1",
                str(mp4_path),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        # Encode crisp compact GIF (< 3 MB) via 2-pass palettegen/paletteuse
        vf_base = "fps=15,scale=854:-1:flags=lanczos"
        subprocess.run(
            [
                ffmpeg,
                "-y",
                "-framerate",
                str(FPS),
                "-i",
                str(frames_dir / "frame_%04d.png"),
                "-vf",
                f"{vf_base},palettegen=max_colors=128:stats_mode=diff",
                str(palette_path),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            [
                ffmpeg,
                "-y",
                "-framerate",
                str(FPS),
                "-i",
                str(frames_dir / "frame_%04d.png"),
                "-i",
                str(palette_path),
                "-lavfi",
                f"{vf_base} [x]; [x][1:v] paletteuse=dither=bayer:bayer_scale=3",
                str(gif_path),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        print(f"MP4: {mp4_path} ({mp4_path.stat().st_size:,} bytes)")
        print(f"GIF: {gif_path} ({gif_path.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
