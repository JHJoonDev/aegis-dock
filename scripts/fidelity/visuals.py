"""Side-by-side diagnostic images; metrics use full CSV rectangles, not clipped crops."""
from pathlib import Path
import os
from PIL import Image, ImageDraw, ImageFont


def timing_plot(timing, destination: Path):
    events = timing["events"][:6]
    if not events:
        return None
    image = Image.new("RGB", (400 * len(events), 320), "#111827")
    draw = ImageDraw.Draw(image)
    font_file = Path(os.environ.get("WINDIR", "")) / "Fonts/segoeui.ttf"
    font = ImageFont.truetype(str(font_file), 15) if font_file.exists() else ImageFont.load_default()
    for index, event in enumerate(events):
        start = index * 400
        low = min(s["ms"] for s in event["samples"])
        high = max(s["ms"] for s in event["samples"]) + 30
        def point(ms, progress):
            return (start + 45 + (ms - low) / max(1, high - low) * 325, 247 - progress * 177)
        draw.text((start + 24, 12), f"{event['kind']}: frames {event['enter_frame']}..{event['settled_frame']}", font=font, fill="white")
        draw.text((start + 45, 42), "normalized transition progress", font=font, fill="#b9c8de")
        for progress in [0, 0.5, 1]:
            y = point(0, progress)[1]
            draw.line((start + 45, y, start + 370, y), fill="#334155")
            draw.text((start + 8, y - 10), f"{progress:g}", font=font, fill="#b9c8de")
        for ms in range(int(low // 100) * 100, int(high) + 1, 100):
            if ms < low:
                continue
            x = point(ms, 0)[0]
            draw.text((x - 14, 253), str(ms), font=font, fill="#b9c8de")
        expected = []
        for step in range(101):
            ms = low + (high - low) * step / 100
            progress = min(1.0, max(0.0, (ms - event["linear_delay_fit_ms"]) / timing["expected_linear_ramp_ms"]))
            expected.append(point(ms, progress))
        draw.line(expected, fill="#aa8bff", width=3)
        samples = [point(s["ms"], s["progress"]) for s in event["samples"]]
        draw.line(samples, fill="#36e0dc", width=2)
        for x, y in samples:
            draw.ellipse((x - 4, y - 4, x + 4, y + 4), fill="#36e0dc")
        draw.text((start + 24, 283), f"cyan=samples; violet={timing['expected_linear_ramp_ms']:g}ms linear + phase fit", font=font, fill="#b9c8de")
    image.save(destination)
    return destination


def side_by_side(frame, capture, geometry, ground_dir: Path, destination: Path, crop_origin, max_error):
    source = ground_dir / f"f{frame.index:04d}.png"
    if not source.is_file():
        raise FileNotFoundError(f"missing ground-truth PNG: {source}")
    ground = Image.open(source).convert("RGB")
    predicted = Image.new("RGBA", ground.size, "#202633")
    draw = ImageDraw.Draw(predicted)
    for y in range(0, ground.height, 20):
        for x in range(0, ground.width, 20):
            if (x // 20 + y // 20) % 2:
                draw.rectangle((x, y, x + 19, y + 19), fill="#2a3243")
    image = Image.open(capture).convert("RGBA")
    dx, dy = round(geometry["x"] - crop_origin[0]), round(geometry["y"] - crop_origin[1])
    left, top = max(0, dx), max(0, dy)
    right, bottom = min(predicted.width, dx + image.width), min(predicted.height, dy + image.height)
    if right > left and bottom > top:
        tile = image.crop((left - dx, top - dy, right - dx, bottom - dy))
        predicted.alpha_composite(tile, (left, top))
    ground_draw, render_draw = ImageDraw.Draw(ground), ImageDraw.Draw(predicted)
    def box(draw, rect, color):
        l, t, r, b = rect
        draw.rectangle((l - crop_origin[0], t - crop_origin[1], max(l, r - 1) - crop_origin[0],
                        max(t, b - 1) - crop_origin[1]), outline=color, width=1)
    box(ground_draw, vars(frame.panel).values(), "#ffcf60")
    for rect in frame.items.values():
        box(ground_draw, vars(rect).values(), "#36e0dc")
    for rect in frame.labels:
        box(ground_draw, vars(rect).values(), "#bd96ff")
    if geometry.get("panel"):
        box(render_draw, geometry["panel"], "#ffcf60")
    for item in geometry["items"]:
        rect = item.get("draw_rect") or item.get("painted_rect") or item["rect"]
        box(render_draw, rect, "#36e0dc")
    if geometry.get("label"):
        box(render_draw, geometry["label"], "#bd96ff")
    result = Image.new("RGB", (ground.width * 2, ground.height + 72), "#111827")
    result.paste(ground, (0, 72))
    result.paste(predicted.convert("RGB"), (ground.width, 72))
    font_file = Path(os.environ.get("WINDIR", "")) / "Fonts/segoeui.ttf"
    font = ImageFont.truetype(str(font_file), 23) if font_file.exists() else ImageFont.load_default()
    text = ImageDraw.Draw(result)
    text.text((16, 10), f"RocketDock ground truth / frame {frame.index} / {frame.ms:.0f}ms", font=font, fill="white")
    text.text((ground.width + 16, 10), f"AegisDock / max error {max_error:.3f} logical px", font=font, fill="white")
    text.text((16, 40), "Same screen crop; cyan=item, gold=background; source wallpaper vs render checkerboard", font=font, fill="#aebbd0")
    result.save(destination)
