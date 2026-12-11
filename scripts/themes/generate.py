"""Generate original neutral @2x dock artwork, geometry, hashes and private review previews."""
from pathlib import Path
import hashlib
import math
import os
import random
from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageFont

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / "assets/themes"
PREVIEWS = ROOT / "analysis-work/t175/themes/previews"
THEMES = [
    ("graphite", "그래파이트", "Graphite", (40, 43, 48), 180, 100, "glass"),
    ("midnight", "미드나잇", "Midnight", (20, 22, 25), 246, 58, "matte"),
    ("frost", "프로스트", "Frost", (231, 235, 239), 122, 190, "light"),
    ("mica", "미카", "Mica", (177, 182, 190), 232, 150, "mica"),
    ("liquid-glass", "리퀴드 글래스", "Liquid Glass", (219, 225, 231), 104, 150, "clear"),
    ("slate", "슬레이트", "Slate", (48, 54, 63), 232, 94, "matte"),
    ("shelf", "쉘프", "Shelf", (83, 88, 96), 190, 160, "shelf"),
    ("minimal", "미니멀", "Minimal", (42, 46, 51), 0, 22, "minimal"),
]


def background(rgb, alpha, rim, style):
    size = (256, 128)  # 128x64 nominal pixels, always authored at 2x.
    if style == "minimal":
        ground = Image.new("L", size)
        ImageDraw.Draw(ground).ellipse((28, 104, 227, 117), fill=28)
        image = Image.new("RGBA", size)
        image.putalpha(ground.filter(ImageFilter.GaussianBlur(6)))
        ImageDraw.Draw(image).line((42, 112, 213, 112), fill=(20, 24, 30, 18), width=1)
        return image
    mask = Image.new("L", size)
    shelf = [(40, 18), (215, 18), (242, 105), (13, 105)]
    if style == "shelf":
        ImageDraw.Draw(mask).polygon(shelf, fill=255)
    else:
        ImageDraw.Draw(mask).rounded_rectangle((16, 16, 239, 111), radius=24, fill=255)
    shadow_mask = Image.new("L", size)
    ImageDraw.Draw(shadow_mask).rounded_rectangle((16, 22, 239, 117), radius=24, fill=100)
    shadow_mask = shadow_mask.filter(ImageFilter.GaussianBlur(9))
    if style in ("glass", "light", "clear", "shelf"):
        shadow_mask = ImageChops.subtract(shadow_mask, mask)
    image = Image.new("RGBA", size)
    shadow = Image.new("RGBA", size, (0, 0, 0, 0))
    shadow.putalpha(shadow_mask)
    image.alpha_composite(shadow)
    if alpha:
        gradient = Image.new("RGBA", size)
        draw = ImageDraw.Draw(gradient)
        for y in range(size[1]):
            offset = round(12 - 22 * y / (size[1] - 1)) if style != "matte" else 0
            if style == "shelf":
                offset = round(35 - 48 * y / (size[1] - 1))
            color = tuple(max(0, min(255, c + offset)) for c in rgb)
            draw.line((0, y, 255, y), fill=(*color, alpha))
        if style == "mica":
            rng = random.Random(2026)
            for y in range(16, 112):
                for x in range(16, 240):
                    r, g, b, a = gradient.getpixel((x, y))
                    delta = rng.choice((-1, 0, 0, 0, 1))
                    gradient.putpixel((x, y), (r + delta, g + delta, b + delta, a))
        gradient.putalpha(ImageChops.multiply(gradient.getchannel("A"), mask))
        image.alpha_composite(gradient)
    draw = ImageDraw.Draw(image)
    if style == "shelf":
        draw.polygon([(13, 105), (242, 105), (236, 117), (19, 117)], fill=(25, 29, 35, 200))
        draw.line(shelf + [shelf[0]], fill=(238, 243, 250, rim), width=2)
        draw.line((40, 19, 215, 19), fill=(255, 255, 255, 205), width=2)
        draw.line((14, 105, 241, 105), fill=(255, 255, 255, 124), width=2)
        return image
    draw.rounded_rectangle((16, 16, 239, 111), radius=24, outline=(255, 255, 255, rim), width=2)
    if style in ("light", "mica", "clear"):
        draw.rounded_rectangle((14, 14, 241, 113), radius=26, outline=(32, 38, 45, 54), width=1)
    if style in ("glass", "light", "clear", "shelf"):
        draw.line((40, 18, 215, 18), fill=(255, 255, 255, min(255, rim + 25)), width=2)
    if style == "glass":
        band = Image.new("RGBA", size)
        band_draw = ImageDraw.Draw(band)
        for y in range(19, 64):
            band_draw.line((19, y, 236, y), fill=(255, 255, 255, round(40 - (y - 19) * 0.75)))
        band.putalpha(ImageChops.multiply(band.getchannel("A"), mask))
        image.alpha_composite(band)
        ImageDraw.Draw(image).rounded_rectangle((19, 19, 236, 108), radius=21, outline=(224, 232, 242, 142), width=2)
    if style == "clear":
        draw.line((40, 18, 215, 18), fill=(255, 255, 255, 245), width=2)
        refraction = Image.new("RGBA", size)
        ImageDraw.Draw(refraction).line((36, 107, 219, 107), fill=(238, 247, 255, 145), width=2)
        image.alpha_composite(refraction.filter(ImageFilter.GaussianBlur(1.5)))
    return image


def separator(light):
    image = Image.new("RGBA", (2, 128))
    shade = (38, 44, 52) if light else (236, 240, 246)
    for y in range(128):
        opacity = round(108 * math.sin(math.pi * y / 127) ** 0.7)
        for x in range(2):
            image.putpixel((x, y), (*shade, opacity))
    return image


def nine_slice(source, size, borders):
    image = Image.new("RGBA", size)
    left, top, right, bottom = borders
    sx, sy = [0, left, source.width - right, source.width], [0, top, source.height - bottom, source.height]
    dx, dy = [0, left // 2, size[0] - right // 2, size[0]], [0, top // 2, size[1] - bottom // 2, size[1]]
    for y in range(3):
        for x in range(3):
            tile = source.crop((sx[x], sy[y], sx[x + 1], sy[y + 1]))
            tile = tile.resize((dx[x + 1] - dx[x], dy[y + 1] - dy[y]), Image.Resampling.LANCZOS)
            image.alpha_composite(tile, (dx[x], dy[y]))
    return image


def wallpaper(light):
    image = Image.new("RGB", (800, 260))
    draw = ImageDraw.Draw(image)
    for y in range(260):
        t = y / 259
        rgb = tuple(round(a * (1 - t) + b * t) for a, b in
                    zip((238, 238, 234) if light else (20, 27, 39),
                        (208, 215, 224) if light else (47, 57, 73)))
        draw.line((0, y, 800, y), fill=rgb)
    shapes = Image.new("RGBA", image.size)
    shape = ImageDraw.Draw(shapes)
    shape.ellipse((-100, -160, 460, 250), fill=(255, 255, 255, 100 if light else 16))
    shape.ellipse((450, 50, 1000, 540), fill=(91, 110, 138, 30 if light else 25))
    return Image.alpha_composite(image.convert("RGBA"), shapes.filter(ImageFilter.GaussianBlur(35)))


def preview(source, title, light, divider):
    image = wallpaper(light)
    panel = nine_slice(source, (344, 76), (40, 36, 40, 36))
    image.alpha_composite(panel, (228, 122))
    draw = ImageDraw.Draw(image)
    font_path = Path(os.environ.get("WINDIR", "")) / "Fonts/malgun.ttf"
    font = ImageFont.truetype(str(font_path), 20) if font_path.exists() else ImageFont.load_default()
    draw.text((26, 22), title, font=font, fill="#202735" if light else "#e9eef6")
    start = 244
    for index in range(6):
        x = start + index * 48 + (24 if index >= 3 else 0)
        shade = [(96, 109, 125), (118, 123, 133), (85, 100, 118), (129, 131, 140), (98, 113, 127), (110, 117, 127)][index]
        draw.rounded_rectangle((x + 4, 140, x + 43, 179), radius=10, fill=shade, outline=(220, 228, 240, 120))
        if index % 3 == 0:
            draw.rounded_rectangle((x + 13, 151, x + 33, 168), radius=3, outline="#f2f5fa", width=2)
        elif index % 3 == 1:
            draw.line((x + 13, 151, x + 32, 151), fill="#f2f5fa", width=2)
            draw.line((x + 13, 159, x + 28, 159), fill="#f2f5fa", width=2)
            draw.line((x + 13, 167, x + 23, 167), fill="#f2f5fa", width=2)
        else:
            draw.ellipse((x + 14, 150, x + 32, 168), outline="#f2f5fa", width=2)
    image.alpha_composite(divider.resize((1, 60), Image.Resampling.LANCZOS), (400, 130))
    return image


def main():
    ASSETS.mkdir(parents=True, exist_ok=True)
    PREVIEWS.mkdir(parents=True, exist_ok=True)
    contact = Image.new("RGB", (1600, 260 * len(THEMES)))
    manifest = ["schema_version = 1", "generator_version = 2", 'license = "MIT"', 'provenance = "original procedural artwork; no downloaded images"', ""]
    for index, (ident, ko, en, rgb, alpha, rim, style) in enumerate(THEMES):
        directory = ASSETS / ident
        directory.mkdir(exist_ok=True)
        bg = background(rgb, alpha, rim, style)
        bg.save(directory / "background.png", compress_level=9)
        divider = separator(style in ("light", "mica"))
        divider.save(directory / "separator.png", compress_level=9)
        metadata = f'''schema_version = 1
id = "{ident}"
name_ko = "{ko}"
name_en = "{en}"
asset_scale = 2.0
padding = 6
separator_ratio = 0.5
slice_includes_outside = true

[images]
background = "background.png"
separator = "separator.png"
[slice]
left = 40
top = 36
right = 40
bottom = 36
[outside]
left = 10
top = 8
right = 10
bottom = 8
[separator_slice]
left = 0
top = 12
right = 0
bottom = 12
'''
        (directory / "theme.toml").write_text(metadata, encoding="utf-8")
        for light in (True, False):
            result = preview(bg, f"{ko} / {en}", light, divider)
            result.save(PREVIEWS / f"{ident}-{'light' if light else 'dark'}.png")
            contact.paste(result.convert("RGB"), (0 if light else 800, index * 260))
        manifest += ["[[themes]]", f'id = "{ident}"']
        for name in ("background.png", "separator.png", "theme.toml"):
            digest = hashlib.sha256((directory / name).read_bytes()).hexdigest()
            manifest.append(f'{name.replace(".", "_")}_sha256 = "{digest}"')
        manifest.append("")
    (ASSETS / "manifest.toml").write_text("\n".join(manifest), encoding="utf-8")
    contact.save(PREVIEWS / "themes-contact-sheet.png")
    print(f"Generated {len(THEMES)} original @2x themes and {len(THEMES) * 2} previews")
    print("Embedded PNG bytes:", sum(p.stat().st_size for p in ASSETS.glob("*/*.png")))


if __name__ == "__main__":
    main()
