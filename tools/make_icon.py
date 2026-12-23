"""Generate a simple, recognisable icon for the installer exe.

Run inside the build virtualenv (needs Pillow):
    python tools/make_icon.py
"""
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).resolve().parent.parent / "assets" / "app.ico"
SIZE = 256


def rounded_rect(draw, box, radius, fill):
    draw.rounded_rectangle(box, radius=radius, fill=fill)


def main() -> None:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    image = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)

    # Dark blue rounded square with a lighter inner panel.
    rounded_rect(draw, (8, 8, SIZE - 8, SIZE - 8), 48, (23, 48, 84, 255))
    rounded_rect(draw, (22, 22, SIZE - 22, SIZE - 22), 36, (31, 66, 112, 255))

    # White "P" for Pangolin.
    font = None
    for candidate in (
        r"C:\Windows\Fonts\arialbd.ttf",
        r"C:\Windows\Fonts\segoeuib.ttf",
        r"C:\Windows\Fonts\calibrib.ttf",
    ):
        try:
            font = ImageFont.truetype(candidate, 150)
            break
        except OSError:
            continue
    if font is None:
        font = ImageFont.load_default()

    text = "P"
    box = draw.textbbox((0, 0), text, font=font)
    width = box[2] - box[0]
    height = box[3] - box[1]
    draw.text(
        ((SIZE - width) / 2 - box[0], (SIZE - height) / 2 - box[1] - 12),
        text,
        font=font,
        fill=(255, 255, 255, 255),
    )

    # Green dot = "connected".
    draw.ellipse((SIZE - 92, SIZE - 92, SIZE - 40, SIZE - 40), fill=(46, 204, 113, 255))

    image.save(OUT, sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
