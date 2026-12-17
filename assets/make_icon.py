"""Builds assets/icon.ico from icon.svg (large sizes) and icon-small.svg (small sizes).

Each size is rendered directly from vector art in headless Chrome, so small
sizes stay crisp. 256 px is stored as PNG; smaller sizes as 32-bit BMP, which
is what Windows Explorer and the C# compiler (used by ps2exe) expect.

    python assets/make_icon.py        (needs: playwright + Chrome, Pillow)
"""
import io
import pathlib
import struct
import sys

from PIL import Image
from playwright.sync_api import sync_playwright

HERE = pathlib.Path(__file__).resolve().parent
SMALL = [16, 20, 24]
LARGE = [32, 40, 48, 64, 96, 128, 256]
CHROME = sys.argv[1] if len(sys.argv) > 1 else None


def render(svg_text, size, page):
    page.set_viewport_size({"width": size, "height": size})
    page.set_content(
        "<html><body style='margin:0;background:transparent'>"
        f"<div style='width:{size}px;height:{size}px'>{svg_text.replace('<svg ', f'<svg width=\"{size}\" height=\"{size}\" ', 1)}</div>"
        "</body></html>")
    png = page.screenshot(omit_background=True, clip={"x": 0, "y": 0, "width": size, "height": size})
    return Image.open(io.BytesIO(png)).convert("RGBA")


def bmp_entry(img):
    """32-bit BGRA DIB with an (all-clear) AND mask, as stored inside .ico files."""
    w, h = img.size
    header = struct.pack("<IiiHHIIiiII", 40, w, h * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    px = img.tobytes("raw", "BGRA")
    rows = [px[y * w * 4:(y + 1) * w * 4] for y in range(h)]
    xor = b"".join(reversed(rows))                      # bottom-up
    and_row = b"\x00" * (((w + 31) // 32) * 4)
    return header + xor + and_row * h


def write_ico(images, path):
    entries, blobs = [], []
    for img in images:
        w, h = img.size
        if w >= 256:
            buf = io.BytesIO(); img.save(buf, "PNG"); data = buf.getvalue()
        else:
            data = bmp_entry(img)
        entries.append((w, h, data))
    offset = 6 + 16 * len(entries)
    out = struct.pack("<HHH", 0, 1, len(entries))
    for w, h, data in entries:
        out += struct.pack("<BBBBHHII", w % 256, h % 256, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    out += b"".join(d for _, _, d in entries)
    path.write_bytes(out)


def main():
    big = (HERE / "icon.svg").read_text()
    small = (HERE / "icon-small.svg").read_text()
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"]) if CHROME else p.chromium.launch()
        page = browser.new_page(device_scale_factor=1)
        images = [render(small, s, page) for s in SMALL] + [render(big, s, page) for s in LARGE]
        browser.close()
    write_ico(images, HERE / "icon.ico")
    images[-1].save(HERE / "icon-256.png")
    print("wrote", HERE / "icon.ico", [i.size[0] for i in images])


if __name__ == "__main__":
    main()
