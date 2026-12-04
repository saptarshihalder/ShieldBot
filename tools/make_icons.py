import struct
import sys
import zlib
from pathlib import Path

SHIELD = [
    "..#######..",
    ".#########.",
    "###########",
    "###########",
    "#####.#####",
    "####...####",
    "#####.#####",
    "###########",
    ".#########.",
    "..#######..",
    "...#####...",
    "....###....",
    ".....#.....",
]


def png(size):
    rows = len(SHIELD)
    cols = len(SHIELD[0])
    cell = size / (max(rows, cols) + 2)
    radius = cell * 0.36
    ox = (size - cols * cell) / 2
    oy = (size - rows * cell) / 2
    pixels = bytearray()
    for y in range(size):
        pixels.append(0)
        for x in range(size):
            color = (0, 0, 0, 255)
            edge = size * 0.22
            cx = min(max(x + 0.5, edge), size - edge)
            cy = min(max(y + 0.5, edge), size - edge)
            if (x + 0.5 - cx) ** 2 + (y + 0.5 - cy) ** 2 > edge ** 2:
                color = (0, 0, 0, 0)
            else:
                col = int((x - ox) // cell)
                row = int((y - oy) // cell)
                if 0 <= row < rows and 0 <= col < cols and SHIELD[row][col] == "#":
                    dx = x + 0.5 - (ox + (col + 0.5) * cell)
                    dy = y + 0.5 - (oy + (row + 0.5) * cell)
                    if dx * dx + dy * dy <= radius * radius or size <= 32:
                        color = (255, 59, 48, 255) if row == 5 and col == 5 else (255, 255, 255, 255)
            pixels.extend(color)

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(bytes(pixels), 9)) + chunk(b"IEND", b""))


def svg():
    rows = len(SHIELD)
    cols = len(SHIELD[0])
    dots = []
    for row, line in enumerate(SHIELD):
        for col, value in enumerate(line):
            if value == "#":
                fill = "#ff3b30" if (row, col) == (5, 5) else "#fff"
                dots.append(f'<circle cx="{col + 1.5}" cy="{row + 1.5}" r=".38" fill="{fill}"/>')
    size = max(rows, cols) + 2
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}">'
            f'<rect width="{size}" height="{size}" rx="{size * .22:.2f}" fill="#000"/>'
            f'<g transform="translate({(size - cols - 2) / 2:.2f} 0)">{"".join(dots)}</g></svg>\n')


if __name__ == "__main__":
    root = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parents[1])
    for size in (16, 32, 48, 128):
        (root / "browser-extension/icons" / f"{size}.png").write_bytes(png(size))
    (root / "shieldbot/dashboard/icon.svg").write_text(svg(), encoding="utf-8")
