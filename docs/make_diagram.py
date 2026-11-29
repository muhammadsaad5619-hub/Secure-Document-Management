"""
docs/make_diagram.py  --  [Member B: UI & Integration]

Draws docs/architecture.png (the component and data-flow diagram) with
Pillow, so the Word report has a real picture. The same diagram exists as
Mermaid source in docs/architecture.md.

    python docs/make_diagram.py
"""
from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).resolve().parent / "architecture.png"
W, H = 1840, 1010

INK = (33, 37, 41)
MUTED = (90, 98, 104)
ZONES = {            # name: (box, fill, outline)
    "Untrusted: browser": ((30, 60, 350, 980), (255, 244, 229), (201, 120, 0)),
    "Trusted while running: Flask process": ((400, 60, 1330, 980), (232, 244, 234), (25, 135, 84)),
    "Untrusted at rest: disk": ((1380, 60, 1810, 980), (253, 235, 236), (190, 50, 60)),
}
BOXES = {            # key: (box, title, lines)
    "browser": ((45, 390, 285, 530), "Browser", ["session cookie only", "no keys stored"]),
    "routes": ((440, 390, 720, 530), "Routes + session guard", ["auth, documents, sharing, admin", "CSRF, idle timeout, lock check"]),
    "authz": ((780, 110, 1070, 230), "authz.py  @authorize", ["ACL lookup, deny by default", "denied -> 404 / 403 + audit"]),
    "storage": ((780, 310, 1070, 430), "storage.py", ["encrypt, open, verify", "share, revoke, rotate"]),
    "crypto": ((780, 520, 1040, 640), "crypto.py", ["AES-256-GCM, X25519", "Ed25519, Argon2id, HKDF"]),
    "keystore": ((1090, 520, 1310, 640), "keystore.py", ["private keys in RAM", "wiped at logout"]),
    "audit": ((780, 760, 1070, 880), "audit.py", ["HMAC-SHA256 hash chain", "verify_chain()"]),
    "db": ((1410, 110, 1780, 270), "SQLite database", ["metadata, ACL, wrapped DEKs", "Argon2id hashes, wrapped", "private keys"]),
    "blobs": ((1410, 330, 1780, 450), "storage/<uuid>.bin", ["nonce | ciphertext | GCM tag", "nothing else"]),
    "auditdb": ((1410, 740, 1780, 850), "audit_log table", ["append-only (triggers)", "prev_hash, entry_hash"]),
    "env": ((1410, 880, 1780, 960), ".env", ["SECRET_KEY, AUDIT_KEY"]),
}
ARROWS = [           # (start, end, label, dashed)
    ((285, 425), (440, 425), "request + cookie\n+ CSRF token", False),
    ((440, 500), (285, 500), "page / download\n(no-store)", False),
    ((640, 390), (780, 190), "every document\nroute", False),
    ((925, 230), (925, 310), "allowed", False),
    ((1070, 160), (1410, 160), "ACL row for (user, document)?", False),
    ((1070, 350), (1410, 240), "metadata, wrapped DEK", False),
    ((1070, 400), (1410, 400), "ciphertext only", False),
    ((880, 430), (880, 520), "encrypt, wrap,\nsign, verify", False),
    ((1030, 430), (1180, 520), "session's\nprivate key", False),
    ((640, 530), (780, 800), "every security\nevent", False),
    ((1070, 800), (1410, 800), "append row", False),
    ((1410, 920), (1070, 850), "AUDIT_KEY", True),
]


def font(size: int, bold: bool = False):
    for name in (("arialbd.ttf", "DejaVuSans-Bold.ttf") if bold else ("arial.ttf", "DejaVuSans.ttf")):
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            continue
    return ImageFont.load_default(size)


def arrow(draw: ImageDraw.ImageDraw, start, end, dashed: bool) -> None:
    (x1, y1), (x2, y2) = start, end
    length = math.hypot(x2 - x1, y2 - y1)
    ux, uy = (x2 - x1) / length, (y2 - y1) / length
    if dashed:
        position = 0.0
        while position < length - 14:
            stop = min(position + 12, length - 14)
            draw.line([(x1 + ux * position, y1 + uy * position),
                       (x1 + ux * stop, y1 + uy * stop)], fill=INK, width=3)
            position += 22
    else:
        draw.line([start, (x2 - ux * 12, y2 - uy * 12)], fill=INK, width=3)
    left = (x2 - ux * 18 - uy * 8, y2 - uy * 18 + ux * 8)
    right = (x2 - ux * 18 + uy * 8, y2 - uy * 18 - ux * 8)
    draw.polygon([end, left, right], fill=INK)


def main() -> None:
    image = Image.new("RGB", (W, H), "white")
    draw = ImageDraw.Draw(image)
    title_font, box_title, box_text, label_font = font(26, True), font(21, True), font(17), font(16)

    draw.text((30, 14), "Secure Document Management System: components and data flows",
              font=title_font, fill=INK)
    for name, (box, fill, outline) in ZONES.items():
        draw.rounded_rectangle(box, radius=18, fill=fill, outline=outline, width=3)
        draw.text((box[0] + 16, box[1] + 10), name, font=box_title, fill=outline)

    for start, end, _, dashed in ARROWS:
        arrow(draw, start, end, dashed)

    for box, title, lines in BOXES.values():
        draw.rounded_rectangle(box, radius=10, fill="white", outline=INK, width=2)
        draw.text((box[0] + 12, box[1] + 10), title, font=box_title, fill=INK)
        for index, line in enumerate(lines):
            draw.text((box[0] + 12, box[1] + 42 + index * 23), line, font=box_text, fill=MUTED)

    for start, end, label, _ in ARROWS:      # labels last, on a white patch, so they stay readable
        cx, cy = (start[0] + end[0]) / 2, (start[1] + end[1]) / 2
        left, top, right, bottom = draw.multiline_textbbox((0, 0), label, font=label_font, align="center")
        width, height = right - left, bottom - top
        patch = (cx - width / 2 - 5, cy - height / 2 - 4, cx + width / 2 + 5, cy + height / 2 + 6)
        draw.rectangle(patch, fill="white")
        draw.multiline_text((cx - width / 2, cy - height / 2 - 2), label, font=label_font,
                            fill=INK, align="center")

    image.save(OUT)
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
