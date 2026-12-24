"""Generate packaging/azul.ico (multi-size) from the repo-root icon.png logo.

Run:  python packaging/make_icon.py
The .ico is committed so release builds don't need to regenerate it.
Note: the shipped azul.ico (ox0n chrome logo pack, 2026-12-23) is derived
from the black-background master so the neon glow keeps its dark ground at
small exe-icon sizes; regenerating from the transparent icon.png here
would change that. Prefer updating the pack's .ico directly.
"""
from pathlib import Path

from PIL import Image

root = Path(__file__).resolve().parent.parent
src = root / "icon.png"
if not src.is_file():
    raise SystemExit(f"logo not found: {src} (expected the AZUL icon.png at repo root)")

img = Image.open(src).convert("RGBA")
# centre-crop to square (source is already square; be defensive anyway)
w, h = img.size
side = min(w, h)
img = img.crop(((w - side) // 2, (h - side) // 2, (w + side) // 2, (h + side) // 2))
img = img.resize((512, 512), Image.LANCZOS)

out = Path(__file__).resolve().parent / "azul.ico"
img.save(out, format="ICO",
         sizes=[(16, 16), (20, 20), (24, 24), (32, 32), (40, 40),
                (48, 48), (64, 64), (128, 128), (256, 256)])
print("wrote", out, out.stat().st_size, "bytes from", src)
