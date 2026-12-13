"""Generate packaging/azul.ico (multi-size) from the tray emblem drawing.

Run:  python packaging/make_icon.py
The .ico is committed so release builds don't need to regenerate it.
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from azul.tray import make_icon_image  # noqa: E402  (needs Pillow)

out = Path(__file__).resolve().parent / "azul.ico"
img = make_icon_image(256)
img.save(out, format="ICO",
         sizes=[(16, 16), (20, 20), (24, 24), (32, 32), (40, 40),
                (48, 48), (64, 64), (128, 128), (256, 256)])
print("wrote", out, out.stat().st_size, "bytes")
