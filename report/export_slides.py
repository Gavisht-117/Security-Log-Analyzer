r"""Export every slide of a .pptx to PNG with Microsoft PowerPoint (for visual checks).

    ..\.venv\Scripts\python.exe report\export_slides.py deck.pptx out_folder [width_px]
"""
import sys
from pathlib import Path

import win32com.client

deck, out = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
width = int(sys.argv[3]) if len(sys.argv) > 3 else 1280
out.mkdir(parents=True, exist_ok=True)
for old in out.glob("slide-*.png"):
    old.unlink()
app = win32com.client.DispatchEx("PowerPoint.Application")
try:
    pres = app.Presentations.Open(str(deck), True, False, False)  # read-only, no window
    ratio = pres.PageSetup.SlideHeight / pres.PageSetup.SlideWidth
    for i, slide in enumerate(pres.Slides, start=1):
        slide.Export(str(out / f"slide-{i:02d}.png"), "PNG", width, int(width * ratio))
    print(f"exported {pres.Slides.Count} slides to {out}")
    pres.Close()
finally:
    app.Quit()
