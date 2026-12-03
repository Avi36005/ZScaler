"""Export docs/architecture.svg as a one-page A4 landscape vector PDF (selectable text) plus PNG and WebP previews.

  uv run --no-project --with pymupdf --with pillow python docs/src/build_architecture.py
"""

import subprocess
from pathlib import Path

DOCS = Path(__file__).resolve().parents[1]
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"


def main() -> None:
    svg = (DOCS / "architecture.svg").read_text()
    html = DOCS / "src" / "build" / "architecture.html"
    html.parent.mkdir(exist_ok=True)
    html.write_text('<!doctype html><html><head><meta charset="utf-8"><style>@page{size:A4 landscape;margin:0}'
                    'html,body{margin:0;background:#fff}svg{display:block;width:297mm;height:210mm}</style></head>'
                    f"<body>{svg}</body></html>")  # inline, so the PDF keeps the text as text
    pdf = DOCS / "Kryptonite_Architecture.pdf"
    subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-pdf-header-footer", f"--print-to-pdf={pdf}",
                    html.as_uri()], check=True, capture_output=True)

    import pymupdf
    from PIL import Image

    doc = pymupdf.open(pdf)
    page = doc[0]
    w, h = page.rect.width * 25.4 / 72, page.rect.height * 25.4 / 72
    sizes = [s["size"] for b in page.get_text("dict")["blocks"] for ln in b.get("lines", []) for s in ln["spans"]
             if s["text"].strip()]
    fonts = {s["font"] for b in page.get_text("dict")["blocks"] for ln in b.get("lines", []) for s in ln["spans"]}
    words = len(page.get_text().split()) - len("Kryptonite: Inline Security Broker for AI Agents".split())
    print(f"pages {len(doc)}; {w:.1f} x {h:.1f} mm; smallest text {min(sizes):.2f} pt; fonts {sorted(fonts)}; "
          f"words excluding title {words}")
    pix = page.get_pixmap(dpi=200)
    png = DOCS / "architecture.png"
    pix.save(str(png))
    Image.open(png).save(DOCS / "architecture.webp", "WEBP", quality=92, method=6)
    page.get_pixmap(dpi=96).save(str(html.parent / "architecture-laptop.png"))


if __name__ == "__main__":
    main()
