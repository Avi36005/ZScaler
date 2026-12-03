"""Build only the technical proposal PDF from docs/src/proposal.html + proposal.css and check its format.

  uv run python docs/src/build_proposal.py        -> docs/Kryptonite_Technical_Proposal.pdf + checks
"""

import shutil
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parent
OUT = SRC.parent / "Kryptonite_Technical_Proposal.pdf"
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"


def build() -> None:
    build = SRC / "build"
    build.mkdir(exist_ok=True)
    for name in ("proposal.html", "proposal.css"):
        shutil.copy(SRC / name, build / name)
    subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                    f"--print-to-pdf={OUT}", (build / "proposal.html").as_uri()], check=True, capture_output=True)


def check() -> bool:
    import pymupdf as fitz

    doc = fitz.open(OUT)
    ok = True
    sizes, fonts, colours = [], set(), set()
    for page in doc:
        w, h = page.rect.width * 25.4 / 72, page.rect.height * 25.4 / 72
        if abs(w - 210) > 0.5 or abs(h - 297) > 0.5:
            print(f"page {page.number + 1}: not A4 ({w:.1f} x {h:.1f} mm)"); ok = False
        for b in page.get_text("dict")["blocks"]:
            for line in b.get("lines", []):
                for span in line["spans"]:
                    if span["text"].strip():
                        sizes.append(span["size"]); fonts.add(span["font"]); colours.add(span["color"])
        for d in page.get_drawings():
            if d.get("fill") not in (None, (1.0, 1.0, 1.0), (0.0, 0.0, 0.0)):  # black = bullet discs
                print(f"page {page.number + 1}: filled shape {d.get('fill')}"); ok = False
    print(f"pages: {len(doc)} (limit 5)"); ok &= len(doc) <= 5
    print(f"smallest text: {min(sizes):.2f} pt (limit 11)"); ok &= min(sizes) >= 11 - 1e-6
    print(f"fonts in spans: {sorted(fonts)}"); ok &= all("Times" in f for f in fonts)
    print(f"text colours: {sorted(hex(c) for c in colours)}"); ok &= colours == {0}
    for page in doc:  # one PNG per page for visual inspection
        page.get_pixmap(dpi=110).save(str(SRC / "build" / f"proposal-p{page.number + 1}.png"))
    return ok


if __name__ == "__main__":
    build()
    sys.exit(0 if check() else 1)
