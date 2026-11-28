r"""Open the generated report in Microsoft Word, update TOC / figure and table lists / numbering, save, export PDF.

Run from ml-hybrid:  ..\.venv\Scripts\python.exe report\finalize_report.py [page-image-folder]
If a folder is given, every PDF page is also rendered to PNG there for checking.
"""
import sys
from pathlib import Path

import win32com.client

ROOT = Path(__file__).resolve().parents[1]
DOCX = ROOT.parent / "outputs" / "ML_Hybrid" / "ML_Project_Report.docx"
PDF = DOCX.with_suffix(".pdf")

word = win32com.client.DispatchEx("Word.Application")
word.Visible = False
word.DisplayAlerts = 0
try:
    doc = word.Documents.Open(str(DOCX))
    for _ in range(2):  # second pass fixes page numbers that moved when the lists were filled in
        doc.Fields.Update()
        for toc in doc.TablesOfContents:
            toc.Update()
        for tof in doc.TablesOfFigures:
            tof.Update()
    pages = doc.ComputeStatistics(2)  # wdStatisticPages
    doc.Save()
    doc.ExportAsFixedFormat(str(PDF), 17)  # wdExportFormatPDF
    doc.Close(False)
finally:
    word.Quit()
print(f"updated {DOCX.name}: {pages} pages; exported {PDF.name}")

if len(sys.argv) > 1:
    import fitz
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    with fitz.open(PDF) as pdf:
        for i, page in enumerate(pdf, start=1):
            page.get_pixmap(dpi=60).save(out / f"page-{i:02d}.png")
    print("page images in", out)
