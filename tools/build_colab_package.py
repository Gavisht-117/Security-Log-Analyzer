"""Build the light Colab package: code + records file + notebook, without the 115 MB raw evidence or trained models.

Output: <workspace>/outputs/ML_Hybrid/Hybrid_Analyzer_Package.zip and a copy of the notebook next to it.
"""
import hashlib
import shutil
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.create_hybrid_notebook import build  # noqa: E402

OUTPUT = ROOT.parent / "outputs" / "ML_Hybrid"
INCLUDE_DIRS = ("src", "tests", "tools", "samples", "web", "report")  # notebooks: only the hybrid one, added below
INCLUDE_FILES = ("bootstrap.py", "notebook_setup.py", "project.json", "requirements.txt", "train.py", "significance.py",
                 "ablation.py", "train_hybrid.py", "analyze.py", "serve.py", "README.txt", "REPORT.md", "START_HERE.txt",
                 "run_demo.ps1", "Run_ML_Demo.cmd", "full_day.py")
DATA_FILES = ("model_comparison_manifest.json", "model_comparison_records.jsonl.gz", "evaluation_protocol.json")


def main():
    notebook = build()
    OUTPUT.mkdir(parents=True, exist_ok=True)
    target = OUTPUT / "Hybrid_Analyzer_Package.zip"
    files = [ROOT / name for name in INCLUDE_FILES] + [ROOT / "data" / name for name in DATA_FILES] + [notebook]
    for folder in INCLUDE_DIRS:
        files += [p for p in (ROOT / folder).rglob("*") if p.is_file() and "__pycache__" not in p.parts]
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for path in sorted(set(files)):
            archive.write(path, arcname=(Path("ml-hybrid") / path.relative_to(ROOT)).as_posix())
    shutil.copy2(notebook, OUTPUT / notebook.name)
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    print(f"{target}  {target.stat().st_size / 1e6:.1f} MB  {len(set(files))} files  sha256 {digest[:16]}...")


if __name__ == "__main__":
    main()
