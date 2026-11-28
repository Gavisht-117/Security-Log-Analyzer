"""Execute Model_Comparison.ipynb and save outputs as Model_Comparison_Executed.ipynb."""
import json
import io
import sys
from pathlib import Path
from contextlib import redirect_stdout, redirect_stderr

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import bootstrap

nb_path = ROOT / "notebooks" / "Model_Comparison.ipynb"
nb = json.loads(nb_path.read_text(encoding="utf-8"))

globs = {"__name__": "__main__", "__file__": str(ROOT / "notebooks" / "Model_Comparison.ipynb")}

print("Executing notebook cells...")
for idx, cell in enumerate(nb["cells"]):
    if cell["cell_type"] != "code":
        continue
    source = "".join(cell["source"])
    print(f"  Running cell {idx + 1}...")
    f_out = io.StringIO()
    f_err = io.StringIO()
    with redirect_stdout(f_out), redirect_stderr(f_err):
        exec(source, globs)
    stdout_val = f_out.getvalue()
    stderr_val = f_err.getvalue()
    
    outputs = []
    if stdout_val:
        outputs.append({
            "name": "stdout",
            "output_type": "stream",
            "text": stdout_val.splitlines(keepends=True)
        })
    if stderr_val:
        outputs.append({
            "name": "stderr",
            "output_type": "stream",
            "text": stderr_val.splitlines(keepends=True)
        })
    cell["outputs"] = outputs
    cell["execution_count"] = idx + 1

executed_path = ROOT / "notebooks" / "Model_Comparison_Executed.ipynb"
executed_path.write_text(json.dumps(nb, indent=2), encoding="utf-8")
print(f"Saved executed notebook to {executed_path}!")
