"""Re-embed metrics and predictions into Saved_Model_Results.html."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
metrics_path = ROOT / "artifacts" / "metrics.json"
demo_path = ROOT / "artifacts" / "demo_predictions.json"
manifest_path = ROOT / "data" / "model_comparison_manifest.json"
html_path = ROOT / "Saved_Model_Results.html"

metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
demo = json.loads(demo_path.read_text(encoding="utf-8"))
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

saved_run = {
    "metrics": metrics,
    "predictions": demo,
    "manifest": manifest,
}

content = html_path.read_text(encoding="utf-8")
pattern = r"window\.SAVED_RUN\s*=\s*\{.*?\};"
replacement = f"window.SAVED_RUN = {json.dumps(saved_run)};"

new_content = re.sub(pattern, replacement, content, flags=re.DOTALL)
html_path.write_text(new_content, encoding="utf-8")
print(f"Updated {html_path} ({len(new_content)} bytes)")
