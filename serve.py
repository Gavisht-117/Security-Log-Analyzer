"""Local web demo for the final detector (Extra Trees + 404-burst scan rule + ATT&CK tactic model).

    python serve.py              # opens http://127.0.0.1:8766
    python serve.py --port 9000 --no-browser
"""
import bootstrap  # noqa: F401
import argparse
import json
import threading
import traceback
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import joblib

from src.hybrid import MODES, predict_documents

ROOT = Path(__file__).resolve().parent
ART = ROOT / "artifacts"
MAX_BYTES = 12 * 1024 * 1024
MAX_LINES = 20000
STATE = {"bundle": None, "training": False, "error": None}
LOCK = threading.Lock()
FAMILIES = ("apache_access", "linux_auth", "linux_syslog")


def load_bundle():
    STATE["bundle"] = joblib.load(ART / "hybrid_model.joblib")


def summary():
    """The headline numbers the page shows, collected from the saved experiment outputs."""
    hybrid = json.loads((ART / "hybrid_metrics.json").read_text(encoding="utf-8"))
    metrics = json.loads((ART / "metrics.json").read_text(encoding="utf-8"))
    significance_path = ART / "significance.json"
    significance = json.loads(significance_path.read_text(encoding="utf-8")) if significance_path.exists() else None
    web = hybrid["web_system"]
    steps = hybrid["attack_steps"]["balanced"]
    return {
        "model": STATE["bundle"]["supervised"]["label"],
        "trained_at": hybrid["trained_at_utc"],
        "web_system": {k: web[k] for k in ("model_only", "rule_only", "model_plus_rule")},
        "web_test": {"lines": web["test_lines"], "attacks": web["test_attacks"]},
        "operating_points": hybrid["operating_points"],
        "attack_steps": {f: {"detected": s["detected"], "steps": s["steps"]} for f, s in steps.items()},
        "thresholds": {"balanced": hybrid["supervised_thresholds"], "sensitive": hybrid["sensitive_thresholds"]},
        "models": [{"label": m["label"], "validation_macro_f1": m["validation_macro_f1"], "test_macro_f1": m["test_macro_f1"]}
                   for m in metrics["model_comparison"]],
        "cv": None if significance is None else {
            m: {"mean": v["macro_f1"]["mean"], "std": v["macro_f1"]["std"]}
            for m, v in significance["cross_validation"]["models"].items()},
        "tactic_accuracy": hybrid["tactic"]["test"]["accuracy"],
        "full_day": (json.loads((ART / "full_day.json").read_text(encoding="utf-8")) if (ART / "full_day.json").exists() else None),
        "feature_count": len(STATE["bundle"]["feature_names"]),
    }


def train_job():
    try:
        import train_hybrid
        train_hybrid.run(ROOT)
        load_bundle()
        STATE["error"] = None
    except Exception as error:  # reported to the page
        STATE["error"] = str(error)
        traceback.print_exc()
    finally:
        STATE["training"] = False


class Handler(BaseHTTPRequestHandler):
    STATIC = {"/": "web/index.html", "/app.js": "web/app.js", "/styles.css": "web/styles.css"}
    KINDS = {".html": "text/html", ".js": "text/javascript", ".css": "text/css"}

    def log_message(self, *args):
        pass

    def send(self, status, body, kind="application/json"):
        if not isinstance(body, bytes):
            body = json.dumps(body, ensure_ascii=False, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind if kind.startswith("image/") else kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        try:
            if self.path == "/api/summary":
                return self.send(200, summary())
            if self.path == "/api/status":
                return self.send(200, {"training": STATE["training"], "error": STATE["error"]})
            if self.path == "/api/samples":
                return self.send(200, [{"name": p.name, "text": p.read_text(encoding="utf-8-sig")}
                                       for p in sorted((ROOT / "samples").glob("*.log"))])
            if self.path.startswith("/figures/") and self.path.endswith(".png"):
                path = ROOT / "report" / "figures" / Path(self.path).name
                if path.is_file():
                    return self.send(200, path.read_bytes(), "image/png")
                return self.send(404, {"error": "Figure not found"})
            relative = self.STATIC.get(self.path)
            if not relative:
                return self.send(404, {"error": "Not found"})
            path = ROOT / relative
            return self.send(200, path.read_bytes(), self.KINDS[path.suffix])
        except Exception:
            traceback.print_exc()
            return self.send(500, {"error": "Server error. See the Python terminal."})

    def do_POST(self):
        # Loopback API for the local page only; refuse cross-site requests.
        origin = self.headers.get("Origin")
        if origin and origin != f"http://{self.headers.get('Host')}":
            return self.send(403, {"error": "Use the local demo page."})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length > MAX_BYTES:
                return self.send(413, {"error": "Maximum request size is 12 MB."})
            data = json.loads(self.rfile.read(length) or "{}")
            if self.path == "/api/train":
                with LOCK:
                    if STATE["training"]:
                        return self.send(409, {"error": "Training is already running."})
                    STATE["training"], STATE["error"] = True, None
                threading.Thread(target=train_job, daemon=True).start()
                return self.send(202, {"training": True})
            if self.path == "/api/predict":
                documents = data.get("documents", [])
                if not isinstance(documents, list) or not documents or len(documents) > 100:
                    raise ValueError("Send between 1 and 100 text documents.")
                if sum(len(str(d.get("text", "")).splitlines()) for d in documents) > MAX_LINES:
                    raise ValueError(f"Maximum {MAX_LINES:,} lines per run.")
                mode = data.get("mode", "balanced")
                if mode not in MODES:
                    raise ValueError("Unknown mode.")
                result = predict_documents(STATE["bundle"], documents, mode=mode, year=int(data.get("year", 2021)),
                                           timezone_offset=data.get("timezone_offset", "+00:00"))
                return self.send(200, result)
            return self.send(404, {"error": "Unknown action"})
        except (ValueError, TypeError, KeyError) as error:
            return self.send(400, {"error": str(error)})
        except Exception:
            traceback.print_exc()
            return self.send(500, {"error": "Processing failed. See the Python terminal."})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    if not (ART / "metrics.json").exists():
        print("First start: training the three-model comparison...", flush=True)
        import train
        train.run(ROOT)
    if not (ART / "hybrid_model.joblib").exists() or not (ART / "hybrid_metrics.json").exists():
        print("First start: training the detector and running its experiments (a few minutes)...", flush=True)
        import train_hybrid
        train_hybrid.run(ROOT)
    if not (ART / "full_day.json").exists():
        print("First start: scoring the full held-out web days...", flush=True)
        import full_day
        full_day.run(ROOT)
    load_bundle()
    server =ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    url = f"http://127.0.0.1:{args.port}"
    print(f"Security Log Analyzer: {url}\nKeep this window open. Ctrl+C stops the server.", flush=True)
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()


if __name__ == "__main__":
    main()
