"""Scan log files with the detector (Extra Trees + 404-burst scan rule + ATT&CK tactic).

Usage:
    python analyze.py /var/log/auth.log access.log syslog
    python analyze.py auth.log --all          # also print benign lines
    python analyze.py auth.log --sensitive    # lower thresholds, fewer misses, more false alarms
    python analyze.py access.log --json out.json
Exit code 0 when nothing is flagged, 1 when at least one event is flagged, 2 on usage errors.
"""
import bootstrap  # noqa: F401
import argparse
import collections
import json
import sys
from pathlib import Path

import joblib

from src.hybrid import predict_documents

ROOT = Path(__file__).resolve().parent
MARK = {"known-attack": "ATTACK", "novel-anomaly": "ANOMALY", "scan-behaviour": "SCAN  ", "benign": "ok    "}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Hybrid security log analyzer (Apache access, Linux auth, syslog).")
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--model", type=Path, default=ROOT / "artifacts" / "hybrid_model.joblib")
    parser.add_argument("--all", action="store_true", help="print benign events too")
    parser.add_argument("--sensitive", action="store_true",
                        help="lower Linux thresholds: fewer missed attacks, more false alarms (precision >= 0.90 on validation)")
    parser.add_argument("--json", type=Path, help="write full results as JSON")
    args = parser.parse_args(argv)

    missing = [str(f) for f in args.files if not f.is_file()]
    if missing:
        parser.error("file not found: " + ", ".join(missing))
    bundle = joblib.load(args.model)
    documents = [{"name": f.name, "text": f.read_text(encoding="utf-8", errors="replace")} for f in args.files]
    mode = "sensitive" if args.sensitive else "balanced"
    result = predict_documents(bundle, documents, mode=mode)
    predictions = result["predictions"]

    print(f"mode: {mode}  thresholds: {bundle['supervised']['thresholds' if mode == 'balanced' else 'sensitive_thresholds']}\n")
    for p in predictions:
        if p["verdict"] == "benign" and not args.all:
            continue
        event = p["event"]
        tactic = f"[{p['tactic']}]" if p["tactic"] else ""
        print(f"{MARK[p['verdict']]} {event['source_file']}:{event['line_number']:<6} score={p['attack_score']:.2f} "
              f"{tactic:<24} {event['raw_line'][:110]}")

    verdicts = collections.Counter(p["verdict"] for p in predictions)
    tactics = collections.Counter(p["tactic"] for p in predictions if p["tactic"])
    print(f"\n{len(predictions)} events parsed, {result['summary'].get('rejected_lines', 0)} lines not recognised")
    print("verdicts:", dict(verdicts))
    if tactics:
        print("tactics: ", dict(tactics.most_common()))
    if args.json:
        args.json.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
        print("JSON written to", args.json)
    return 1 if any(p["verdict"] != "benign" for p in predictions) else 0


if __name__ == "__main__":
    sys.exit(main())
