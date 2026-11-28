"""Evaluate the final detector on complete days of web traffic, at their real attack rate.

The held-out test sample is balanced (equal attack and normal lines), which inflates precision. The
Organization X publisher labels every line of a day with its pattern rules, so the held-out web days can
also be scored in full. Flags on lines the rules call normal are sorted into:
  scan rule        - flagged by the 404-burst rule
  clear marker     - the request contains an obvious attack string (traversal, /etc/passwd, SQL, shell ...)
  no clear marker  - flagged by the model without such a string (often probes for known vulnerable paths)
Writes artifacts/full_day.json.
"""
import bootstrap  # noqa: F401
import collections
import json
import re
from pathlib import Path

import joblib

from src.hybrid import predict_documents
from src.pipeline import read_jsonl

ROOT = Path(__file__).resolve().parent
STRONG = ("payload_sensitive_file", "payload_traversal_count", "payload_sql_tautology", "payload_sql_keyword_count",
          "payload_script_tag", "payload_js_event_or_call", "payload_shell_command", "payload_template_injection",
          "payload_java_reflection", "payload_php_wrapper", "payload_embedded_url")
STATUS = re.compile(r'" (\d{3}) ')


def rates(c):
    tp, fp, fn, tn = c["tp"], c["fp"], c["fn"], c["tn"]
    return {"lines": tp + fp + fn + tn, "attacks": tp + fn, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "attack_share": (tp + fn) / max(1, tp + fp + fn + tn),
            "precision_vs_labels": tp / max(1, tp + fp), "recall": tp / max(1, tp + fn),
            "false_positive_rate": fp / max(1, fp + tn)}


def run(root=ROOT):
    root = Path(root)
    manifest = json.loads((root / "data/model_comparison_manifest.json").read_text(encoding="utf-8"))
    by_capture = collections.defaultdict(list)
    for row in read_jsonl(root / "data" / manifest["records_path"]):
        if row["log_type"] == "apache_access" and row["capture"].startswith("web_org_x") and row["split"] == "test":
            by_capture[row["capture"]].append(row)
    bundle = joblib.load(root / "artifacts" / "hybrid_model.joblib")
    total = collections.Counter()
    kinds = collections.Counter()
    no_marker_status = collections.Counter()
    examples = collections.defaultdict(list)
    days = {}
    for capture, rows in sorted(by_capture.items()):
        files = collections.defaultdict(list)
        for row in rows:
            files[row["source_file"]].append(row)
        documents, index = [], {}
        for name, items in files.items():
            items.sort(key=lambda r: r["line_number"])
            documents.append({"name": name, "text": "\n".join(r["raw_line"] for r in items)})
            for position, row in enumerate(items, start=1):
                index[(name, position)] = row
        predictions = predict_documents(bundle, documents)["predictions"]
        counts = collections.Counter()
        for p in predictions:
            row = index[(p["event"]["source_file"], p["event"]["line_number"])]
            attack, flagged = row["reference_target"] == 1, p["verdict"] != "benign"
            counts["tp" if attack and flagged else "fn" if attack else "fp" if flagged else "tn"] += 1
            if flagged and not attack:
                if p["verdict"] == "scan-behaviour":
                    kind = "scan rule"
                elif any(p["signals"].get(k) for k in STRONG):
                    kind = "clear marker"
                else:
                    kind = "no clear marker"
                    match = STATUS.search(row["raw_line"])
                    no_marker_status[match.group(1) if match else "unknown"] += 1
                kinds[kind] += 1
                if len(examples[kind]) < 6:
                    examples[kind].append(row["raw_line"][:160])
        days[capture] = rates(counts)
        total.update(counts)
    result = {
        "days": days, "total": rates(total),
        "unlabelled_flags": {"by_kind": dict(kinds), "no_marker_status_codes": dict(no_marker_status), "examples": dict(examples)},
        "note": "Precision is against the publisher's pattern-rule labels; flags on lines those rules miss count as false positives.",
    }
    (root / "artifacts" / "full_day.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    t = result["total"]
    print(f"Full held-out web days ({len(days)}): {t['lines']:,} lines, {t['attacks']} attacks ({t['attack_share']:.1%})")
    print(f"  recall {t['recall']:.3f}  false-positive rate {t['false_positive_rate']:.4f}  precision vs labels {t['precision_vs_labels']:.3f}")
    print(f"  flags on lines labelled normal: {dict(kinds)}; no-marker status codes: {dict(no_marker_status)}")
    for day, r in days.items():
        print(f"  {day}: {r['lines']:,} lines, {r['attacks']} attacks, recall {r['recall']:.3f}, FPR {r['false_positive_rate']:.4f}, precision {r['precision_vs_labels']:.3f}")
    return result


if __name__ == "__main__":
    run()
