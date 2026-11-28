"""Feature ablation for the web shortcut: does the model judge the request, or the server's response?

Variants (Extra Trees, same settings and validation thresholds as train.py):
  v1_features        original feature set (payload features excluded)
  payload            v1 + request-payload features
  payload_no_resp    payload features, response status/size excluded
Robustness check: for every held-out Apache record, score it twice with only the response swapped
(200 + typical size vs 404 + 656 bytes). The flip rate is the share of records whose verdict changes;
a model that reads the request content should be close to 0.
"""
import bootstrap
import json
import math
from pathlib import Path

import numpy as np
from sklearn.ensemble import ExtraTreesClassifier

from src.features import FEATURE_NAMES, PAYLOAD_FEATURES, RESPONSE_FEATURES
from src.models import FeatureSubset
from src.pipeline import grouped_arrays, load_groups, masks
from train import equal_family_weights, macro_f1, per_family_metrics, select_thresholds

ROOT = Path(__file__).resolve().parent
VARIANTS = {
    "v1_features": tuple(PAYLOAD_FEATURES),
    "payload": (),
    "payload_no_resp": tuple(RESPONSE_FEATURES),
}
STATUS, SIZE = FEATURE_NAMES.index("status_code"), FEATURE_NAMES.index("log_response_bytes")


def build(excluded):
    return FeatureSubset(ExtraTreesClassifier(n_estimators=300, max_features="sqrt", min_samples_leaf=2, random_state=42, n_jobs=2), excluded)


def flip_rate(model, values, threshold):
    ok, bad = values.copy(), values.copy()
    ok[:, STATUS], ok[:, SIZE] = 200, math.log1p(3000)
    bad[:, STATUS], bad[:, SIZE] = 404, math.log1p(656)
    a = model.predict_proba(ok)[:, 1] >= threshold
    b = model.predict_proba(bad)[:, 1] >= threshold
    return float(np.mean(a != b)), float(np.mean(b & ~a))


def main():
    groups, _, _ = load_groups(ROOT)
    tx, ty, tw, _ = grouped_arrays(groups, "train")
    vx, vy, vw, _ = grouped_arrays(groups, "validation")
    sx, sy, sw, _ = grouped_arrays(groups, "test")
    apache = masks(sx)["apache_access"]
    results = {}
    for name, excluded in VARIANTS.items():
        model = build(excluded)
        model.fit(tx, ty, sample_weight=equal_family_weights(tx, tw))
        thresholds, validation = select_thresholds(vy, model.predict_proba(vx)[:, 1], vw, masks(vx))
        test = per_family_metrics(sy, model.predict_proba(sx)[:, 1], sw, sx, thresholds)
        flips, to_attack = flip_rate(model, sx[apache], thresholds["apache_access"])
        importance = sorted(zip(FEATURE_NAMES, model.feature_importances_), key=lambda kv: -kv[1])
        web_importance = [(n, round(float(v), 4)) for n, v in importance if not n.startswith(("message_", "service_", "event_", "prior_"))][:8]
        results[name] = {
            "excluded": list(excluded), "thresholds": thresholds,
            "validation_macro_f1": macro_f1(validation), "test_macro_f1": macro_f1(test),
            "test_f1": {f: m["attack_f1"] for f, m in test.items()},
            "apache_flip_rate": flips, "apache_flip_to_attack_rate": to_attack, "top_web_features": web_importance,
        }
        r = results[name]
        print(f"{name:<16} val {r['validation_macro_f1']:.4f}  test {r['test_macro_f1']:.4f}  "
              f"apache F1 {r['test_f1']['apache_access']:.4f}  flip {flips:.1%} (benign->attack {to_attack:.1%})")
        print("                 top web features:", web_importance[:5])
    (ROOT / "artifacts" / "ablation.json").write_text(json.dumps(results, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
