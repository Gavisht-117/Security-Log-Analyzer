"""Is any of the three models actually better? Statistical comparison of RF, Extra Trees and XGBoost.

Part A - held-out test set (same models, same validation thresholds as train.py):
  * paired bootstrap of macro-F1 differences, record-level and capture-level
  * exact McNemar test on record-level correctness
Part B - repeated grouped cross-validation over every capture (5 folds x 5 repeats):
  * Nadeau-Bengio corrected resampled t-test on macro F1 and macro average precision
  * Friedman test across the three models
"""
import bootstrap
import json
import time
from pathlib import Path

import numpy as np
from scipy import stats
from sklearn.metrics import average_precision_score
from sklearn.model_selection import StratifiedGroupKFold

from src.evaluation import (capture_units, corrected_resampled_t, expand, family_f1, macro, mcnemar,
                            paired_bootstrap)
from src.features import FAMILIES
from src.pipeline import grouped_arrays, load_groups, masks
from train import candidate_models, equal_family_weights, select_thresholds

ROOT = Path(__file__).resolve().parent
FAMILY_CODE = {family: index for index, family in enumerate(FAMILIES)}


def held_out(groups, models):
    train_x, train_y, train_w, _ = grouped_arrays(groups, "train")
    valid_x, valid_y, valid_w, _ = grouped_arrays(groups, "validation")
    test_x, test_y, test_w, test_c, test_f, _ = capture_units(groups, {"test"})
    test_x, test_y, test_c, test_f = expand(test_x, test_y, test_c, test_f, weights=test_w)
    predictions, scores, timing = {}, {}, {}
    for name, spec in models.items():
        model = spec["build"]()
        model.fit(train_x, train_y, sample_weight=equal_family_weights(train_x, train_w))
        thresholds, _ = select_thresholds(valid_y, model.predict_proba(valid_x)[:, 1], valid_w, masks(valid_x))
        started = time.perf_counter()
        score = model.predict_proba(test_x)[:, 1]
        timing[name] = round((time.perf_counter() - started) / len(test_x) * 1000 * 1000, 2)
        cut = np.asarray([thresholds[family] for family in test_f])
        predictions[name] = (score >= cut).astype(int)
        scores[name] = score
    point = {name: family_f1(test_y, predictions[name], test_f) for name in models}
    names = list(models)
    return {
        "records": int(len(test_y)), "captures": int(len(np.unique(test_c))),
        "macro_f1": {name: macro(point[name]) for name in names},
        "family_f1": point,
        "inference_ms_per_1000_records": timing,
        "bootstrap_records": paired_bootstrap(test_y, test_f, predictions),
        "bootstrap_captures": paired_bootstrap(test_y, test_f, predictions, clusters=test_c),
        "mcnemar": [dict(a=a, b=b, **mcnemar(test_y, predictions[a], predictions[b]))
                    for i, a in enumerate(names) for b in names[i + 1:]],
    }


def cross_validated(groups, models, folds=5, repeats=5):
    x, y, w, captures, families, _ = capture_units(groups, {"train", "validation", "test"})
    strata = np.asarray([FAMILY_CODE[f] * 2 + t for f, t in zip(families, y)])
    results = {name: {"macro_f1": [], "macro_ap": []} for name in models}
    sizes = []
    for repeat in range(repeats):
        splitter = StratifiedGroupKFold(n_splits=folds, shuffle=True, random_state=repeat)
        for train_index, test_index in splitter.split(x, strata, captures):
            sizes.append((w[train_index].sum(), w[test_index].sum()))
            fit_x, fit_y, fit_w = x[train_index], y[train_index], w[train_index]
            for name, spec in models.items():
                model = spec["build"]()
                model.fit(fit_x, fit_y, sample_weight=equal_family_weights(fit_x, fit_w))
                score = model.predict_proba(x[test_index])[:, 1]
                ty, tw, tf = y[test_index], w[test_index], families[test_index]
                f1s, aps = {}, {}
                for family in FAMILIES:
                    mask = tf == family
                    if mask.sum() == 0 or len(set(ty[mask])) < 2:
                        continue
                    predicted = (score[mask] >= 0.5).astype(int)
                    yy, pp = expand(ty[mask], predicted, weights=tw[mask])
                    f1s.update(family_f1(yy, pp, np.full(len(yy), family)))
                    aps[family] = average_precision_score(ty[mask], score[mask], sample_weight=tw[mask])
                results[name]["macro_f1"].append(macro(f1s))
                results[name]["macro_ap"].append(float(np.mean(list(aps.values()))))
    train_size, test_size = np.mean(sizes, axis=0)
    names = list(models)
    summary = {"folds": folds, "repeats": repeats, "grouping": "capture", "threshold": 0.5, "models": {}, "pairs": [], "friedman": {}}
    for name in names:
        summary["models"][name] = {metric: {"mean": float(np.mean(v)), "std": float(np.std(v, ddof=1)), "scores": v}
                                   for metric, v in results[name].items()}
    for metric in ("macro_f1", "macro_ap"):
        for i, a in enumerate(names):
            for b in names[i + 1:]:
                diff = np.asarray(results[a][metric]) - np.asarray(results[b][metric])
                summary["pairs"].append(dict(metric=metric, a=a, b=b, **corrected_resampled_t(diff, train_size, test_size)))
        statistic, p_value = stats.friedmanchisquare(*[results[name][metric] for name in names])
        summary["friedman"][metric] = {"statistic": float(statistic), "p_value": float(p_value)}
    return summary


def main():
    groups, _, _ = load_groups(ROOT)
    models = candidate_models()
    labels = {name: spec["label"] for name, spec in models.items()}
    report = {"labels": labels, "held_out": held_out(groups, models), "cross_validation": cross_validated(groups, models)}
    (ROOT / "artifacts" / "significance.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    h, cv = report["held_out"], report["cross_validation"]
    print(f"HELD-OUT TEST ({h['records']} records, {h['captures']} captures)")
    for name in models:
        rb = h["bootstrap_records"]["models"][name]["ci95"]
        cb = h["bootstrap_captures"]["models"][name]["ci95"]
        print(f"  {labels[name]:<14} macro F1 {h['macro_f1'][name]:.4f}  record CI [{rb[0]:.3f}, {rb[1]:.3f}]"
              f"  capture CI [{cb[0]:.3f}, {cb[1]:.3f}]  {h['inference_ms_per_1000_records'][name]} ms/1k")
    for kind in ("bootstrap_records", "bootstrap_captures"):
        for pair in h[kind]["pairs"]:
            print(f"  {kind:<19} {labels[pair['a']]} - {labels[pair['b']]}: {pair['mean_difference']:+.4f}"
                  f" CI [{pair['ci95'][0]:+.4f}, {pair['ci95'][1]:+.4f}] p={pair['p_value']:.3f}")
    for pair in h["mcnemar"]:
        print(f"  McNemar {labels[pair['a']]} vs {labels[pair['b']]}: {pair['only_a_correct']} vs {pair['only_b_correct']} p={pair['p_value']:.4f}")
    print(f"\nGROUPED CV ({cv['folds']} folds x {cv['repeats']} repeats, grouped by capture)")
    for name in models:
        m = cv["models"][name]
        print(f"  {labels[name]:<14} macro F1 {m['macro_f1']['mean']:.4f} +/- {m['macro_f1']['std']:.4f}"
              f"   macro AP {m['macro_ap']['mean']:.4f} +/- {m['macro_ap']['std']:.4f}")
    for pair in cv["pairs"]:
        print(f"  {pair['metric']:<9} {labels[pair['a']]} - {labels[pair['b']]}: {pair['mean_difference']:+.4f} p={pair['p_value']:.3f}")
    for metric, values in cv["friedman"].items():
        print(f"  Friedman {metric}: chi2={values['statistic']:.2f} p={values['p_value']:.4f}")


if __name__ == "__main__":
    main()
