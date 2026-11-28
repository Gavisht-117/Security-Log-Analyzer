"""Train three classifiers on one fixed corpus and choose the winner on validation data."""
import bootstrap
import collections
import datetime
import gzip
import json
import time
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.metrics import accuracy_score, average_precision_score, balanced_accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from xgboost import XGBClassifier

from src.features import FEATURE_NAMES, FAMILIES, RESPONSE_FEATURES, SCHEMA_VERSION
from src.models import FeatureSubset
from src.pipeline import grouped_arrays, load_groups, masks, score_event

ROOT = Path(__file__).resolve().parent
THRESHOLD_GRID = (0.05, 0.1, 0.2, 0.35, 0.5, 0.65, 0.8, 0.9, 0.95)


def metrics(targets, scores, weights, threshold):
    predicted = (scores >= threshold).astype(int)
    options = {"sample_weight": weights}
    positives = int(weights[targets == 1].sum())
    negatives = int(weights[targets == 0].sum())
    return {
        "records": int(weights.sum()), "attack_reference": positives, "background_reference": negatives,
        "accuracy": float(accuracy_score(targets, predicted, **options)),
        "attack_precision": float(precision_score(targets, predicted, zero_division=0, **options)),
        "attack_recall": float(recall_score(targets, predicted, zero_division=0, **options)),
        "attack_f1": float(f1_score(targets, predicted, zero_division=0, **options)),
        "balanced_accuracy": float(balanced_accuracy_score(targets, predicted, **options)),
        "roc_auc": float(roc_auc_score(targets, scores, **options)),
        "average_precision": float(average_precision_score(targets, scores, **options)),
        "confusion_matrix": confusion_matrix(targets, predicted, labels=[0, 1], **options).astype(int).tolist(),
        "predicted_attack": int(weights[predicted == 1].sum()),
    }


def equal_family_weights(values, raw_weights):
    result = np.zeros(len(raw_weights), dtype=float)
    for family, mask in masks(values).items():
        if not mask.any():
            raise ValueError("Missing training family: " + family)
        result[mask] = raw_weights[mask] / raw_weights[mask].sum() / len(FAMILIES)
    return result * raw_weights.sum()


# Response status/size are excluded from every model: in this corpus they act as a label proxy
# (see ablation.py). Directory scans, which are only visible through 404 bursts, are handled by a
# rate rule in src/hybrid.py instead of by the per-line classifier.
MODEL_EXCLUDED = tuple(RESPONSE_FEATURES)


def candidate_models():
    return {
        "random_forest": {
            "label": "Random Forest",
            "parameters": {"n_estimators": 300, "max_features": "sqrt", "min_samples_leaf": 2, "random_state": 42, "n_jobs": 2, "excluded": list(MODEL_EXCLUDED)},
            "build": lambda: FeatureSubset(RandomForestClassifier(n_estimators=300, max_features="sqrt", min_samples_leaf=2, random_state=42, n_jobs=2), MODEL_EXCLUDED),
        },
        "extra_trees": {
            "label": "Extra Trees",
            "parameters": {"n_estimators": 300, "max_features": "sqrt", "min_samples_leaf": 2, "random_state": 42, "n_jobs": 2, "excluded": list(MODEL_EXCLUDED)},
            "build": lambda: FeatureSubset(ExtraTreesClassifier(n_estimators=300, max_features="sqrt", min_samples_leaf=2, random_state=42, n_jobs=2), MODEL_EXCLUDED),
        },
        "xgboost": {
            "label": "XGBoost",
            "parameters": {"n_estimators": 250, "max_depth": 6, "learning_rate": 0.06, "subsample": 0.8, "colsample_bytree": 0.8, "min_child_weight": 2, "reg_lambda": 1.0, "random_state": 42, "n_jobs": 2, "excluded": list(MODEL_EXCLUDED)},
            "build": lambda: FeatureSubset(XGBClassifier(
                n_estimators=250, max_depth=6, learning_rate=0.06, subsample=0.8, colsample_bytree=0.8,
                min_child_weight=2, reg_lambda=1.0, random_state=42, n_jobs=2, objective="binary:logistic",
                eval_metric="logloss", tree_method="hist",
            ), MODEL_EXCLUDED),
        },
    }


def select_thresholds(targets, scores, weights, family_masks):
    thresholds, validation = {}, {}
    for family, mask in family_masks.items():
        threshold = max(THRESHOLD_GRID, key=lambda value: (
            f1_score(targets[mask], scores[mask] >= value, sample_weight=weights[mask], zero_division=0), value
        ))
        thresholds[family] = float(threshold)
        validation[family] = metrics(targets[mask], scores[mask], weights[mask], threshold)
    return thresholds, validation


def per_family_metrics(targets, scores, weights, values, thresholds):
    return {
        family: metrics(targets[mask], scores[mask], weights[mask], thresholds[family])
        for family, mask in masks(values).items()
    }


def macro_f1(per_family):
    return float(np.mean([values["attack_f1"] for values in per_family.values()]))


def run(root=ROOT, rebuild=False):
    root = Path(root)
    output = root / "artifacts"
    output.mkdir(exist_ok=True)
    groups, audit, manifest = load_groups(root, rebuild=rebuild)
    partitions = {split: grouped_arrays(groups, split) for split in ("train", "validation", "test")}
    train_x, train_y, train_counts, _ = partitions["train"]
    valid_x, valid_y, valid_counts, _ = partitions["validation"]
    test_x, test_y, test_counts, test_ids = partitions["test"]
    for split, (values, targets, _, _) in partitions.items():
        for family, mask in masks(values).items():
            if set(targets[mask]) != {0, 1}:
                raise ValueError(f"{split} lacks both target classes for {family}")
    fit_weights = equal_family_weights(train_x, train_counts)
    candidates = []
    started = time.perf_counter()
    for name, specification in candidate_models().items():
        model = specification["build"]()
        candidate_start = time.perf_counter()
        model.fit(train_x, train_y, sample_weight=fit_weights)
        valid_scores = model.predict_proba(valid_x)[:, 1]
        thresholds, validation = select_thresholds(valid_y, valid_scores, valid_counts, masks(valid_x))
        test_scores = model.predict_proba(test_x)[:, 1]
        test = per_family_metrics(test_y, test_scores, test_counts, test_x, thresholds)
        candidate = {
            "name": name, "label": specification["label"], "parameters": specification["parameters"],
            "validation_thresholds": thresholds, "validation": validation, "validation_macro_f1": macro_f1(validation),
            "test": test, "test_macro_f1": macro_f1(test), "fit_seconds": round(time.perf_counter() - candidate_start, 3),
            "model": model,
        }
        candidates.append(candidate)
        print(f"{specification['label']}: validation macro F1 {candidate['validation_macro_f1']:.4f}", flush=True)
    winner = max(candidates, key=lambda candidate: candidate["validation_macro_f1"])
    thresholds = winner["validation_thresholds"]
    for candidate in candidates:
        candidate_bundle = {
            "model": candidate["model"], "selected_model": candidate["name"], "selected_model_label": candidate["label"],
            "thresholds": candidate["validation_thresholds"], "feature_names": FEATURE_NAMES, "feature_schema": SCHEMA_VERSION,
            "scope": list(FAMILIES), "target_names": ["background_reference", "attack_reference"],
            "dataset_name": manifest["name"], "selection_basis": "Candidate model in three-model comparison.",
            "label_coverage": audit["target_counts"],
        }
        joblib.dump(candidate_bundle, output / f"{candidate['name']}.joblib", compress=3)
    bundle = {
        "model": winner["model"], "selected_model": winner["name"], "selected_model_label": winner["label"],
        "thresholds": thresholds, "feature_names": FEATURE_NAMES, "feature_schema": SCHEMA_VERSION,
        "scope": list(FAMILIES), "target_names": ["background_reference", "attack_reference"],
        "dataset_name": manifest["name"], "selection_basis": "Highest macro F1 across the three log families on validation only.",
        "label_coverage": audit["target_counts"],
    }
    joblib.dump(bundle, output / "selected_model.joblib", compress=3)
    examples, buckets = [], collections.Counter()
    test_scores = winner["model"].predict_proba(test_x)[:, 1]
    group_lookup = {group["group_id"]: group for group in groups if group["split"] == "test"}
    for group_id, target, score in zip(test_ids, test_y, test_scores):
        group = group_lookup[group_id]
        family = group["log_type"]
        for example in group["examples"].values():
            row = example["row"]
            if row["reference_target"] != int(target):
                continue
            key = (family, int(target))
            if buckets[key] >= 5:
                continue
            examples.append(score_event(bundle, example["event"], row["reference_labels"], "test", float(score), row))
            buckets[key] += 1
    with gzip.open(output / "feature_group_predictions.csv.gz", "wt", encoding="utf-8", newline="") as handle:
        import csv
        writer = csv.writer(handle)
        writer.writerow(["feature_group", "split", "log_type", "target", "represented_records", "attack_score", "threshold", "prediction"])
        for candidate in candidates:
            if candidate["name"] == winner["name"]:
                scores = candidate["model"].predict_proba(test_x)[:, 1]
                for group_id, values, target, count, score in zip(test_ids, test_x, test_y, test_counts, scores):
                    family = next(name for name, mask in masks(np.asarray([values])).items() if mask[0])
                    writer.writerow([group_id, "test", family, int(target), int(count), float(score), thresholds[family], int(score >= thresholds[family])])
                break
    comparison = []
    for candidate in candidates:
        comparison.append({key: value for key, value in candidate.items() if key != "model"})
    importance = getattr(winner["model"], "feature_importances_", np.zeros(len(FEATURE_NAMES)))
    report = {
        "dataset": manifest, "feature_schema": SCHEMA_VERSION, "feature_count": len(FEATURE_NAMES),
        "trained_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(), "sklearn_version": sklearn.__version__,
        "xgboost_version": __import__("xgboost").__version__, "training_seconds": round(time.perf_counter() - started, 3),
        "model_comparison": comparison, "selected_model": winner["name"], "selected_model_label": winner["label"],
        "selection_basis": bundle["selection_basis"], "thresholds": thresholds, "selected_test": winner["test"],
        "normalization": audit, "feature_importance": sorted(
            ({"feature": name, "importance": float(value)} for name, value in zip(FEATURE_NAMES, importance)),
            key=lambda item: -item["importance"],
        ),
        "limitations": [
            "The winner is chosen from validation macro F1, never from test scores.",
            "CAM attack references are publisher-filtered attack manifestations and controlled pre-attack idle background; they are a benchmark, not a production prevalence sample.",
            "Organization X labels are reproduced from the publisher's documented pattern rules.",
            "AIT and CAM are testbed datasets. Capture/day holdouts are stronger than row splits but do not prove production generalization.",
            "The model predicts attack-related versus background-like. It does not learn to name an ATT&CK technique.",
            "Standalone pasted auth lines have no preceding event history, so their context features are zero.",
        ],
    }
    (output / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (output / "demo_predictions.json").write_text(json.dumps(examples, indent=2), encoding="utf-8")
    print(f"Selected {winner['label']} using validation macro F1 {winner['validation_macro_f1']:.4f}", flush=True)
    for candidate in comparison:
        print(f"{candidate['label']} held-out test macro F1 {candidate['test_macro_f1']:.4f}", flush=True)
    return report


if __name__ == "__main__":
    run()
