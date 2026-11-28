"""Record-level arrays and statistical tests used to compare models fairly."""
import math

import numpy as np
from scipy import stats

from .features import FAMILIES, FEATURE_NAMES


def capture_units(groups, splits):
    """Expand feature groups into (group, capture, target) units that keep their capture for grouped resampling.

    Returns features, targets, integer weights, capture names, family names and group indices.
    """
    values, targets, weights, captures, families, group_index = [], [], [], [], [], []
    for index, group in enumerate(groups):
        if group["split"] not in splits:
            continue
        vector = [group["features"][name] for name in FEATURE_NAMES]
        for capture, counts in sorted(group["capture_counts"].items()):
            for target, count in enumerate(counts):
                if count:
                    values.append(vector)
                    targets.append(target)
                    weights.append(count)
                    captures.append(capture)
                    families.append(group["log_type"])
                    group_index.append(index)
    return (np.asarray(values, dtype=float).reshape((-1, len(FEATURE_NAMES))), np.asarray(targets, dtype=int),
            np.asarray(weights, dtype=float), np.asarray(captures), np.asarray(families), np.asarray(group_index))


def expand(*arrays, weights):
    """Repeat each unit by its integer record count so tests operate on individual records."""
    repeats = weights.astype(int)
    return tuple(np.repeat(array, repeats, axis=0) for array in arrays)


def family_f1(targets, predicted, families):
    scores = {}
    for family in FAMILIES:
        mask = families == family
        if not mask.any() or len(set(targets[mask])) < 2:
            continue
        tp = int(np.sum((predicted[mask] == 1) & (targets[mask] == 1)))
        fp = int(np.sum((predicted[mask] == 1) & (targets[mask] == 0)))
        fn = int(np.sum((predicted[mask] == 0) & (targets[mask] == 1)))
        scores[family] = 2 * tp / max(1, 2 * tp + fp + fn)
    return scores


def macro(scores):
    return float(np.mean(list(scores.values()))) if scores else float("nan")


def paired_bootstrap(targets, families, predictions, clusters=None, rounds=2000, seed=7):
    """Paired bootstrap of macro F1 differences, stratified by log family.

    predictions maps model name -> 0/1 array over the same records. When clusters is given, whole
    captures are resampled within each family instead of single records (a more conservative test,
    because records from one capture are correlated).
    """
    rng = np.random.default_rng(seed)
    names = list(predictions)
    strata = []
    for family in FAMILIES:
        positions = np.flatnonzero(families == family)
        if clusters is None:
            strata.append([positions[i:i + 1] for i in range(len(positions))])
        else:
            strata.append([positions[clusters[positions] == c] for c in np.unique(clusters[positions])])
    samples = {name: [] for name in names}
    for _ in range(rounds):
        chosen = np.concatenate([
            np.concatenate([units[i] for i in rng.integers(0, len(units), len(units))]) for units in strata
        ])
        for name in names:
            samples[name].append(macro(family_f1(targets[chosen], predictions[name][chosen], families[chosen])))
    samples = {name: np.asarray(values) for name, values in samples.items()}
    result = {"rounds": rounds, "unit": "record" if clusters is None else "capture", "models": {}, "pairs": []}
    for name in names:
        values = samples[name][~np.isnan(samples[name])]
        result["models"][name] = {"ci95": [float(np.percentile(values, 2.5)), float(np.percentile(values, 97.5))]}
    for i, first in enumerate(names):
        for second in names[i + 1:]:
            diff = samples[first] - samples[second]
            diff = diff[~np.isnan(diff)]
            p_value = min(1.0, 2 * min(np.mean(diff <= 0), np.mean(diff >= 0)))
            result["pairs"].append({
                "a": first, "b": second, "mean_difference": float(diff.mean()),
                "ci95": [float(np.percentile(diff, 2.5)), float(np.percentile(diff, 97.5))],
                "p_value": float(p_value), "significant_at_0_05": bool(p_value < 0.05),
            })
    return result


def mcnemar(targets, first, second):
    """Exact McNemar test on records where exactly one of two classifiers is correct."""
    first_right = first == targets
    second_right = second == targets
    only_first = int(np.sum(first_right & ~second_right))
    only_second = int(np.sum(~first_right & second_right))
    discordant = only_first + only_second
    p_value = 1.0 if discordant == 0 else float(stats.binomtest(only_first, discordant, 0.5).pvalue)
    return {"only_a_correct": only_first, "only_b_correct": only_second, "p_value": p_value,
            "significant_at_0_05": bool(p_value < 0.05)}


def corrected_resampled_t(differences, train_size, test_size):
    """Nadeau & Bengio (2003) corrected resampled t-test for repeated cross-validation scores.

    Plain paired t-tests over CV folds are overconfident because training sets overlap; the
    correction inflates the variance by test_size / train_size.
    """
    differences = np.asarray(differences, dtype=float)
    k = len(differences)
    variance = differences.var(ddof=1)
    if variance == 0:
        return {"t": 0.0, "p_value": 1.0, "mean_difference": float(differences.mean())}
    t_value = differences.mean() / math.sqrt((1 / k + test_size / train_size) * variance)
    p_value = 2 * stats.t.sf(abs(t_value), df=k - 1)
    return {"t": float(t_value), "p_value": float(p_value), "mean_difference": float(differences.mean()),
            "significant_at_0_05": bool(p_value < 0.05)}
