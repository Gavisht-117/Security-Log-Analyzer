"""Detector: supervised Extra Trees + 404-burst scan rule + ATT&CK tactic classifier.

Decision for one event:
  1. supervised score >= threshold for its log type -> "known-attack"
  2. else part of a 404 burst from one source IP    -> "scan-behaviour" (rate rule, web logs only)
  3. else                                           -> "benign"
Flagged events also get a predicted ATT&CK tactic from the second-stage classifier.

Two threshold sets are stored: "balanced" (best F1 on validation, the default) and "sensitive"
(highest validation recall while precision stays >= 0.90), for teams that fear misses more than noise.

An Isolation Forest stage was evaluated and removed (see REPORT.md). Bundles built for that experiment
carry an "anomaly" entry; score_matrix still honours it so the experiment stays reproducible, and it
then produces the extra verdict "novel-anomaly".
"""
import numpy as np

from .features import AUTH_CONTEXT_FEATURES, FEATURE_NAMES, PAYLOAD_FEATURES, SCHEMA_VERSION, extract_features
from .normalizer import parse_documents
from .pipeline import add_auth_context

VERDICTS = ("benign", "known-attack", "novel-anomaly", "scan-behaviour")
# Human-readable inputs reported with each prediction (non-zero values only); hashed tokens are left out.
SIGNAL_FEATURES = tuple(PAYLOAD_FEATURES) + tuple(AUTH_CONTEXT_FEATURES) + (
    "failure_keyword", "denied_keyword", "privilege_keyword", "invalid_user", "username_is_root", "target_user_is_root",
    "command_present", "command_shell_syntax", "command_download_tool", "command_permission_tool", "command_root_path",
    "dotdot_count", "percent_escape_count",
)
MODES = ("balanced", "sensitive")

SCAN_WINDOW_SECONDS = 60
SCAN_MIN_404 = 10


def anomaly_scores(detector, values):
    """Higher means more anomalous (sklearn's score_samples is higher for normal points)."""
    values = np.asarray(values, dtype=float)
    return -detector["model"].score_samples(values[:, detector["columns"]])


def scan_bursts(events):
    """Rule, not ML: flag web requests from a source IP that produced >= SCAN_MIN_404 404s within
    SCAN_WINDOW_SECONDS (directory brute forcing). Single requests of a scan are indistinguishable from
    a normal page miss, so this needs the surrounding traffic."""
    import collections
    import datetime as dt
    flagged = set()
    recent = collections.defaultdict(collections.deque)
    order = sorted((i for i, e in enumerate(events) if e["log_type"] == "apache_access" and e["details"].get("status_code") == 404),
                   key=lambda i: events[i]["timestamp_utc"])
    for i in order:
        now = dt.datetime.fromisoformat(events[i]["timestamp_utc"].replace("Z", "+00:00"))
        window = recent[events[i].get("source_ip")]
        window.append((now, i))
        while (now - window[0][0]).total_seconds() > SCAN_WINDOW_SECONDS:
            window.popleft()
        if len(window) >= SCAN_MIN_404:
            flagged.update(index for _, index in window)
    return flagged


def thresholds_for(bundle, mode="balanced"):
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    supervised = bundle["supervised"]
    return supervised["thresholds"] if mode == "balanced" else supervised["sensitive_thresholds"]


def score_matrix(bundle, values, families, mode="balanced"):
    """Vectorised scoring for a feature matrix and the matching family names.
    Returns supervised scores, anomaly scores (zeros unless the bundle has an anomaly stage) and verdict codes."""
    values = np.asarray(values, dtype=float)
    families = np.asarray(families)
    thresholds = thresholds_for(bundle, mode)
    supervised = bundle["supervised"]["model"].predict_proba(values)[:, 1]
    anomaly = np.zeros(len(values))
    known = np.zeros(len(values), dtype=bool)
    novel = np.zeros(len(values), dtype=bool)
    for family in np.unique(families):
        mask = families == family
        known[mask] = supervised[mask] >= thresholds[family]
        detector = bundle.get("anomaly", {}).get(family)
        if detector is None:
            continue
        anomaly[mask] = anomaly_scores(detector, values[mask])
        novel[mask] = ~known[mask] & (anomaly[mask] >= detector["threshold"])
    verdict = np.where(known, 1, np.where(novel, 2, 0))
    return supervised, anomaly, verdict


def tactic_predictions(bundle, values):
    model = bundle["tactic"]["model"]
    probabilities = model.predict_proba(np.asarray(values, dtype=float))
    best = probabilities.argmax(axis=1)
    return [(str(model.classes_[i]), float(p[i])) for i, p in zip(best, probabilities)]


def validate(bundle):
    if bundle.get("feature_schema") != SCHEMA_VERSION or bundle.get("feature_names") != FEATURE_NAMES:
        raise ValueError("Detector bundle was trained on a different feature schema; run train_hybrid.py.")


def predict_documents(bundle, documents, mode="balanced", **settings):
    """Parse raw log documents and return one result per parsed event."""
    validate(bundle)
    parsed = parse_documents(documents, **settings)
    events = parsed.pop("events")
    if not events:
        parsed["predictions"] = []
        return parsed
    # Same prior-only auth history features as training, using each uploaded file as one capture.
    add_auth_context([{"event": event, "row": {"capture": event["source_file"], "source_file": event["source_file"],
                                               "line_number": event["line_number"]}} for event in events])
    feature_dicts = [extract_features(event) for event in events]
    rows = [[features[name] for name in FEATURE_NAMES] for features in feature_dicts]
    families = [event["log_type"] for event in events]
    supervised, _, verdict = score_matrix(bundle, rows, families, mode)
    for index in scan_bursts(events):
        if verdict[index] == 0:
            verdict[index] = 3
    tactics = tactic_predictions(bundle, rows)
    thresholds = thresholds_for(bundle, mode)
    results = []
    for event, features, s, v, (tactic, confidence) in zip(events, feature_dicts, supervised, verdict, tactics):
        flagged = v != 0
        if v == 3:
            tactic, confidence = "Reconnaissance", 1.0
        results.append({
            "event": event, "verdict": VERDICTS[v], "attack_score": float(s),
            "threshold": thresholds[event["log_type"]], "mode": mode,
            "tactic": tactic if flagged else None, "tactic_confidence": confidence if flagged else None,
            "signals": {name: round(float(features[name]), 3) for name in SIGNAL_FEATURES if features.get(name)},
        })
    parsed["predictions"] = results
    parsed["context_note"] = ("Auth history features use earlier lines of the same file only; a single pasted "
                              "line has no history.")
    return parsed
