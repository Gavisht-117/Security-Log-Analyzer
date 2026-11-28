"""Load the balanced corpus, create prior-only auth context, and score new logs."""
import collections
import datetime as dt
import gzip
import hashlib
import json
import time
from pathlib import Path

from .attack_mapping import candidate_tags
from .features import FEATURE_NAMES, FAMILIES, SCHEMA_VERSION, extract_features, feature_group
from .normalizer import parse_documents, parse_line


def read_jsonl(path):
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def hash_file(path):
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(block)
    return hasher.hexdigest()


def timestamp(value):
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def _trim(values, now, seconds):
    limit = now - dt.timedelta(seconds=seconds)
    while values and values[0] < limit:
        values.popleft()


def add_auth_context(parsed):
    """Attach only events already seen in the same capture; labels are never consulted."""
    by_capture = collections.defaultdict(list)
    for item in parsed:
        by_capture[item["row"]["capture"]].append(item)
    for items in by_capture.values():
        items.sort(key=lambda item: (item["event"]["timestamp_utc"], item["row"]["source_file"], item["row"]["line_number"]))
        ip_events_5m = collections.defaultdict(collections.deque)
        ip_events_30m = collections.defaultdict(collections.deque)
        ip_failures = collections.defaultdict(collections.deque)
        user_events_5m = collections.defaultdict(collections.deque)
        user_events_30m = collections.defaultdict(collections.deque)
        user_failures = collections.defaultdict(collections.deque)
        for item in items:
            event = item["event"]
            if event["log_type"] != "linux_auth":
                continue
            now = timestamp(event["timestamp_utc"])
            ip = event.get("source_ip")
            user = event.get("username")
            for values, seconds in ((ip_events_5m[ip], 300), (ip_events_30m[ip], 1800), (ip_failures[ip], 300),
                                    (user_events_5m[user], 300), (user_events_30m[user], 1800), (user_failures[user], 300)):
                if values is not None:
                    _trim(values, now, seconds)
            context = {
                "prior_5m_ip_events": len(ip_events_5m[ip]) if ip else 0,
                "prior_5m_ip_failures": len(ip_failures[ip]) if ip else 0,
                "prior_5m_username_events": len(user_events_5m[user]) if user else 0,
                "prior_5m_username_failures": len(user_failures[user]) if user else 0,
                "prior_30m_ip_events": len(ip_events_30m[ip]) if ip else 0,
                "prior_30m_username_events": len(user_events_30m[user]) if user else 0,
                "success_after_prior_ip_failure": int(event["outcome"] == "success" and bool(ip and ip_failures[ip])),
            }
            event["details"]["auth_context"] = context
            if ip:
                ip_events_5m[ip].append(now)
                ip_events_30m[ip].append(now)
                if event["outcome"] == "failure":
                    ip_failures[ip].append(now)
            if user:
                user_events_5m[user].append(now)
                user_events_30m[user].append(now)
                if event["outcome"] == "failure":
                    user_failures[user].append(now)


def load_groups(root, rebuild=False):
    root = Path(root)
    data = root / "data"
    output = root / "artifacts"
    output.mkdir(exist_ok=True)
    manifest = json.loads((data / "model_comparison_manifest.json").read_text(encoding="utf-8"))
    records_path = data / manifest["records_path"]
    if hash_file(records_path) != manifest["records_sha256"]:
        raise ValueError("Corpus record checksum mismatch.")
    # The raw evidence files (~115 MB) only back up the records file; the light Colab package leaves
    # them out. When they are present, every one is still verified.
    source_dirs = {Path(source["path"]).parts[0] for source in manifest["source_files"]}
    if all((data / folder).is_dir() for folder in source_dirs):
        for source in manifest["source_files"]:
            path = data / source["path"]
            if not path.is_file() or hash_file(path) != source["sha256"]:
                raise ValueError("Corpus source checksum mismatch: " + source["path"])
    else:
        print("Note: raw source evidence not included; verified the records file checksum only.")
    source_signature = "".join(item["sha256"] for item in manifest["source_files"])
    signature = hashlib.sha256((source_signature + manifest["records_sha256"] + "".join(
        hash_file(Path(__file__).parent / name) for name in ("normalizer.py", "features.py", "pipeline.py")
    )).encode()).hexdigest()
    cache_path = output / "feature_cache.json.gz"
    if cache_path.exists() and not rebuild:
        with gzip.open(cache_path, "rt", encoding="utf-8") as handle:
            stored = json.load(handle)
        if stored["signature"] == signature:
            return stored["groups"], stored["audit"], manifest

    started = time.perf_counter()
    parsed = []
    rejected = []
    for row in read_jsonl(records_path):
        try:
            event = parse_line(row["raw_line"], row["source_file"], row["line_number"], year=row["year"], format=row["log_type"])
        except ValueError as error:
            rejected.append({"source_file": row["source_file"], "line_number": row["line_number"], "reason": str(error)})
            continue
        parsed.append({"row": row, "event": event})
    add_auth_context(parsed)
    groups = {}
    family_counts = collections.Counter()
    target_counts = {family: {"attack": 0, "background": 0, "context_only": 0} for family in FAMILIES}
    source_counts = collections.Counter()
    selected_identities = {}
    attack_types = collections.Counter()
    for item in parsed:
        row, event = item["row"], item["event"]
        family = event["log_type"]
        family_counts[family] += 1
        source_counts[row["dataset"]] += 1
        if not row.get("selected_for_model"):
            target_counts[family]["context_only"] += 1
            continue
        target = row["reference_target"]
        if target not in (0, 1):
            raise ValueError("A selected row lacks a usable reference target.")
        identity = row["event_identity"]
        previous = selected_identities.get(identity)
        if previous is not None and previous != row["split"]:
            raise ValueError("Identical selected raw event appears in separate partitions.")
        selected_identities[identity] = row["split"]
        features = extract_features(event)
        group_id = feature_group(features)
        key = row["split"] + ":" + group_id
        group = groups.setdefault(key, {
            "group_id": group_id, "split": row["split"], "log_type": family,
            "features": features, "counts": [0, 0], "examples": {}, "capture_counts": {},
        })
        if group["log_type"] != family:
            raise ValueError("Feature group unexpectedly crosses log families.")
        group["counts"][target] += 1
        capture_count = group["capture_counts"].setdefault(row["capture"], [0, 0])
        capture_count[target] += 1
        slot = str(target) + ":" + row["capture"]
        group["examples"].setdefault(slot, {"event": event, "row": row})
        target_counts[family]["attack" if target else "background"] += 1
        if target:
            for label in row["reference_labels"]:
                attack_types[label] += 1
            # Keep the reference label set per group so a second-stage tactic model can be trained.
            label_key = "|".join(sorted(row["reference_labels"]))
            label_counts = group.setdefault("label_counts", {})
            label_counts[label_key] = label_counts.get(label_key, 0) + 1
            # (capture, label set) identifies one attack step; used for incident-level recall.
            steps = group.setdefault("step_counts", {})
            step_key = row["capture"] + "#" + label_key
            steps[step_key] = steps.get(step_key, 0) + 1
    for split in ("train", "validation", "test"):
        for family in FAMILIES:
            values = [group for group in groups.values() if group["split"] == split and group["log_type"] == family]
            if not values or not any(group["counts"][0] for group in values) or not any(group["counts"][1] for group in values):
                raise ValueError(f"{split} lacks both selected target classes for {family}.")
    audit = {
        "raw_records": len(parsed), "rejected_records": len(rejected), "selected_records": sum(sum(group["counts"]) for group in groups.values()),
        "feature_count": len(FEATURE_NAMES), "feature_groups": len(groups), "family_counts": dict(family_counts),
        "target_counts": target_counts, "dataset_raw_counts": dict(source_counts), "selected_attack_types": dict(attack_types),
        "duplicate_selected_raw_identity_count": len(selected_identities), "context_policy": "Authentication history features use only earlier timestamped events from the same capture; no future rows, labels, source paths or host names are model inputs.",
        "seconds": round(time.perf_counter() - started, 3),
    }
    with gzip.open(output / "rejected_records.jsonl.gz", "wt", encoding="utf-8") as handle:
        for row in rejected:
            handle.write(json.dumps(row) + "\n")
    group_values = list(groups.values())
    with gzip.open(cache_path, "wt", encoding="utf-8") as handle:
        json.dump({"signature": signature, "groups": group_values, "audit": audit}, handle)
    (output / "normalization_audit.json").write_text(json.dumps(audit, indent=2), encoding="utf-8")
    return group_values, audit, manifest


def grouped_arrays(groups, split, family=None):
    import numpy as np
    values, targets, weights, identifiers = [], [], [], []
    for group in groups:
        if group["split"] != split or (family and group["log_type"] != family):
            continue
        for target, count in enumerate(group["counts"]):
            if count:
                values.append([group["features"][name] for name in FEATURE_NAMES])
                targets.append(target)
                weights.append(count)
                identifiers.append(group["group_id"])
    return np.asarray(values, dtype=float).reshape((-1, len(FEATURE_NAMES))), np.asarray(targets, dtype=int), np.asarray(weights, dtype=float), identifiers


def masks(values):
    index = {name: FEATURE_NAMES.index("is_" + name) for name in FAMILIES}
    return {family: values[:, position] == 1 for family, position in index.items()}


def validate_bundle(bundle):
    if bundle.get("feature_schema") != SCHEMA_VERSION or bundle.get("feature_names") != FEATURE_NAMES:
        raise ValueError("Train the current model-comparison feature schema before predicting.")


def score_event(bundle, event, truth=None, split="new_input", probability=None, reference=None):
    validate_bundle(bundle)
    features = extract_features(event)
    if probability is None:
        probability = float(bundle["model"].predict_proba([[features[name] for name in FEATURE_NAMES]])[0, 1])
    threshold = bundle["thresholds"][event["log_type"]]
    prediction = int(probability >= threshold)
    return {
        "event": event, "features": features, "split": split, "ground_truth_labels": truth,
        "ground_truth_status": "unavailable" if truth is None else "attack_annotated" if truth else "background_reference",
        "prediction": prediction, "prediction_name": "attack-like" if prediction else "background-like",
        "attack_score": probability, "decision_threshold": threshold, "reference_attack_tags": truth or [],
        "candidate_attack_tags": candidate_tags(event, prediction), "reference_provenance": reference,
    }


def predict_documents(bundle, documents, **settings):
    validate_bundle(bundle)
    parsed = parse_documents(documents, **settings)
    events = parsed.pop("events")
    features = [extract_features(event) for event in events]
    scores = bundle["model"].predict_proba([[feature[name] for name in FEATURE_NAMES] for feature in features])[:, 1] if events else []
    parsed["predictions"] = [score_event(bundle, event, probability=float(score)) for event, score in zip(events, scores)]
    parsed["context_note"] = "A pasted standalone auth line has zero prior-history features. Batch or streaming ingestion can supply earlier events from the same capture."
    return parsed
