"""Build the source-balanced three-log corpus used for model comparison.

The script downloads only selected public CAM-LDS files using byte ranges.  It also
copies the already-verified AIT auth sources and adds Zenodo's Organization X web
logs.  It is intentionally separate from Colab: the finished package contains the
selected raw evidence, labels and prepared records, so a presentation does not need
to re-download multi-gigabyte archives.
"""
import collections
import concurrent.futures
import datetime as dt
import gzip
import hashlib
import json
import shutil
import sys
import urllib.request
import zipfile
from pathlib import Path

LOCAL_DEPS = Path(__file__).resolve().parents[2] / "work" / "ml-deps"
if LOCAL_DEPS.is_dir():
    sys.path.insert(0, str(LOCAL_DEPS))
import yaml

from remote_zip import RangeZip

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT))
DATA = PROJECT / "data"
SOURCES = DATA / "comparison_sources"
RECORDS = DATA / "model_comparison_records.jsonl.gz"
MANIFEST = DATA / "model_comparison_manifest.json"
CAM_RECORD = "https://zenodo.org/api/records/18861762"
CAM_PAGE = "https://zenodo.org/records/18861762"
CAM_LABELS = "https://raw.githubusercontent.com/ait-aecid/attack-manifestations-interpretation/main/labels.json"
WEB_RECORD = "https://zenodo.org/api/records/20001206"
WEB_PAGE = "https://zenodo.org/records/20001206"
AIT_PAGE = "https://zenodo.org/records/19483937"
SOURCE_SALT = "three-model-comparison-v1"
POSITIVE_CAP = 120


def sha256_bytes(value):
    return hashlib.sha256(value).hexdigest()


def digest(path):
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(block)
    return hasher.hexdigest()


def request_json(url):
    with urllib.request.urlopen(url, timeout=90) as response:
        return json.load(response)


def write_bytes(relative, value):
    path = SOURCES / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists() or path.read_bytes() != value:
        path.write_bytes(value)
    return path


def split_for(group):
    bucket = int(hashlib.sha256((SOURCE_SALT + "|" + group).encode()).hexdigest()[:10], 16) % 100
    return "train" if bucket < 60 else "validation" if bucket < 80 else "test"


def raw_candidate(name):
    clean = name.replace("\\", "/")
    base = clean.rsplit("/", 1)[-1]
    return "/logs/log/" in clean and "/attacker/" not in "/" + clean and base in {
        "auth.log", "syslog", "access.log", "other_vhosts_access.log"
    }


def filtered_candidate(name, labels, runs):
    parts = name.replace("\\", "/").split("/")
    if len(parts) < 7 or parts[1] != "steps" or not raw_candidate(name):
        return False
    step = parts[2]
    run = step.rsplit("-", 1)[0]
    return run in runs and bool(labels.get(step, {}).get("metadata"))


def fetch_cam_labels():
    path = SOURCES / "cam/labels.json"
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    with urllib.request.urlopen(CAM_LABELS, timeout=90) as response:
        value = response.read()
    write_bytes("cam/labels.json", value)
    return json.loads(value)


def copy_ait_sources():
    legacy = DATA / "verified_sources"
    counts = collections.Counter()
    for auth in sorted(legacy.glob("ait_*/auth.log")):
        label = auth.with_name("auth.labels.jsonl")
        if not label.is_file():
            raise ValueError(f"Missing existing verified AIT label file: {label}")
        capture = auth.parent.name
        for source in (auth, label):
            relative = Path("ait") / capture / source.name
            destination = SOURCES / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            if not destination.exists() or digest(destination) != digest(source):
                shutil.copy2(source, destination)
        counts[capture] += 1
    if len(counts) != 8:
        raise ValueError("Expected eight verified AIT auth captures from the baseline project.")
    return sorted(counts)


def fetch_cam_capture(item, runs):
    run, file_info = item
    target = SOURCES / "cam" / run
    target.mkdir(parents=True, exist_ok=True)
    remote = RangeZip(file_info["links"]["self"], file_info["size"])
    downloaded = []
    with zipfile.ZipFile(remote) as archive:
        for info in archive.infolist():
            if not raw_candidate(info.filename):
                continue
            suffix = info.filename.split("scenario_" + run + "/", 1)[1]
            value = archive.read(info)
            destination = write_bytes(Path("cam") / run / "raw" / suffix, value)
            downloaded.append({
                "archive_name": info.filename,
                "source_path": destination.relative_to(DATA).as_posix(),
                "bytes": len(value),
                "sha256": sha256_bytes(value),
                "crc32": f"{info.CRC:08x}",
            })
        attackmate = next((i for i in archive.infolist() if i.filename.endswith("attacker/logs/attackmate.json")), None)
        if attackmate is None:
            raise ValueError(f"CAM capture {run} has no AttackMate timeline")
        value = archive.read(attackmate)
        destination = write_bytes(Path("cam") / run / "attackmate.jsonl", value)
        downloaded.append({
            "archive_name": attackmate.filename,
            "source_path": destination.relative_to(DATA).as_posix(),
            "bytes": len(value),
            "sha256": sha256_bytes(value),
            "crc32": f"{attackmate.CRC:08x}",
        })
    payload = {
        "source_url": CAM_PAGE,
        "archive": file_info["key"],
        "archive_md5": file_info["checksum"].split(":", 1)[-1],
        "capture": run,
        "files": downloaded,
        "range_bytes_requested": remote.downloaded,
        "verification": "ZIP entries were decompressed by zipfile and CRC checked; SHA256 of each selected file is recorded.",
    }
    (target / "raw_manifest.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return run, payload


def fetch_cam_sources():
    metadata = request_json(CAM_RECORD)
    write_bytes("cam/zenodo_metadata.json", json.dumps(metadata, indent=2).encode())
    labels = fetch_cam_labels()
    files = {file["key"]: file for file in metadata["files"]}
    runs = sorted(key[len("scenario_"):-len(".zip")] for key in files if key.startswith("scenario_") and key.endswith(".zip"))
    if len(runs) < 30:
        raise ValueError("CAM release does not contain the expected scenario variations.")
    existing_filtered = SOURCES / "cam" / "filtered_manifest.json"
    existing_raw = [SOURCES / "cam" / run / "raw_manifest.json" for run in runs]
    if existing_filtered.is_file() and all(path.is_file() for path in existing_raw):
        return runs, labels, {
            run: json.loads((SOURCES / "cam" / run / "raw_manifest.json").read_text(encoding="utf-8")) for run in runs
        }, json.loads(existing_filtered.read_text(encoding="utf-8"))
    jobs = [(run, files["scenario_" + run + ".zip"]) for run in runs]
    reports = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for run, report in pool.map(lambda job: fetch_cam_capture(job, set(runs)), jobs):
            reports[run] = report
            print(f"CAM {run}: {len(report['files'])} selected source files", flush=True)

    filtered_info = files["manifestations_filtered.zip"]
    remote = RangeZip(filtered_info["links"]["self"], filtered_info["size"])
    filtered_files = []
    with zipfile.ZipFile(remote) as archive:
        chosen = [info for info in archive.infolist() if filtered_candidate(info.filename, labels, set(runs))]
        for info in chosen:
            parts = info.filename.replace("\\", "/").split("/")
            step = parts[2]
            run = step.rsplit("-", 1)[0]
            suffix = "/".join(parts[3:])
            value = archive.read(info)
            destination = write_bytes(Path("cam") / run / "filtered" / step / suffix, value)
            filtered_files.append({
                "archive_name": info.filename,
                "source_path": destination.relative_to(DATA).as_posix(),
                "step": step,
                "techniques": sorted(labels[step]["metadata"]),
                "bytes": len(value),
                "sha256": sha256_bytes(value),
                "crc32": f"{info.CRC:08x}",
            })
    filtered_manifest = {
        "source_url": CAM_PAGE,
        "archive": filtered_info["key"],
        "archive_md5": filtered_info["checksum"].split(":", 1)[-1],
        "files": filtered_files,
        "range_bytes_requested": remote.downloaded,
        "verification": "ZIP entries were decompressed by zipfile and CRC checked; SHA256 of each selected file is recorded.",
    }
    path = SOURCES / "cam" / "filtered_manifest.json"
    path.write_text(json.dumps(filtered_manifest, indent=2), encoding="utf-8")
    return runs, labels, reports, filtered_manifest


def fetch_web_sources():
    metadata = request_json(WEB_RECORD)
    write_bytes("web_org_x/zenodo_metadata.json", json.dumps(metadata, indent=2).encode())
    file_info = next(file for file in metadata["files"] if file["key"] == "organization-x.zip")
    archive_path = SOURCES / "web_org_x" / "organization-x.zip"
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    if not archive_path.exists() or hashlib.md5(archive_path.read_bytes()).hexdigest() != file_info["checksum"].split(":", 1)[-1]:
        with urllib.request.urlopen(file_info["links"]["self"], timeout=180) as response:
            archive_path.write_bytes(response.read())
    if hashlib.md5(archive_path.read_bytes()).hexdigest() != file_info["checksum"].split(":", 1)[-1]:
        raise ValueError("Organization X ZIP MD5 mismatch")
    selected = []
    with zipfile.ZipFile(archive_path) as archive:
        for info in archive.infolist():
            clean = info.filename.replace("\\", "/")
            base = clean.rsplit("/", 1)[-1]
            wanted = clean.endswith("ground-truth/organization-x.yaml") or (
                "/log/" in clean and (base.startswith("web-access.log") or base.startswith("auth.log") or base.startswith("syslog"))
            )
            if not wanted or info.is_dir():
                continue
            value = archive.read(info)
            if base.endswith(".gz"):
                import gzip as gzip_module
                value = gzip_module.decompress(value)
                clean = clean[:-3]
            relative = Path("web_org_x") / "raw" / clean.split("organization-x/", 1)[1]
            destination = write_bytes(relative, value)
            selected.append({
                "archive_name": info.filename,
                "source_path": destination.relative_to(DATA).as_posix(),
                "bytes": len(value),
                "sha256": sha256_bytes(value),
                "crc32": f"{info.CRC:08x}",
            })
    return file_info, selected


def parse_cam_rows(runs, labels, filtered_manifest):
    from src.normalizer import parse_line

    rows = []
    filtered_by_raw = collections.defaultdict(lambda: collections.defaultdict(list))
    for item in filtered_manifest["files"]:
        run = item["step"].rsplit("-", 1)[0]
        source = DATA / item["source_path"]
        suffix = item["source_path"].split("/filtered/" + item["step"] + "/", 1)[1]
        for number, raw in enumerate(source.read_text(encoding="utf-8", errors="strict").splitlines(), 1):
            if raw.strip():
                filtered_by_raw[(run, suffix)][raw].append({
                    "step": item["step"], "techniques": item["techniques"],
                    "filtered_source_path": item["source_path"], "filtered_line": number,
                })
    for run in runs:
        folder = SOURCES / "cam" / run
        timeline = [json.loads(line) for line in (folder / "attackmate.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
        start = min(dt.datetime.fromisoformat(entry["start-datetime"]) for entry in timeline)
        lower = start - dt.timedelta(minutes=30)
        upper = start - dt.timedelta(seconds=5)
        raw_manifest = json.loads((folder / "raw_manifest.json").read_text(encoding="utf-8"))
        for item in raw_manifest["files"]:
            if item["archive_name"].endswith("attackmate.json"):
                continue
            raw_path = DATA / item["source_path"]
            suffix = item["source_path"].split("/raw/", 1)[1]
            source_name = "cam/" + run + "/" + suffix
            family_hint = "apache_access" if suffix.endswith(("access.log", "other_vhosts_access.log")) else "linux_auth" if suffix.endswith("auth.log") else "linux_syslog"
            raw_lines = raw_path.read_text(encoding="utf-8", errors="strict").splitlines()
            occurrences = collections.Counter(raw_lines)
            evidence_map = filtered_by_raw[(run, suffix)]
            for line_number, raw in enumerate(raw_lines, 1):
                if not raw.strip():
                    continue
                try:
                    event = parse_line(raw, source_name, line_number, year=start.year, format=family_hint)
                except ValueError:
                    continue
                evidence = evidence_map.get(raw, [])
                if evidence and occurrences[raw] == 1:
                    target = 1
                    tags = sorted({tag for entry in evidence for tag in entry["techniques"]})
                    basis = "CAM publisher-filtered manifestation exactly matched to one unique raw line"
                elif not evidence and lower <= dt.datetime.fromisoformat(event["timestamp_utc"].replace("Z", "+00:00")).replace(tzinfo=None) <= upper:
                    target = 0
                    tags = []
                    basis = "CAM controlled idle reference: 30 minutes before first attack, ending 5 seconds before it"
                else:
                    target = None
                    tags = []
                    basis = "context only; no supervised reference"
                rows.append({
                    "dataset": "CAM-LDS v2", "capture": "cam_" + run, "split": split_for("cam:" + run),
                    "source_file": source_name, "source_path": item["source_path"], "line_number": line_number,
                    "raw_line": raw, "log_type": event["log_type"], "year": start.year,
                    "reference_target": target, "reference_labels": tags, "reference_basis": basis,
                    "filtered_evidence": evidence if target == 1 else [],
                    "timeline_path": (folder / "attackmate.jsonl").relative_to(DATA).as_posix(),
                })
    return rows


def parse_ait_rows(captures):
    from src.normalizer import parse_line

    rows = []
    for capture in captures:
        folder = SOURCES / "ait" / capture
        labels = {}
        for line in (folder / "auth.labels.jsonl").read_text(encoding="utf-8").splitlines():
            entry = json.loads(line)
            labels[entry["line"]] = entry["labels"]
        old_capture = capture.removeprefix("ait_")
        split = "train" if old_capture in {"fox", "harrison", "russellmitchell", "santos", "shaw"} else "validation" if old_capture == "wardbeck" else "test"
        for number, raw in enumerate((folder / "auth.log").read_text(encoding="utf-8").splitlines(), 1):
            if not raw.strip():
                continue
            source_name = "ait/" + capture + "/auth.log"
            try:
                event = parse_line(raw, source_name, number, year=2022, format="linux_auth")
            except ValueError:
                continue
            tags = labels.get(number, [])
            rows.append({
                "dataset": "AIT-LDS v2.1", "capture": capture, "split": split,
                "source_file": source_name, "source_path": (folder / "auth.log").relative_to(DATA).as_posix(),
                "line_number": number, "raw_line": raw, "log_type": event["log_type"], "year": 2022,
                "reference_target": int(bool(tags)), "reference_labels": tags,
                "reference_basis": "AIT publisher line-number annotation; an unlisted line in this labelled auth file is normal",
                "label_source_path": (folder / "auth.labels.jsonl").relative_to(DATA).as_posix(),
            })
    return rows


def parse_web_rows():
    from src.normalizer import parse_line

    rules_path = SOURCES / "web_org_x" / "raw" / "ground-truth" / "organization-x.yaml"
    rules = yaml.safe_load(rules_path.read_text(encoding="utf-8"))
    rows = []
    for path in sorted((SOURCES / "web_org_x" / "raw" / "log").rglob("*")):
        if not path.is_file():
            continue
        base = path.name
        family_hint = "apache_access" if base.startswith("web-access.log") else "linux_auth" if base.startswith("auth.log") else "linux_syslog" if base.startswith("syslog") else None
        if not family_hint:
            continue
        source_name = "web_org_x/" + path.relative_to(SOURCES / "web_org_x" / "raw").as_posix()
        for number, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if not raw.strip():
                continue
            try:
                event = parse_line(raw, source_name, number, year=2025, format=family_hint)
            except ValueError:
                continue
            tags = sorted({rule["ground_truth_label"] for rule in rules if all(str(term).lower() in raw.lower() for term in rule["filter"])})
            day = event["timestamp_utc"][:10]
            rows.append({
                "dataset": "Web Server Log Dataset Organization X", "capture": "web_org_x_" + day,
                "split": split_for("web-org-x-day:" + day), "source_file": source_name,
                "source_path": path.relative_to(DATA).as_posix(), "line_number": number, "raw_line": raw,
                "log_type": event["log_type"], "year": 2025, "reference_target": int(bool(tags)),
                "reference_labels": tags,
                "reference_basis": "Organization X publisher rule reproduced: case-insensitive AND match of every listed pattern",
                "label_source_path": rules_path.relative_to(DATA).as_posix(),
            })
    return rows


def select_balanced_rows(rows):
    supervised = [row for row in rows if row["reference_target"] in (0, 1)]
    positives = collections.defaultdict(list)
    negatives = collections.defaultdict(list)
    for row in supervised:
        identity = row["log_type"] + "|" + row["raw_line"]
        row["event_identity"] = sha256_bytes(identity.encode())
        row["selected_for_model"] = False
        if row["reference_target"]:
            stratum = row["reference_labels"][0] if row["reference_labels"] else "publisher_attack"
            positives[(row["split"], row["log_type"], stratum)].append(row)
        else:
            negatives[(row["split"], row["log_type"])].append(row)
    selected_positive = collections.defaultdict(list)
    used_identities = set()
    for key in sorted(positives):
        values = positives[key]
        values.sort(key=lambda row: hashlib.sha256((SOURCE_SALT + "|positive|" + row["event_identity"]).encode()).hexdigest())
        for row in values:
            if row["event_identity"] in used_identities or len(selected_positive[key[:2]]) >= POSITIVE_CAP * len({k[2] for k in positives if k[:2] == key[:2]}):
                continue
            # The per-label cap is applied below; this aggregate guard only prevents an accidental runaway loop.
            if sum(1 for selected in selected_positive[key[:2]] if (selected["reference_labels"] or ["publisher_attack"])[0] == key[2]) >= POSITIVE_CAP:
                continue
            selected_positive[key[:2]].append(row)
            used_identities.add(row["event_identity"])
    selected_ids = {id(row) for values in selected_positive.values() for row in values}
    for key in sorted(negatives):
        values = negatives[key]
        target = len(selected_positive[key])
        values.sort(key=lambda row: hashlib.sha256((SOURCE_SALT + "|negative|" + row["event_identity"]).encode()).hexdigest())
        chosen = 0
        for row in values:
            if chosen >= target:
                break
            if row["event_identity"] in used_identities:
                continue
            selected_ids.add(id(row))
            used_identities.add(row["event_identity"])
            chosen += 1
    audit = collections.defaultdict(lambda: {"attack": 0, "background": 0})
    for row in rows:
        if id(row) in selected_ids:
            row["selected_for_model"] = True
            audit[row["split"] + "/" + row["log_type"]]["attack" if row["reference_target"] else "background"] += 1
        else:
            row.setdefault("selected_for_model", False)
        row.setdefault("event_identity", sha256_bytes((row["log_type"] + "|" + row["raw_line"]).encode()))
    return dict(audit)


def verify_split_coverage(selection):
    for split in ("train", "validation", "test"):
        for family in ("apache_access", "linux_auth", "linux_syslog"):
            counts = selection.get(split + "/" + family, {})
            if not counts.get("attack") or not counts.get("background"):
                raise ValueError(f"{split} lacks both classes for {family}: {counts}")


def build():
    SOURCES.mkdir(parents=True, exist_ok=True)
    captures = copy_ait_sources()
    web_file, web_sources = fetch_web_sources()
    runs, labels, cam_reports, filtered_manifest = fetch_cam_sources()
    rows = parse_cam_rows(runs, labels, filtered_manifest) + parse_ait_rows(captures) + parse_web_rows()
    selection = select_balanced_rows(rows)
    verify_split_coverage(selection)
    source_files = []
    for path in sorted(SOURCES.rglob("*")):
        if path.is_file() and path.name != "organization-x.zip":
            source_files.append({"path": path.relative_to(DATA).as_posix(), "bytes": path.stat().st_size, "sha256": digest(path)})
    with gzip.open(RECORDS, "wt", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    manifest = {
        "name": "Diversified Three-Log Model Comparison Corpus",
        "version": "1.0",
        "sources": [CAM_PAGE, WEB_PAGE, AIT_PAGE],
        "records_path": RECORDS.name,
        "records_sha256": digest(RECORDS),
        "source_files": source_files,
        "cam_capture_count": len(runs),
        "web_archive_md5": web_file["checksum"].split(":", 1)[-1],
        "selection_policy": {
            "positive_cap_per_split_family_attack_label": POSITIVE_CAP,
            "negative_policy": "For every split and log family, deterministically select the same number of referenced background rows as selected attack rows.",
            "duplicate_policy": "Raw-event identity is recorded and checked before model fitting; identical selected supervised events never cross partitions.",
            "splits": "CAM is split by whole scenario variation, AIT by whole testbed capture, and Organization X by calendar day. Assignment is a deterministic hash fixed before model fitting.",
        },
        "selection_counts": selection,
        "raw_records": len(rows),
        "selected_supervised_records": sum(row["selected_for_model"] for row in rows),
        "sources_manifest_note": "All included raw source files and label/rule evidence are SHA256 recorded. CAM entries were obtained from public ZIPs by range and CRC checked.",
        "cam_reports": cam_reports,
        "web_selected_source_files": web_sources,
    }
    MANIFEST.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps({"raw_records": len(rows), "selected": manifest["selected_supervised_records"], "selection": selection}, indent=2))


if __name__ == "__main__":
    build()
