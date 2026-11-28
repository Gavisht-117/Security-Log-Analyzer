"""Generate the 7-cell Model Comparison notebook."""
import json
from pathlib import Path

notebook = {
  "cells": [
    {
      "cell_type": "markdown",
      "id": "comp-00",
      "metadata": {},
      "source": [
        "# Security Log Analyzer: Three-Model Comparison\n",
        "**Random Forest vs. Extra Trees vs. XGBoost**\n",
        "\n",
        "Evaluating on the Diversified Multi-Source Security Corpus (Apache Access, Linux Auth, Linux Syslog)"
      ]
    },
    {
      "cell_type": "markdown",
      "id": "comp-01",
      "metadata": {},
      "source": [
        "### 1. Setup & Environment\n",
        "Verifies dependencies, initializes the runtime, and checks ML libraries (scikit-learn, XGBoost)."
      ]
    },
    {
      "cell_type": "code",
      "execution_count": None,
      "id": "comp-02",
      "metadata": {},
      "outputs": [],
      "source": [
        "from pathlib import Path\n",
        "import sys, zipfile, json\n",
        "\n",
        "candidates = [Path.cwd(), Path.cwd() / 'ml-model-comparison',\n",
        "              Path('/content/security_log_analyzer/ml-model-comparison'),\n",
        "              Path(r'E:/CodexData/Workspaces/SecurityLogAnalyzer/ml-model-comparison')]\n",
        "ROOT = next((p for p in candidates if (p / 'project.json').exists() and (p / 'data/model_comparison_manifest.json').exists()), None)\n",
        "if ROOT is None:\n",
        "    from google.colab import files\n",
        "    uploaded = files.upload()\n",
        "    archive_path = next(Path(name) for name in uploaded if name.lower().endswith('.zip'))\n",
        "    destination = Path('/content/security_log_analyzer')\n",
        "    destination.mkdir(exist_ok=True)\n",
        "    with zipfile.ZipFile(archive_path) as archive:\n",
        "        archive.extractall(destination)\n",
        "    ROOT = destination / 'ml-model-comparison'\n",
        "ROOT = ROOT.resolve()\n",
        "sys.path.insert(0, str(ROOT))\n",
        "import bootstrap\n",
        "from notebook_setup import prepare_environment\n",
        "versions = prepare_environment(ROOT)\n",
        "print('Project ready:', ROOT.name)\n"
      ]
    },
    {
      "cell_type": "markdown",
      "id": "comp-03",
      "metadata": {},
      "source": [
        "### 2. Dataset & Corpus Overview\n",
        "The diversified corpus addresses previous benchmark limitations:\n",
        "- **Apache Access**: Replaces Kyoushi's dirb-dominated traffic (406k scans) with **Organization X (Zenodo 20001206)** real-world web logs with documented YAML ground-truth rules.\n",
        "- **Linux Auth**: Adds diverse SSH intrusions from **AIT-LDS v2.1 (Zenodo 19483937)** and **CAM-LDS (Zenodo 18861762)** with pre-attack idle baselines.\n",
        "- **Linux Syslog**: Retains verified CAM-LDS system steps while eliminating noisy pseudo-labels."
      ]
    },
    {
      "cell_type": "code",
      "execution_count": None,
      "id": "comp-04",
      "metadata": {},
      "outputs": [],
      "source": [
        "manifest = json.loads((ROOT / 'data/model_comparison_manifest.json').read_text(encoding='utf-8'))\n",
        "print('Corpus Name:   ', manifest['name'])\n",
        "print('Corpus Sources:', len(manifest['sources']), 'Zenodo releases')\n",
        "for s in manifest['sources']:\n",
        "    print('  -', s)\n",
        "print('Source Files:  ', len(manifest['source_files']))\n"
      ]
    },
    {
      "cell_type": "markdown",
      "id": "comp-05",
      "metadata": {},
      "source": [
        "### 3. Load Features & Partitions\n",
        "261 numeric features per log event, including:\n",
        "- HTTP request attributes and token hashes\n",
        "- Linux service, event type, and keyword flags\n",
        "- **Temporal Auth Context features** (prior 5m/30m failures, velocity, brute-force success)\n",
        "- Grouped by capture run to strictly prevent data leakage across train, validation, and test splits."
      ]
    },
    {
      "cell_type": "code",
      "execution_count": None,
      "id": "comp-06",
      "metadata": {},
      "outputs": [],
      "source": [
        "from src.pipeline import load_groups, grouped_arrays\n",
        "from src.features import FEATURE_NAMES, FAMILIES\n",
        "\n",
        "groups, audit, _ = load_groups(ROOT)\n",
        "print('Total features extracted per event:', len(FEATURE_NAMES))\n",
        "print('\\nDataset Breakdown by Log Family:')\n",
        "print(f\"{'Log Family':<16} {'Attacks':>10} {'Background':>12} {'Context-Only':>14}\")\n",
        "print('-' * 56)\n",
        "for family in FAMILIES:\n",
        "    tc = audit['target_counts'][family]\n",
        "    print(f\"{family:<16} {tc['attack']:10,d} {tc['background']:12,d} {tc.get('context_only', 0):14,d}\")\n",
        "\n",
        "print('\\nPartitions (Groups / Records):')\n",
        "for split in ['train', 'validation', 'test']:\n",
        "    X, y, counts, _ = grouped_arrays(groups, split)\n",
        "    print(f\"{split.capitalize():<12}: {len(X):6,d} feature groups ({int(counts.sum()):8,d} weighted records)\")\n"
      ]
    },
    {
      "cell_type": "markdown",
      "id": "comp-07",
      "metadata": {},
      "source": [
        "### 4. Train & Evaluate the Three Models\n",
        "We train:\n",
        "1. **Random Forest** (300 estimators, balanced leaf weights)\n",
        "2. **Extra Trees** (300 estimators, randomized cut-point trees)\n",
        "3. **XGBoost** (250 estimators, gradient boosting with histogram method)\n",
        "\n",
        "Optimal decision cutoffs are chosen strictly on **validation macro F1** to prevent test data leakage."
      ]
    },
    {
      "cell_type": "code",
      "execution_count": None,
      "id": "comp-08",
      "metadata": {},
      "outputs": [],
      "source": [
        "import train\n",
        "report = train.run(ROOT)\n",
        "print(f\"\\nWinner chosen on validation macro F1: {report['selected_model_label']}\")\n"
      ]
    },
    {
      "cell_type": "markdown",
      "id": "comp-09",
      "metadata": {},
      "source": [
        "### 5. Head-to-Head Model Comparison on Held-Out Test Data\n",
        "Evaluates generalization performance on previously unseen attack runs and host environments."
      ]
    },
    {
      "cell_type": "code",
      "execution_count": None,
      "id": "comp-10",
      "metadata": {},
      "outputs": [],
      "source": [
        "metrics_data = json.loads((ROOT / 'artifacts/metrics.json').read_text(encoding='utf-8'))\n",
        "\n",
        "print(f\"{'Model':<16} {'Log Family':<16} {'Test Rows':>10} {'Attacks':>8} {'Precision':>11} {'Recall':>10} {'F1-Score':>10}\")\n",
        "print('=' * 85)\n",
        "for m in metrics_data['model_comparison']:\n",
        "    for family, res in m['test'].items():\n",
        "        print(f\"{m['label']:<16} {family:<16} {res['records']:10,d} {res['attack_reference']:8,d} \"\n",
        "              f\"{res['attack_precision']:10.2%} {res['attack_recall']:9.2%} {res['attack_f1']:9.2%}\")\n",
        "    print(f\"  --> {m['label']} Overall Test Macro F1: {m['test_macro_f1']:.4f} (Fit Time: {m['fit_seconds']}s)\\n\")\n"
      ]
    },
    {
      "cell_type": "markdown",
      "id": "comp-11",
      "metadata": {},
      "source": [
        "### 6. Event Inspection & Feature Attribution\n",
        "Traces an event from each log type through normalization, feature extraction, and prediction."
      ]
    },
    {
      "cell_type": "code",
      "execution_count": None,
      "id": "comp-12",
      "metadata": {},
      "outputs": [],
      "source": [
        "examples = json.loads((ROOT / 'artifacts/demo_predictions.json').read_text(encoding='utf-8'))\n",
        "for family in FAMILIES:\n",
        "    subset = [e for e in examples if e['event']['log_type'] == family]\n",
        "    if not subset:\n",
        "        continue\n",
        "    ex = next((e for e in subset if e.get('reference_provenance', {}).get('reference_target') == 1), subset[0])\n",
        "    print(f\"\\n=== {family.upper()} EXAMPLE ===\")\n",
        "    print('Raw Line:   ', ex['event']['raw_line'][:120])\n",
        "    print('Event Type: ', ex['event']['event_type'], '| Outcome:', ex['event']['outcome'])\n",
        "    print('Prediction: ', ex['prediction_name'], f\"(Score: {ex['attack_score']:.4f}, Threshold: {ex['decision_threshold']})\")\n",
        "    ref = ex.get('reference_provenance', {})\n",
        "    print('Reference:  ', 'Target=' + str(ref.get('reference_target')), ref.get('reference_labels', []))\n"
      ]
    },
    {
      "cell_type": "markdown",
      "id": "comp-13",
      "metadata": {},
      "source": [
        "### 7. Interactive Predictions on Live / Pasted Logs\n",
        "Test any custom Apache, SSH, or syslog lines live."
      ]
    },
    {
      "cell_type": "code",
      "execution_count": None,
      "id": "comp-14",
      "metadata": {},
      "outputs": [],
      "source": [
        "import joblib\n",
        "from src.pipeline import predict_documents\n",
        "\n",
        "sample_docs = [\n",
        "    {'name': 'access.log', 'text': '192.0.2.10 - - [23/Mar/2021:10:30:00 +0000] \"GET /admin.php?id=1%27%20OR%201=1 HTTP/1.1\" 200 450 \"-\" \"curl/7.68.0\"'},\n",
        "    {'name': 'auth.log', 'text': 'Mar 23 10:30:00 server sshd[1234]: Failed password for root from 192.0.2.55 port 44322 ssh2'},\n",
        "    {'name': 'syslog', 'text': 'Mar 23 10:30:01 server sudo: pam_unix(sudo:auth): authentication failure; logname=student uid=1000'}\n",
        "]\n",
        "\n",
        "selected_bundle = joblib.load(ROOT / 'artifacts/selected_model.joblib')\n",
        "preds = predict_documents(selected_bundle, sample_docs)\n",
        "\n",
        "print(f\"Predictions from Winner Model ({selected_bundle['selected_model_label']}):\")\n",
        "for p in preds['predictions']:\n",
        "    print(f\"  {p['event']['log_type']:<15} -> {p['prediction_name']:<16} | Attack Score: {p['attack_score']:.4f}\")\n"
      ]
    }
  ],
  "metadata": {
    "kernelspec": {
      "display_name": "Python 3",
      "language": "python",
      "name": "python3"
    },
    "language_info": {
      "name": "python",
      "version": "3.12"
    }
  },
  "nbformat": 4,
  "nbformat_minor": 5
}

out_path = Path(__file__).resolve().parent.parent / 'notebooks' / 'Model_Comparison.ipynb'
out_path.write_text(json.dumps(notebook, indent=2), encoding='utf-8')
print('Created Model_Comparison.ipynb successfully at', out_path)
