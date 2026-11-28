# Security Log Analyzer

Detects attacks in Apache access logs, Linux `auth.log` and Linux `syslog` with machine learning. Each line gets a verdict (attack, scan or normal), a score, the part of the line that looked suspicious, and a hint about the MITRE ATT&CK tactic.

Machine Learning course project, Thapar Institute of Engineering and Technology, Patiala (November 2026).

```
$ python analyze.py samples/access.log samples/auth.log
ATTACK access.log:6   score=0.96 [Initial Access]   GET /search?q=%3Cscript%3Ealert(document.cookie)...
SCAN   access.log:8   score=0.39 [Reconnaissance]   GET /backup HTTP/1.1" 404 ...
ATTACK auth.log:10    score=0.94 [Command and Control]   sudo: root : ... COMMAND=/usr/bin/wget http://...
```

## How it works

1. **Parse and normalise.** Each line is split into fields. IP addresses and user names are masked so the model can't memorise an attacker's address.
2. **281 features.**
   - 20 payload features for web requests, checked after URL-decoding: quotes, SQL keywords, `OR 1=1`, `../`, sensitive files, `<script>`, shell commands, template injection, entropy and similar.
   - For Linux lines: the service and event type.
   - For auth lines: failed logins from the same IP or user in the last 5 and 30 minutes.
   - Hashed word features.
   - The HTTP status code and response size are deliberately **not** used.
3. **Extra Trees** (300 trees) scores each line. A line is flagged when the score reaches the threshold for its log type: 0.65 for web, 0.50 for Linux.
4. **404-burst rule.** Ten or more 404 responses from one IP within 60 seconds are marked as a directory scan, which no single line can show.
5. **Tactic model.** A second Extra Trees model suggests the ATT&CK tactic for flagged lines.

## Results (held-out test data)

| | Result |
|---|---|
| Web, model + scan rule, balanced test sample | precision 0.995, recall 0.990, 1 false alarm |
| Web, two complete days (32,795 lines, 0.6% attacks) | recall 0.990, false-positive rate 1.3%, precision against labels 0.306 |
| Linux attack steps with at least one alert | 60 / 60 (23 auth, 37 syslog) |
| Linux attack lines missed | 12.9% auth, 17.4% syslog |
| Tactic prediction (11 classes) | 49.7% accuracy, against an 11.8% baseline |

**Random Forest, Extra Trees and XGBoost are statistically tied.** This was checked with 5×5 grouped cross-validation, the Nadeau–Bengio corrected t-test, a capture-level bootstrap and McNemar's test. Extra Trees was kept because it scored best on validation.

**The first web model had learned "HTTP 404 = attack".** Changing only the response status flipped 25.8% of its verdicts. Removing the status and size features and adding the payload features brought that to 0%.

An Isolation Forest anomaly stage was tested and removed because it added false alarms without useful recall.

See [`REPORT.md`](REPORT.md) for the full write-up and [`docs/ML_Project_Report.pdf`](docs/ML_Project_Report.pdf) for the course report.

## Running it

Python 3.12 is recommended.

```bash
pip install -r requirements.txt

python train.py            # compare Random Forest, Extra Trees and XGBoost
python significance.py     # statistical tests (a few minutes)
python ablation.py         # status-code shortcut test
python train_hybrid.py     # final detector and experiments
python full_day.py         # score complete held-out web days

python analyze.py samples/access.log samples/auth.log        # command-line scanner
python analyze.py test_logs/web_2025-10-02_access.log --json out.json
python serve.py            # local website at http://127.0.0.1:8766

python -m unittest discover -s tests -p "test_*.py"          # 45 tests
```

Trained models are not stored in the repository. `train.py` and `train_hybrid.py` create them in `artifacts/`, and `serve.py` trains them on first start if they are missing.

**Google Colab:** open [`notebooks/Hybrid_Analyzer.ipynb`](notebooks/Hybrid_Analyzer.ipynb). It walks through the data, features, model comparison, the 404 shortcut, the final detector and scanning your own logs.

## Repository layout

| Path | Contents |
|---|---|
| `src/` | Parsing, features (`features.py`), the detector and scan rule (`hybrid.py`), tactic mapping, statistics |
| `train.py`, `significance.py`, `ablation.py`, `train_hybrid.py`, `full_day.py` | Training and evaluation scripts |
| `analyze.py`, `serve.py`, `web/` | Command-line scanner and local website |
| `data/` | Processed labelled dataset (`model_comparison_records.jsonl.gz`) and its manifest |
| `samples/`, `test_logs/` | Small log files to try the scanner on |
| `notebooks/` | Colab notebook |
| `report/` | Scripts that build the figures, the report and the slides |
| `docs/` | Course report (PDF) and presentation |
| `tests/` | Unit tests |

## Data

Built from three public datasets. The processed file in `data/` contains lines selected from them. The tool that rebuilds it from the original archives is `tools/build_comparison_corpus.py`.

- **CAM-LDS**, Cyber Attack Manifestations Log Data Set. Zenodo [10.5281/zenodo.18861762](https://doi.org/10.5281/zenodo.18861762), CC BY 4.0.
- **AIT Log Data Set (AIT-LDS) v2.1.** Zenodo [record 19483937](https://zenodo.org/records/19483937). See the record for its licence.
- **Web Server Log Dataset, Organization X.** Zenodo [10.5281/zenodo.20001206](https://doi.org/10.5281/zenodo.20001206), MIT licence.

All results come from testbed and research data, not a production deployment.

## Team

Gavisht Singh, Kartikeya Khullar, Nishant Bimra, Aarpit Kumar Roul. Supervised by Mahak Gambhir.
