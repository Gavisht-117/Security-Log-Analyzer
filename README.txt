SECURITY LOG ANALYZER - HYBRID v2 (ml-hybrid)

Built from ml-model-comparison (left untouched). Full write-up with results: REPORT.md.

WHAT IT DOES
Reads Apache access, Linux auth and Linux syslog lines and gives each event one verdict:
  known-attack    Extra Trees score >= per-family threshold (patterns seen in labelled attacks)
  scan-behaviour  rule: >= 10 web 404s from one source IP within 60 s (directory brute force)
  benign
Flagged events also get an ATT&CK tactic from a second-stage Extra Trees classifier.
Thresholds: balanced (default, best validation F1) or sensitive (--sensitive: lowest Linux threshold
with validation precision >= 0.90; web unchanged). An Isolation Forest stage was evaluated and removed (REPORT.md section 5).

WHAT CHANGED FROM ml-model-comparison
- Feature schema hybrid-v2: 281 inputs. +20 request-payload features (SQL keywords/tautology,
  traversal, sensitive files, script tags, shell/template/Java-reflection markers, encoding layers,
  entropy). Web "outcome" flags removed (they were derived from the status code).
- All models ignore response status/size (MODEL_EXCLUDED in train.py). ablation.py shows the v1
  web model largely judged the server's 404, not the request.
- Statistical model comparison (significance.py), hybrid detector (train_hybrid.py), tactic stage,
  command-line scanner (analyze.py), 404-burst scan rule, test fixes.

RUN (Windows, from this folder)
  ..\.venv\Scripts\python.exe train.py            three-model comparison (RF / ET / XGBoost)
  ..\.venv\Scripts\python.exe significance.py     bootstrap CIs, McNemar, grouped CV + corrected t-test
  ..\.venv\Scripts\python.exe ablation.py         status-code shortcut ablation + flip test
  ..\.venv\Scripts\python.exe train_hybrid.py     final detector + experiments (FNR, attack steps, IF, tactics)
  ..\.venv\Scripts\python.exe full_day.py        score complete held-out web days at their real attack rate
  ..\.venv\Scripts\python.exe analyze.py samples\access.log samples\auth.log
  ..\.venv\Scripts\python.exe serve.py            web demo at http://127.0.0.1:8766 (or double-click Run_ML_Demo.cmd)
  ..\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"     (45 tests)
Linux / Colab: python3 -m pip install -r requirements.txt, then the same scripts with python3.
The venv lives in ..\.venv (E: drive); pip cache is E:\CodexData\Cache\pip.

KEY FILES
src/features.py     281 features incl. payload features; RESPONSE_FEATURES list
src/models.py       FeatureSubset wrapper (drop columns before fitting)
src/evaluation.py   capture-level units, paired bootstrap, McNemar, Nadeau-Bengio t-test
src/hybrid.py       detector scoring (balanced/sensitive), 404-burst rule, document prediction
src/tactics.py      reference label -> primary ATT&CK tactic mapping
artifacts/          metrics.json, significance.json, ablation.json, hybrid_metrics.json, *.joblib

DATA
Unchanged corpus: data/model_comparison_manifest.json (CAM-LDS, AIT-LDS v2.1, Organization X web
logs; Zenodo 18861762, 19483937, 20001206). Captures are split train/validation/test.

LIMITS (details in REPORT.md)
- Per-line web models cannot see directory scans; the rate rule covers them but cannot be scored on
  Organization X (all source IPs are anonymised to one address).
- Linux labels mark attack *steps*, and background comes from idle pre-attack windows, so routine
  activity (a normal publickey login, an apt timer) can score as attack.
- Tactic stage: 50% held-out accuracy (11 classes) - useful as a hint, not a verdict.
- Testbed benchmarks, not production validation.
