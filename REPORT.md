# Security Log Analyzer: Hybrid v2 Report

Covers the move from the three-model comparison (`ml-model-comparison`) to the hybrid detector (`ml-hybrid`). Every number below comes from the scripts in this folder and can be reproduced with the commands in `README.txt`.

## 1. Summary

| Question | Answer |
|---|---|
| Which of RF / Extra Trees / XGBoost is best? | **None is reliably better.** With captures as the unit of resampling, all three are statistically tied. Extra Trees stays the selected model because it wins on validation and ties for best in cross-validation. XGBoost is 2–3× faster at inference. |
| Was the v1 model sound? | **Not for web logs.** The web model largely learned "HTTP 404 ⇒ attack". The same `/about.html` request scored 0.20 with a 200 response and 0.88 with a 404. A SQL injection that got a 200 response was scored benign. |
| How good is web detection really? | **Model + 404-burst rule: precision 0.995, recall 0.990, F1 0.992** on the held-out web test, with the rule replayed over the real traffic of each test day. The model alone has recall 0.368 because all 120 directory-scan lines are in the test days only (none in training), and one scan line looks exactly like a normal missing page. |
| How many attacks are missed? | **Web: 1% (2 of 193).** Linux, counted per line: 12.9% (auth) and 17.4% (syslog), mostly ordinary boot messages written during a reboot attack step. **Counted per attack step, nothing is missed: every held-out Linux attack step (23/23 auth, 37/37 syslog) raised at least one alert.** |
| Does adding Isolation Forest help? | **No, so it was removed.** Across all log types it caught 7 more attacks for about 30 more false alarms; on top of model + rule it adds no web recall and 15 false alarms. Its only benefit was on web payload types hidden from training (Execution: 49% → 65%). |
| Can it name the ATT&CK tactic? | **Partly.** 50% accuracy over 11 tactics, against 12% for a per-family majority baseline. Good enough as a hint for an analyst, not good enough to automate on. |

## 2. Architecture

```
log lines ─► normalizer ─► 281 features ─┬─► Extra Trees (supervised)  ──► known-attack
                                          └─► 404-burst rule (web)       ──► scan-behaviour
                       flagged events ─────► Extra Trees tactic model    ──► ATT&CK tactic
```

- **Supervised model.** Extra Trees (300 trees, `min_samples_leaf=2`) with one threshold per log family, chosen on validation. Two threshold sets are stored: *balanced* (best validation F1, the default) and *sensitive* (lowest threshold whose validation precision stays ≥ 0.90), selectable with `analyze.py --sensitive`.
- **Rule.** Ten or more 404s from one source IP within 60 s are marked as directory scanning.
- **Tactic model.** An Extra Trees multi-class model over 11 ATT&CK tactics, trained on attack events only.
- **Response status and size are excluded from every model** (Section 4).
- **Removed:** a per-family Isolation Forest stage (Section 5).

## 3. Model comparison: is one model actually better?

The v1 notebook picked Extra Trees on validation macro F1 of 0.9250, an exact tie with XGBoost (Random Forest: 0.9233). Test differences were about 0.01. `significance.py` checks whether such gaps are real.

**Methods**
- Paired bootstrap of macro-F1 differences on the held-out test set, done two ways: resampling records, and resampling whole captures. Records within one capture are correlated, so the capture version is the honest one.
- Exact McNemar test on per-record correctness.
- Repeated grouped cross-validation over all 72 captures (5 folds × 5 repeats, grouped by capture). Pairs are compared with the **Nadeau–Bengio corrected resampled t-test**, because a plain t-test over CV folds is over-confident when training sets overlap. A Friedman test runs across all three models.

**Results on the final v2 features**

| | Held-out macro F1 | 95% CI (captures) | CV macro F1 | CV macro AP | Inference |
|---|---|---|---|---|---|
| Random Forest | 0.795 | 0.715 – 0.940 | 0.913 ± 0.052 | 0.976 | 28 ms / 1k |
| Extra Trees | 0.777 | 0.687 – 0.950 | 0.913 ± 0.056 | 0.976 | 32 ms / 1k |
| XGBoost | 0.776 | 0.701 – 0.940 | 0.904 ± 0.057 | 0.972 | 12 ms / 1k |

- **RF vs ET:** CV difference −0.0002 (p = 0.96). They are indistinguishable.
- **ET vs XGB:** CV +0.009 (p = 0.053), and macro AP +0.004 (p = 0.19). There is a weak edge for the bagged models at the 0.5 threshold, but no ranking difference.
- **Capture-level bootstrap:** every pair overlaps zero (p ≥ 0.5).
- The record-level tests (bootstrap and McNemar) do report some "significant" gaps. These disappear once correlation between records from the same capture is accounted for, which shows why the unit of resampling matters.

The v1 features led to the same conclusion: CV RF 0.938, ET 0.941, XGB 0.933, with RF vs ET p = 0.36.

**Conclusion:** report the three models as statistically equivalent. Keep Extra Trees, which is the validation winner and ties for best in CV. Mention XGBoost as the choice if inference speed matters.

## 4. The status-code shortcut (main finding)

`work/scratch/shortcut_probe.py` used the v1 model and scored the same request with only the server response changed:

| Request | 200, 450 B | 404, 656 B |
|---|---|---|
| `/about.html` | 0.20 | **0.88** |
| `/images/6.gif` | 0.02 | **0.80** |
| `/admin.php?id=1' OR 1=1` | **0.33** | 0.93 |

**Why it happened:**
- In the Organization X corpus, attack probes almost always hit pages that don't exist, so they get 404s with fixed body sizes (656 or 7040 bytes).
- Background traffic is mostly 200s and 302s.
- The web `outcome_failure` flag, derived from the status code, was the model's single most important feature.
- The test set comes from the same distribution, so **test F1 could not reveal the shortcut**.

**Fix:**
1. Added 20 request-payload features.
2. Removed the status-derived outcome flags for web events.
3. Excluded status and size from all models (`FeatureSubset`).

**Evidence (`ablation.py`, Extra Trees).** The "flip rate" is the share of held-out web requests whose verdict changes when only the response is swapped between 200 and 404.

| Variant | Validation macro F1 | Test web F1 | Flip rate |
|---|---|---|---|
| Payload features + status/size | 0.925 | 0.795 | **25.8%** |
| Payload features, no status/size (final) | 0.924 | 0.536 | **0.0%** |

The drop in web test F1 comes **entirely from directory-scan rows**: 120 held-out `dir_scan_go` requests such as `GET /backup`.
- **All 120 scan rows are in the test days. Training and validation contain none.** For the model, scans are a never-seen attack type, so no feature, context included, could teach it to recognise them.
- This also explains the v1 web score of 0.99: it got the scans "right" only through the 404 shortcut.
- A single scan request looks exactly like a normal missed page. Only the burst of 404s gives it away.

With those rows set aside, the final model catches **97.3% of web attacks at 98.6% precision (F1 0.979)**. That includes 22/23 SQLi, 13/13 file read, 8/8 RCE, 4/4 path traversal and 14/14 malicious APT requests.

**Full web system (`web_system_evaluation` in `train_hybrid.py`).** The 404-burst rule (≥ 10 404s from one source IP within 60 s, set in advance and never tuned on test) is replayed in time order over *every* web line of each test day, about 14,000 requests on the scan day. Only the labelled test lines are scored.

| Setup | Precision | Recall | F1 | False alarms |
|---|---|---|---|---|
| Model only | 0.986 | 0.368 | 0.536 | 1 |
| Scan rule only | 1.000 | 0.751 | 0.858 | 0 |
| **Model + scan rule** | **0.995** | **0.990** | **0.992** | **1** |
| Model + rule + Isolation Forest | 0.923 | 0.990 | 0.955 | 16 |

**Caveat:** Organization X anonymises all source IPs to one address, so here the rule effectively counts server-wide 404s. With real IPs it counts per client, which is stricter. Across all 213,298 web lines in the corpus, the rule fired on 2,269 (1.1%). Most of those are unlabelled background traffic, so some are probably real probing and some are false alarms; this corpus can't tell which.

## 4b. Complete days of real traffic (`full_day.py`)

The test sample is balanced (half attack, half normal), which overstates precision: on a real server attacks are rare. The publisher labels every line of a day, so both held-out web days were scored in full:

| | Lines | Labelled attacks | Recall | False-positive rate | Precision vs labels |
|---|---|---|---|---|---|
| Both held-out days | 32,795 | 195 (0.6%) | 0.990 | 1.3% | 0.306 |

Of the 438 flags on lines the labels call normal: 112 contain clear attack strings, 113 are 404 bursts from scanners, 200 request pages that don't exist (mostly probes for known vulnerable software), and 13 got a normal response. The pattern-rule labels miss these probes, so the true precision is higher than 0.306, but it would take hand-labelling to measure it. **Quote 99.5% precision only together with "on a balanced test sample".**

## 5. Isolation Forest experiment (removed)

One Isolation Forest per log family was fitted on training background only, with its threshold at the 99th percentile of validation background scores (a fixed false-alarm budget of about 1% per family). An event below the supervised threshold but above this one became "novel-anomaly".

**Held-out test, supervised-only vs hybrid**

| Family | Recall | False-positive rate | F1 |
|---|---|---|---|
| Web | 0.368 → 0.461 | 0.005 → 0.083 | 0.536 → 0.597 |
| Auth | 0.871 → 0.888 | 0.027 → 0.036 | 0.918 → 0.923 |
| Syslog | 0.826 → 0.829 | 0.055 → 0.069 | 0.878 → 0.873 |

**Zero-day simulation (leave one tactic out).** Each tactic is hidden in turn from the supervised model's training. Recall is then measured on that tactic in validation and test. The Isolation Forest never sees attacks, so it is unaffected.

| Family / hidden tactic | Supervised, trained on it | Supervised, blind | Hybrid, blind |
|---|---|---|---|
| Web / Execution | 0.96 | 0.49 | **0.65** |
| Web / Initial Access | 0.96 | 0.93 | 0.94 |
| Auth / Persistence | 0.32 | 0.25 | 0.34 |
| Syslog / Execution | 0.90 | 0.26 | 0.26 |
| Syslog / Discovery | 0.98 | 0.67 | 0.67 |
| Syslog / Persistence | 0.17 | 0.12 | 0.12 |

The other six combinations change by 0–3 points.

**Interpretation**
- On web logs the anomaly detector catches unseen payloads, because they look structurally odd: long, encoded, full of special characters.
- On Linux logs the attack lines (`systemd`, `cron`, `sshd` messages) look like ordinary system messages, so a background-only density model can't separate them.
- In the full web system, Isolation Forest adds **no recall** on top of model + rule (0.990 either way) and **15 extra false alarms**.
- **Decision: removed from the final detector.** The experiment stays in `train_hybrid.py` (`isolation_forest_experiment` in `hybrid_metrics.json`) so the result can be reproduced.

## 5b. Missed attacks (false negatives)

**Line level, held-out test, final detector:**

| Log type | Mode | Threshold | Precision | Recall | **FNR** | FPR |
|---|---|---|---|---|---|---|
| Web (model + scan rule) | balanced | 0.65 | 0.995 | 0.990 | **1.0%** | 0.5% |
| Linux auth | balanced | 0.50 | 0.970 | 0.871 | **12.9%** | 2.7% |
| Linux auth | sensitive | 0.20 | 0.926 | 0.897 | **10.3%** | 7.1% |
| Linux syslog | balanced = sensitive | 0.50 | 0.938 | 0.826 | **17.4%** | 5.5% |

Sensitive mode only changes Linux thresholds. Web keeps 0.65: with the scan rule it already misses 1%, and a lower web threshold (0.20 would pass the validation rule) only flags ordinary pages such as `GET /index.html`. For syslog, no lower threshold keeps validation precision ≥ 0.90, so sensitive mode keeps 0.50. Lowering it anyway buys little: on validation, recall 0.84 → 0.89 costs FPR 6.6% → 22.9%.

**What is missed.** Error analysis was done on validation only. Of 133 missed syslog attack lines, 110 are Persistence; of 35 missed auth lines, 32 are Persistence. Nearly all are routine boot output (`systemd[1]: Started Wazuh agent.`, `systemd-logind: New seat seat0.`, kernel messages) written while the attacker's "boot autostart" step (T1547) rebooted the machine. The dataset labels every line of that boot as attack, and the same lines appear as normal in other captures.

**Why not a "just rebooted" feature?** The normal training windows contain no reboots, so the model would learn "reboot = attack", the same kind of shortcut as "404 = attack". It would raise recall here and flag every legitimate restart in practice.

**Attack-step level.** An attack step is one technique in one capture (capture + reference label set). It counts as detected when at least one of its lines raises an alert, which is what an analyst works from.

| | Linux auth | Linux syslog |
|---|---|---|
| Held-out test steps detected | **23 / 23** | **37 / 37** |
| Validation steps detected | 46 / 47 | 53 / 54 |

The one validation step missed in both logs is `cam_5` T1040/T1528 (network sniffing / stealing an application token).

## 6. ATT&CK tactic classifier

Reference labels (technique IDs and publisher rule names) are mapped to one primary tactic in `src/tactics.py`. When an event carries several labels, the later kill-chain stage wins.

| Split | Accuracy | Per-family majority baseline | Macro F1 | Baseline macro F1 |
|---|---|---|---|---|
| Validation | 0.591 | 0.302 | 0.527 | 0.110 |
| Test | 0.497 | 0.118 | 0.405 | 0.032 |

- **Strong classes (test F1):** Privilege Escalation 0.82, Execution 0.76, Reconnaissance 0.73.
- **Weak classes:** Credential Access 0.16, Command and Control 0.03.

The labels describe attack *steps*, not individual lines. A brute-force step also produces session and cron lines, so a single line often can't reveal its tactic. Sequence or session features would be the next step.

## 7. Software engineering

- **New version folder** `ml-hybrid`. The original `ml-model-comparison` is untouched.
- **CLI:** `analyze.py <files…> [--all] [--sensitive] [--json out.json]`. It exits with status 1 when anything is flagged, so it can be used in scripts or CI. Auth history features are built from earlier lines in the same file, as in training.
- **Tests: 45 passing.** The new `tests/test_hybrid.py` covers:
  - each payload feature
  - status invariance of the web model (scores must not change when only the response changes)
  - SQLi, traversal and XSS flagged on a 200 response
  - the scan rule, and the full web system scored with it
  - sensitive mode, Isolation Forest kept out of the saved detector, and every held-out attack step alerted
  - the tactic mapping
  - the statistics helpers
- **Pre-existing problems fixed:**
  - `bootstrap.py` loaded Python 3.12 wheels into any interpreter.
  - `test_notebook_setup.py` mocks were missing `xgboost`, so 4 tests errored.
  - `tests/test_pipeline.py` imported a function that no longer exists. It was removed.
- **Storage:** the venv is in `E:\CodexData\Workspaces\SecurityLogAnalyzer\.venv`, and the pip cache is in `E:\CodexData\Cache\pip`.

## 8. Limitations and next steps

1. **Linux label and background bias.**
   - Background comes from idle 30-minute windows before each attack, so routine activity is under-represented.
   - Example: a normal `Accepted publickey` login scores 0.88.
   - Next step: add benign Linux data from busy hosts, for example your own Arch or Kali `journalctl` exports.
2. **Directory scans.** The rule scores well here, but with one anonymised IP it acts server-wide. Re-check it on logs with real client IPs (your own Apache, or the cloud project's ALB logs). Training data with labelled scans would also let the model learn scan behaviour from context features (prior 404s from the same IP), the way auth logs already use prior failed logins.
3. **Tactic stage.** Add host context. A preliminary validation-only experiment (not in the delivered system) added counts of services, event types and message words from the same host in the previous 5 minutes: Linux tactic accuracy rose from 48% to 60% per line and from 66% to 75% per attack step. Smoothing votes over nearby alerts made it worse.
4. **Explainability.** Add per-alert feature contributions (SHAP TreeExplainer) to the CLI output.
5. **Deployment.** The CLI is ready to run against the cloud project's ALB access logs and EC2 `auth.log`. That gives one demo covering both courses.
