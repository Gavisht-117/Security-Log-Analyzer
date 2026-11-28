"""Tests for the v2 additions: payload features, response-free models, hybrid verdicts, tactics, statistics."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import bootstrap  # noqa: F401
import joblib
import numpy as np

from src.evaluation import corrected_resampled_t, mcnemar
from src.features import FEATURE_NAMES, RESPONSE_FEATURES, extract_features
from src.hybrid import VERDICTS, predict_documents, scan_bursts
from src.normalizer import parse_line
from src.tactics import OTHER, primary_tactic


def web(path, status=200, size=450, minute=30, second=0, ip="192.0.2.10"):
    return f'{ip} - - [23/Mar/2021:10:{minute:02d}:{second:02d} +0000] "GET {path} HTTP/1.1" {status} {size} "-" "Mozilla/5.0"'


class PayloadFeatureTests(unittest.TestCase):
    def features(self, path):
        return extract_features(parse_line(web(path)))

    def test_sql_injection_markers(self):
        f = self.features("/item.php?id=1%27%20OR%201=1--")
        self.assertGreaterEqual(f["payload_quote_count"], 1)
        self.assertEqual(f["payload_sql_tautology"], 1)
        self.assertEqual(f["payload_sql_comment"], 1)

    def test_traversal_and_sensitive_file(self):
        f = self.features("/index.php?page=..%2f..%2f..%2fetc%2fpasswd")
        self.assertEqual(f["payload_traversal_count"], 3)
        self.assertEqual(f["payload_sensitive_file"], 1)
        self.assertGreaterEqual(f["payload_encoding_layers"], 1)

    def test_xss_and_template_markers(self):
        self.assertEqual(self.features("/s?q=%3Cscript%3Ealert(1)%3C/script%3E")["payload_script_tag"], 1)
        self.assertEqual(self.features("/index.action?x=%24%7B%23context%7D")["payload_template_injection"], 1)

    def test_benign_request_has_no_markers(self):
        f = self.features("/images/logo.png")
        for name in ("payload_sql_tautology", "payload_traversal_count", "payload_script_tag", "payload_shell_command"):
            self.assertEqual(f[name], 0, name)

    def test_web_outcome_does_not_leak_status(self):
        for status in (200, 302, 404, 500):
            f = extract_features(parse_line(web("/a", status=status)))
            self.assertEqual(sum(f[n] for n in FEATURE_NAMES if n.startswith("outcome_")), 0)


class HybridModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = joblib.load(ROOT / "artifacts/hybrid_model.joblib")
        cls.metrics = json.loads((ROOT / "artifacts/hybrid_metrics.json").read_text(encoding="utf-8"))

    def test_response_fields_cannot_change_web_scores(self):
        """The shortcut fix: identical requests must score identically whatever the server answered."""
        lines = [web("/about.html", status=s, size=b) for s, b in ((200, 3400), (404, 656), (500, 7040), (302, 593))]
        scores = [p["attack_score"] for p in predict_documents(self.bundle, [{"name": "a.log", "text": "\n".join(lines)}])["predictions"]]
        self.assertAlmostEqual(max(scores) - min(scores), 0.0, places=9)
        model = self.bundle["supervised"]["model"]
        self.assertTrue(set(RESPONSE_FEATURES).issubset(model.excluded))

    def test_payload_attacks_flagged_on_successful_response(self):
        lines = [web("/admin.php?id=1%27%20OR%201=1"), web("/index.php?page=../../../../etc/passwd"),
                 web("/search?q=%3Cscript%3Ealert(1)%3C/script%3E")]
        results = predict_documents(self.bundle, [{"name": "a.log", "text": "\n".join(lines)}])["predictions"]
        self.assertTrue(all(r["verdict"] == "known-attack" for r in results), [r["attack_score"] for r in results])
        self.assertTrue(all(r["tactic"] for r in results))

    def test_predictions_report_readable_signals(self):
        result = predict_documents(self.bundle, [{"name": "a.log", "text": web("/item.php?id=1%27%20OR%201=1--")}])["predictions"][0]
        self.assertEqual(result["signals"].get("payload_sql_tautology"), 1)
        self.assertTrue(all(value for value in result["signals"].values()))

    def test_plain_page_is_benign(self):
        result = predict_documents(self.bundle, [{"name": "a.log", "text": web("/about.html", size=3400)}])["predictions"][0]
        self.assertEqual(result["verdict"], "benign")
        self.assertIsNone(result["tactic"])

    def test_verdicts_are_known(self):
        text = web("/x") + "\nMar 23 10:30:00 server sshd[1]: Failed password for root from 192.0.2.5 port 22 ssh2"
        for r in predict_documents(self.bundle, [{"name": "mixed.log", "text": text}])["predictions"]:
            self.assertIn(r["verdict"], VERDICTS)

    def test_held_out_web_payload_attacks(self):
        self.assertGreater(self.metrics["web_breakdown"]["without_directory_scans"]["f1"], 0.95)

    def test_isolation_forest_not_in_final_detector(self):
        self.assertNotIn("anomaly", self.bundle)
        self.assertIn("isolation_forest_experiment", self.metrics)

    def test_sensitive_mode_never_raises_thresholds(self):
        balanced, sensitive = self.bundle["supervised"]["thresholds"], self.bundle["supervised"]["sensitive_thresholds"]
        for family in balanced:
            self.assertLessEqual(sensitive[family], balanced[family])
        line = "Mar 23 10:30:00 server sshd[1]: Failed password for root from 192.0.2.5 port 22 ssh2"
        result = predict_documents(self.bundle, [{"name": "a.log", "text": line}], mode="sensitive")["predictions"][0]
        self.assertEqual(result["mode"], "sensitive")

    def test_every_held_out_linux_attack_step_alerted(self):
        for family, s in self.metrics["attack_steps"]["balanced"].items():
            self.assertEqual(s["detected"], s["steps"], family)

    def test_full_day_evaluation(self):
        result = json.loads((ROOT / "artifacts/full_day.json").read_text(encoding="utf-8"))
        total = result["total"]
        self.assertGreater(total["lines"], 30000)
        self.assertLess(total["attack_share"], 0.05)   # real traffic, not the balanced sample
        self.assertGreater(total["recall"], 0.95)
        self.assertLess(total["false_positive_rate"], 0.03)
        kinds = result["unlabelled_flags"]["by_kind"]
        self.assertEqual(sum(kinds.values()), total["fp"])

    def test_full_web_system_with_scan_rule(self):
        system = self.metrics["web_system"]
        self.assertEqual(system["test_attacks"], 193)
        self.assertGreater(system["model_plus_rule"]["recall"], 0.95)
        self.assertGreater(system["model_plus_rule"]["precision"], 0.95)
        self.assertLess(system["model_only"]["recall"], system["model_plus_rule"]["recall"])


class ScanRuleTests(unittest.TestCase):
    def events(self, count, ip="203.0.113.7", status=404):
        return [parse_line(web(f"/probe{i}", status=status, second=i * 2, ip=ip)) for i in range(count)]

    def test_burst_of_404s_is_flagged(self):
        self.assertEqual(len(scan_bursts(self.events(12))), 12)

    def test_few_404s_are_not_flagged(self):
        self.assertEqual(scan_bursts(self.events(3)), set())

    def test_successful_requests_are_not_a_scan(self):
        self.assertEqual(scan_bursts(self.events(20, status=200)), set())


class TacticMappingTests(unittest.TestCase):
    def test_single_labels(self):
        self.assertEqual(primary_tactic(["T1110.001"]), "Credential Access")
        self.assertEqual(primary_tactic(["sql_injection_attempt"]), "Initial Access")
        self.assertEqual(primary_tactic(["T1595.003"]), "Reconnaissance")

    def test_later_stage_wins(self):
        self.assertEqual(primary_tactic("T1078.002|T1110.001|T1133"), "Credential Access")

    def test_unknown_label(self):
        self.assertEqual(primary_tactic(["something_new"]), OTHER)


class StatisticsTests(unittest.TestCase):
    def test_mcnemar_identical_classifiers(self):
        y = np.array([0, 1, 1, 0])
        self.assertEqual(mcnemar(y, y, y)["p_value"], 1.0)

    def test_mcnemar_detects_large_difference(self):
        y = np.ones(60, dtype=int)
        self.assertLess(mcnemar(y, y, np.zeros(60, dtype=int))["p_value"], 1e-6)

    def test_corrected_t_is_more_conservative(self):
        from scipy import stats
        d = np.array([0.01, 0.02, 0.0, 0.015, 0.012, 0.018, 0.005, 0.011, 0.009, 0.014])
        naive = stats.ttest_1samp(d, 0).pvalue
        self.assertGreater(corrected_resampled_t(d, 800, 200)["p_value"], naive)

    def test_significance_report_present(self):
        report = json.loads((ROOT / "artifacts/significance.json").read_text(encoding="utf-8"))
        self.assertIn("bootstrap_captures", report["held_out"])
        self.assertEqual(len(report["cross_validation"]["models"]), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
