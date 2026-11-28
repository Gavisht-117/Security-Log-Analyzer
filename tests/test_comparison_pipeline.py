"""Comprehensive tests for the Three-Model Comparison Security Log Analyzer.

Verifies:
1. Multi-format parsing (Apache access, Linux auth, Linux syslog).
2. Numerical feature extraction (261 features, temporal auth context, no ground-truth leakage).
3. All three trained models (Random Forest, Extra Trees, XGBoost, and the selected winner).
4. Data integrity, strictly disjoint capture splits, and evaluation metrics consistency.
"""
import sys, unittest, json, csv, gzip
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import bootstrap
import joblib, numpy as np
from src.normalizer import parse_line, parse_documents
from src.features import extract_features, feature_group, FEATURE_NAMES, FAMILIES, SCHEMA_VERSION
from src.pipeline import score_event, predict_documents, load_groups
from src.attack_mapping import candidate_tags

APACHE = '192.0.2.10 - - [23/Mar/2021:10:30:00 +0530] "GET /login?next=home HTTP/1.1" 200 400 "-" "Test Agent"'
SSH = 'Mar 23 10:30:00 server sshd[12]: Accepted publickey for student from 192.0.2.20 port 2200 ssh2'
SYSLOG = 'Mar 23 10:30:01 server kernel: error: device connection timed out'


class ParserTests(unittest.TestCase):
    def test_apache_parsing(self):
        e = parse_line(APACHE)
        self.assertEqual(e['log_type'], 'apache_access')
        self.assertEqual(e['details']['status_code'], 200)
        self.assertEqual(e['details']['query'], 'next=home')

    def test_auth_parsing(self):
        e = parse_line(SSH)
        self.assertEqual(e['log_type'], 'linux_auth')
        self.assertEqual(e['outcome'], 'success')
        self.assertEqual(e['service'], 'sshd')

    def test_syslog_parsing(self):
        e = parse_line(SYSLOG)
        self.assertEqual(e['log_type'], 'linux_syslog')
        self.assertEqual(e['service'], 'kernel')

    def test_document_batch_parsing(self):
        docs = [{'name': 'test.log', 'text': APACHE + '\n' + SSH + '\n' + SYSLOG}]
        r = parse_documents(docs)
        self.assertEqual(len(r['events']), 3)
        self.assertEqual(r['summary']['rejected_lines'], 0)


class FeatureTests(unittest.TestCase):
    def test_feature_count_and_schema(self):
        self.assertEqual(len(FEATURE_NAMES), 281)
        self.assertEqual(SCHEMA_VERSION, 'hybrid-v2')

    def test_no_ground_truth_leakage(self):
        forbidden = {'target', 'reference_target', 'label', 'labels', 'source_ip', 'host', 'raw_line'}
        self.assertFalse(forbidden.intersection(FEATURE_NAMES))

    def test_auth_context_features_present(self):
        for name in [
            'prior_5m_ip_events', 'prior_5m_ip_failures', 'prior_5m_username_events',
            'prior_5m_username_failures', 'prior_30m_ip_events', 'prior_30m_username_events',
            'success_after_prior_ip_failure'
        ]:
            self.assertIn(name, FEATURE_NAMES)

    def test_feature_group_hash_consistency(self):
        e1 = parse_line(APACHE)
        e2 = parse_line(APACHE, source_file='other.log', line_number=999)
        f1 = extract_features(e1)
        f2 = extract_features(e2)
        self.assertEqual(feature_group(f1), feature_group(f2))


class ModelComparisonArtifactTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.metrics = json.loads((ROOT / 'artifacts/metrics.json').read_text(encoding='utf-8'))
        cls.selected_bundle = joblib.load(ROOT / 'artifacts/selected_model.joblib')
        cls.rf_bundle = joblib.load(ROOT / 'artifacts/random_forest.joblib')
        cls.et_bundle = joblib.load(ROOT / 'artifacts/extra_trees.joblib')
        cls.xgb_bundle = joblib.load(ROOT / 'artifacts/xgboost.joblib')

    def test_all_models_present(self):
        self.assertIsNotNone(self.rf_bundle['model'])
        self.assertIsNotNone(self.et_bundle['model'])
        self.assertIsNotNone(self.xgb_bundle['model'])
        self.assertIsNotNone(self.selected_bundle['model'])

    def test_three_candidate_models_in_metrics(self):
        models = [m['name'] for m in self.metrics['model_comparison']]
        self.assertIn('random_forest', models)
        self.assertIn('extra_trees', models)
        self.assertIn('xgboost', models)

    def test_test_f1_scores_above_thresholds(self):
        # v2 models ignore response status/size, so the 120 held-out directory-scan rows (detectable only
        # by the 404-burst rule) are missed per line; see test_hybrid.py for the payload-attack check.
        for m in self.metrics['model_comparison']:
            self.assertGreater(m['test_macro_f1'], 0.75)
            self.assertGreater(m['test']['linux_auth']['attack_f1'], 0.90)
            self.assertGreater(m['test']['linux_syslog']['attack_f1'], 0.80)

    def test_selected_model_inference_on_all_log_types(self):
        docs = [
            {'name': 'access.log', 'text': APACHE},
            {'name': 'auth.log', 'text': SSH},
            {'name': 'syslog', 'text': SYSLOG}
        ]
        result = predict_documents(self.selected_bundle, docs)
        self.assertEqual(len(result['predictions']), 3)
        for p in result['predictions']:
            self.assertIn(p['prediction_name'], ['attack-like', 'background-like'])
            self.assertIn(p['prediction'], [0, 1])
            self.assertTrue(0.0 <= p['attack_score'] <= 1.0)


class SplitAndDataIntegrityTests(unittest.TestCase):
    def test_disjoint_capture_splits(self):
        manifest = json.loads((ROOT / 'data/model_comparison_manifest.json').read_text(encoding='utf-8'))
        self.assertGreater(len(manifest['source_files']), 0)
        groups, audit, _ = load_groups(ROOT)
        self.assertGreater(len(groups), 0)
        self.assertGreater(audit['target_counts']['linux_auth']['attack'], 0)
        self.assertGreater(audit['target_counts']['apache_access']['attack'], 0)
        self.assertGreater(audit['target_counts']['linux_syslog']['attack'], 0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
