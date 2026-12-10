"""Offline regression checks for the security review findings.

Run with: python -B -m unittest discover -s tests -v
"""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import pickle
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import numpy as np
import requests
from sklearn.base import BaseEstimator, ClassifierMixin

ROOT = Path(__file__).resolve().parents[1]
ML_ROOT = ROOT / "ML Side"
sys.path[:0] = [str(ROOT), str(ML_ROOT)]

from app.app import create_app
from app.routes import format_results_for_frontend
from core.feature_extractor import PHPFeatureExtractor
from core.analyzer import VulnerabilityAnalyzer
from core.rule_engine import RuleEngine
from crawler import HTMLCrawler
from crawler import main as crawler_main
from scanner_gui import ScannerGUI
from training.dataset_utils import code_fingerprint, sample_group, validate_dataset
from training.generate_dataset import VulnerableCodeGenerator
from training.train_model import cross_validate_model, file_sha256, load_dataset, train_model


def http_response(url, body="<html>Welcome</html>", status=200, content_type="text/html"):
    response = requests.Response()
    response.url = url
    response.status_code = status
    response.headers['Content-Type'] = content_type
    response._content = body.encode()
    return response


def source_examples():
    dataset = json.loads((ML_ROOT / 'data/vulnerability_dataset.json').read_text(encoding='utf-8'))
    return dataset['train'] + dataset['test']


class NoOverlapClassifier(ClassifierMixin, BaseEstimator):
    """Fail if a validation fold sees a training snippet's feature vector."""
    def fit(self, X, y):
        self.seen_ = {tuple(row) for row in X}
        self.classes_ = np.array([0, 1])
        return self

    def predict(self, X):
        if self.seen_ & {tuple(row) for row in X}:
            raise AssertionError("A template leaked into the validation fold")
        return np.zeros(len(X), dtype=int)


class DatasetTests(unittest.TestCase):
    def test_generation_is_unique_disjoint_and_reproducible(self):
        generator = VulnerableCodeGenerator()
        dataset = generator.generate_dataset()
        self.assertEqual(dataset, generator.generate_dataset())
        validate_dataset(dataset)
        samples = dataset['train'] + dataset['test']
        self.assertEqual(len(samples), len({code_fingerprint(s['code']) for s in samples}))
        self.assertFalse({sample_group(s) for s in dataset['train']} & {sample_group(s) for s in dataset['test']})

    def test_training_rejects_duplicate_code_with_different_template_ids(self):
        dataset = VulnerableCodeGenerator().generate_dataset()
        duplicate = dict(dataset['train'][0], template_id='different-id')
        dataset['test'].append(duplicate)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'dataset.json'
            path.write_text(json.dumps(dataset), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'Duplicate code'):
                load_dataset(path)

    def test_training_rejects_template_variants_across_splits(self):
        dataset = VulnerableCodeGenerator().generate_dataset()
        dataset['test'][0]['template_id'] = dataset['train'][0]['template_id']
        with self.assertRaisesRegex(ValueError, 'template appears'):
            validate_dataset(dataset)

    def test_cross_validation_keeps_repeated_templates_together(self):
        groups = np.repeat(np.arange(12), 2)
        X = np.column_stack((groups, groups ** 2))
        y = groups % 2
        with contextlib.redirect_stdout(io.StringIO()):
            metrics = cross_validate_model(NoOverlapClassifier(), X, y, groups=groups)
        self.assertTrue(np.isfinite(metrics['f1']['mean']))


class AnalyzerTests(unittest.TestCase):
    def test_ml_only_detection_cannot_be_formatted_as_safe(self):
        result = format_results_for_frontend({'ml_prediction': {'prediction': 'vulnerable', 'vulnerable_probability': .99}})
        self.assertNotEqual(result['riskLevel'], 'SAFE')
        self.assertTrue(result['hasVulnerabilities'])
        self.assertEqual(result['vulnerabilities'][0]['type'], 'ml_detection')

    def test_negative_ml_does_not_suppress_a_rule_finding(self):
        result = format_results_for_frontend({
            'ml_prediction': {'prediction': 'safe', 'vulnerable_probability': .01},
            'input_validation': {'score': 90, 'severity': 'CRITICAL', 'indicators': [{'pattern': 'dangerous_sink'}]},
        })
        self.assertEqual(result['riskLevel'], 'CRITICAL')

    def test_prepared_parameter_binding_is_not_sql_injection(self):
        templates = source_examples()
        code = next(s['code'] for s in templates if s['label'] == 0 and 'SELECT' in s['code'] and 'execute([$id])' in s['code'])
        bound = code.replace('execute([$id])', "execute([$_GET['id']])")
        result = RuleEngine().classify(bound)
        self.assertEqual(result['sql_injection']['score'], 0)
        features = PHPFeatureExtractor()
        self.assertEqual(features.extract_features(bound)[features.get_feature_names().index('exec_stmt')], 0)

    def test_raw_sql_execution_still_detects_user_input(self):
        templates = source_examples()
        code = next(s['code'] for s in templates if s['label'] == 0 and 'execute([$id])' in s['code'])
        raw = code.replace('->execute([$id])', "->exec($_GET['id'])")
        self.assertEqual(RuleEngine().classify(raw)['sql_injection']['severity'], 'CRITICAL')

    def test_packaged_model_matches_training_sources_and_settings(self):
        with (ML_ROOT / 'model/vulnerability_model.pkl').open('rb') as source:
            package = pickle.load(source)
        metadata = package['training_metadata']
        self.assertEqual(metadata['dataset_sha256'], file_sha256(ML_ROOT / 'data/vulnerability_dataset.json'))
        for name, expected in metadata['source_sha256'].items():
            self.assertEqual(file_sha256(ML_ROOT / name), expected, name)
        with contextlib.redirect_stdout(io.StringIO()):
            current = train_model(np.zeros((40, len(package['feature_names']))), np.array([0, 1] * 20))
        self.assertEqual(package['model'].get_params(), current.get_params())
        self.assertEqual(package['feature_names'], PHPFeatureExtractor().get_feature_names())
        self.assertIn('cv_metrics', package['metrics'])
        self.assertEqual(metadata['cv_strategy'], 'StratifiedGroupKFold')

    def test_model_loader_rejects_stale_feature_order(self):
        with (ML_ROOT / 'model/vulnerability_model.pkl').open('rb') as source:
            package = pickle.load(source)
        package['feature_names'] = list(reversed(package['feature_names']))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'stale_model.pkl'
            with path.open('wb') as target:
                pickle.dump(package, target)
            with contextlib.redirect_stdout(io.StringIO()):
                analyzer = VulnerabilityAnalyzer(path)
        self.assertIsNone(analyzer.model)

    def test_flask_routes_and_model_predictions_agree(self):
        with contextlib.redirect_stdout(io.StringIO()):
            app = create_app()
        client = app.test_client()
        self.assertEqual(client.get('/').status_code, 200)
        self.assertTrue(client.get('/health').json['model_loaded'])
        self.assertEqual(client.post('/analyze', json={'code': ''}).status_code, 400)
        templates = source_examples()
        positives = 0
        for template in templates:
            body = client.post('/analyze', json={'code': template['code']}).json
            self.assertTrue(body['success'])
            if body['results']['ml_prediction']['prediction'] == 'vulnerable':
                positives += 1
                self.assertNotEqual(body['riskLevel'], 'SAFE')
                self.assertTrue(body['hasVulnerabilities'])
        self.assertGreater(positives, 0)


class CrawlerTests(unittest.TestCase):
    def setUp(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.crawler = HTMLCrawler('https://review.test')

    def test_failed_fetch_is_not_a_scanned_page_or_clean_result(self):
        self.crawler.fetch_url = lambda url: None
        with contextlib.redirect_stdout(io.StringIO()):
            self.crawler.crawl()
        report = self.crawler.generate_report()
        self.assertEqual(report['scan_info']['pages_scanned'], 0)
        self.assertEqual(report['scan_info']['status'], 'failed')
        self.assertEqual(len(report['scan_errors']), 1)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.crawler.print_summary(report)
        self.assertNotIn('no remediation required', output.getvalue())

    def test_http_error_is_recorded(self):
        self.crawler.fetch_url = lambda url: http_response(url, status=500)
        self.crawler.crawl_page(self.crawler.target_url)
        self.assertEqual(self.crawler.generate_report()['scan_errors'][0]['error'], 'HTTP 500')

    def test_cli_returns_failure_for_an_unreachable_target(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'report.json'
            arguments = ['crawler.py', 'https://review.test', '--no-enum', '--output', str(path)]
            with patch.object(sys, 'argv', arguments), patch.object(HTMLCrawler, 'fetch_url', return_value=None):
                with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as raised:
                    crawler_main()
            self.assertEqual(raised.exception.code, 3)
            self.assertEqual(json.loads(path.read_text())['scan_info']['pages_scanned'], 0)

    def test_mixed_success_and_failure_is_partial(self):
        def fetch(url):
            return http_response(url, '<a href="/missing">Missing</a>') if url == self.crawler.target_url else None
        self.crawler.fetch_url = fetch
        with contextlib.redirect_stdout(io.StringIO()):
            self.crawler.crawl()
        report = self.crawler.generate_report()
        self.assertEqual(report['scan_info']['pages_scanned'], 1)
        self.assertEqual(report['scan_info']['status'], 'partial')

    def test_relative_links_use_current_page(self):
        self.crawler.fetch_url = lambda url: http_response(url, '<a href="details.php#section">Details</a>')
        with contextlib.redirect_stdout(io.StringIO()):
            links = self.crawler.crawl_page('https://review.test/admin/index.php')
        self.assertEqual(links, ['https://review.test/admin/details.php'])

    def test_redirect_and_html_base_control_link_resolution(self):
        self.crawler.fetch_url = lambda url: http_response('https://review.test/admin/', '<base href="assets/"><a href="details.php">Details</a>')
        with contextlib.redirect_stdout(io.StringIO()):
            links = self.crawler.crawl_page('https://review.test/old')
        self.assertEqual(links, ['https://review.test/admin/assets/details.php'])

    def test_unsupported_schemes_and_external_links_are_not_followed(self):
        self.crawler.fetch_url = lambda url: http_response(url, '<a href="mailto:someone@example.test">Mail</a><a href="https://outside.test/">External</a>')
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.crawler.crawl_page(self.crawler.target_url), [])

    def test_enumerated_directories_and_files_are_analyzed(self):
        self.crawler.common_dirs = ['hidden']
        self.crawler.common_files = ['secret.html']
        self.crawler.fetch_url = lambda url: http_response(url)
        with contextlib.redirect_stdout(io.StringIO()):
            self.crawler.enumerate_directories()
            self.crawler.enumerate_files()
            self.crawler.crawl()
        self.assertEqual(self.crawler.scanned_urls, {'https://review.test', 'https://review.test/hidden', 'https://review.test/secret.html'})

    def test_forbidden_directory_is_still_discovered(self):
        self.crawler.common_dirs = ['private']
        self.crawler.fetch_url = lambda url: http_response(url, status=403)
        with contextlib.redirect_stdout(io.StringIO()):
            found = self.crawler.enumerate_directories()
        self.assertEqual(found, [('https://review.test/private', 403)])
        self.assertFalse(self.crawler.enumerated_urls)

    def test_non_html_response_is_not_counted_as_scanned(self):
        self.crawler.fetch_url = lambda url: http_response(url, content_type='application/json')
        self.crawler.crawl_page(self.crawler.target_url)
        report = self.crawler.generate_report()
        self.assertEqual(report['scan_info']['pages_scanned'], 0)
        self.assertEqual(report['scan_info']['status'], 'failed')
        self.assertEqual(len(report['skipped_urls']), 1)

    def test_gui_displays_incomplete_scan(self):
        gui = ScannerGUI.__new__(ScannerGUI)
        for widget in ('progress', 'scan_btn', 'output', 'findings', 'recommendations', 'export_btn', 'status', 'risk_frame', 'risk_label'):
            setattr(gui, widget, Mock())
        report = {'scan_info': {'status': 'failed'}, 'scan_errors': [{'url': 'https://review.test', 'error': 'Request failed'}]}
        gui._finish_scan_ui('https://review.test', '', [], report)
        gui.status.config.assert_called_with(text='Scan failed: 0 finding(s)')
        self.assertEqual(gui.risk_label.config.call_args.kwargs['text'], 'Risk Level: INCOMPLETE')
        text = ''.join(str(call.args[1]) for call in gui.findings.insert.call_args_list)
        self.assertIn('Scan incomplete', text)
        self.assertNotIn('No vulnerabilities reported', text)


if __name__ == '__main__':
    unittest.main()
