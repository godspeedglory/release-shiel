import unittest
from unittest.mock import patch
from fastapi import HTTPException
from dashboard_server import app

class ApiTests(unittest.TestCase):
    def test_missing_config(self):
        with patch.dict('os.environ', {}, clear=True):
            with self.assertRaises(HTTPException) as e:
                app.pipelines()
            self.assertEqual(e.exception.status_code, 503)
    def test_allowlist(self):
        with self.assertRaises(HTTPException) as e:
            app.artifact(1, 'secret.txt')
        self.assertEqual(e.exception.status_code, 404)
    def test_artifact(self):
        jobs = [{'id': 42, 'name': 'security-gate-job', 'artifacts_file': {'filename': 'artifacts.zip'}}]
        with patch.object(app, 'pages', return_value=jobs), patch.object(app, 'get', return_value=b'{}') as get:
            self.assertEqual(app.artifact(1, 'gate-decision.json').body, b'{}')
            get.assert_called_once_with('jobs/42/artifacts/artifacts/gate-decision.json', True)
    def test_pagination(self):
        with patch.object(app, 'get', side_effect=[list(range(100)), [100]]):
            self.assertEqual(len(app.pages('pipelines')), 101)

    def test_guardian_artifact_routes(self):
        jobs = [
            {'id': 42, 'name': 'guardian-job', 'artifacts_file': {'filename': 'artifacts.zip'}},
            {'id': 43, 'name': 'trivy-job', 'artifacts_file': {'filename': 'artifacts.zip'}},
        ]
        cases = [
            ('guardian-report.json', 42, 'guardian/guardian-report.json', 'application/json'),
            ('guardian-trivy-report.json', 42, 'guardian/trivy-report.json', 'application/json'),
            ('guardian-history.jsonl', 42, 'guardian/history.jsonl', 'application/x-ndjson'),
            ('trivy-report.json', 43, 'trivy-report.json', 'application/json'),
        ]
        for name, job, path, media in cases:
            with self.subTest(name=name):
                with patch.object(app, 'pages', return_value=jobs), patch.object(app, 'get', return_value=b'{}') as get:
                    response = app.artifact(1, name)
                    self.assertEqual(response.body, b'{}')
                    self.assertEqual(response.media_type, media)
                    get.assert_called_once_with(f'jobs/{job}/artifacts/artifacts/{path}', True)

    def test_integration_artifact_routes(self):
        cases = [
            ('predeploy-report.json', 'predeploy-job', 'application/json'),
            ('rollback-report.json', 'deploy-job', 'application/json'),
            ('advisor-report.json', 'advisor-job', 'application/json'),
            ('release-passport.pdf', 'passport-job', 'application/pdf'),
        ]
        for name, job, media in cases:
            with self.subTest(name=name):
                jobs = [{'id': 42, 'name': job, 'artifacts_file': {'filename': 'artifacts.zip'}}]
                with patch.object(app, 'pages', return_value=jobs), patch.object(app, 'get', return_value=b'data') as get:
                    response = app.artifact(1, name)
                    self.assertEqual(response.media_type, media)
                    get.assert_called_once_with(f'jobs/42/artifacts/artifacts/{name}', True)

    def test_guardian_does_not_use_regular_trivy_job(self):
        jobs = [{'id': 43, 'name': 'trivy-job', 'artifacts_file': {'filename': 'artifacts.zip'}}]
        with patch.object(app, 'pages', return_value=jobs), patch.object(app, 'get') as get:
            with self.assertRaises(HTTPException) as e:
                app.artifact(1, 'guardian-trivy-report.json')
            self.assertEqual(e.exception.status_code, 404)
            get.assert_not_called()
