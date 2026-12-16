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
