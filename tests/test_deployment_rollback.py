# pylint: disable=missing-function-docstring,unused-argument,too-many-arguments,too-many-positional-arguments
"""Tests for Release Shield deployment and rollback."""

import unittest
from unittest.mock import patch

from deploy import release_shield_deploy as deployment


class TestDeploymentRollback(unittest.TestCase):
    """Verify deployment safety scenarios."""

    def setUp(self):
        self.previous = {
            "image": deployment.REGISTRY + "@sha256:" + "a" * 64,
            "pipeline_id": "100",
            "commit_sha": "a" * 40,
        }

        self.release = {
            "image": deployment.REGISTRY + "@sha256:" + "b" * 64,
            "pipeline_id": "101",
            "commit_sha": "b" * 40,
        }

    def test_invalid_image_rejected(self):
        with self.assertRaises(ValueError):
            deployment.validate_image("nginx:latest")

    def test_valid_digest_accepted(self):
        result = deployment.validate_image(self.release["image"])
        self.assertEqual(result, self.release["image"])

    @patch.object(deployment, "load_release")
    @patch.object(deployment, "verify_release")
    @patch.object(deployment, "start_container")
    @patch.object(deployment, "remove_container")
    def test_untrusted_release_rejected(
        self, remove, start, verify, load
    ):
        load.return_value = self.release
        verify.side_effect = RuntimeError("Signature verification failed")

        report = {}
        deployment.deploy(report)

        self.assertEqual(report["status"], "REJECTED")
        start.assert_not_called()
        remove.assert_not_called()

    @patch.object(deployment, "verify_release")
    @patch.object(deployment, "pull_image")
    @patch.object(deployment, "remove_container")
    @patch.object(deployment, "start_container")
    @patch.object(deployment, "wait_for_health")
    def test_successful_rollback(
        self, health, start, remove, pull, verify
    ):
        health.return_value = True
        report = {}

        deployment.restore_previous(self.previous, report)

        self.assertEqual(report["status"], "ROLLED_BACK")
        self.assertTrue(report["rollback_success"])
        self.assertEqual(
            report["active_image"], self.previous["image"]
        )

        verify.assert_called_once_with(self.previous)
        start.assert_called_once_with(self.previous["image"])

    @patch.object(deployment, "verify_release")
    @patch.object(deployment, "start_container")
    def test_untrusted_rollback_denied(self, start, verify):
        verify.side_effect = RuntimeError("Invalid signature")

        report = {}
        deployment.restore_previous(self.previous, report)

        self.assertEqual(report["status"], "ROLLBACK_FAILED")
        self.assertFalse(report["rollback_success"])
        start.assert_not_called()

    @patch.object(deployment, "verify_release")
    @patch.object(deployment, "pull_image")
    @patch.object(deployment, "remove_container")
    @patch.object(deployment, "start_container")
    @patch.object(deployment, "wait_for_health")
    def test_rollback_health_failure(
        self, health, start, remove, pull, verify
    ):
        health.return_value = False
        report = {}

        deployment.restore_previous(self.previous, report)

        self.assertEqual(report["status"], "ROLLBACK_FAILED")
        self.assertFalse(report["rollback_success"])

    @patch.object(deployment, "load_release")
    @patch.object(deployment, "verify_release")
    @patch.object(deployment, "load_previous_release")
    @patch.object(deployment, "pull_image")
    @patch.object(deployment, "container_exists")
    @patch.object(deployment, "preflight")
    @patch.object(deployment, "start_container")
    @patch.object(deployment, "wait_for_health")
    @patch.object(deployment, "write_json")
    @patch.object(deployment, "remove_container")
    def test_successful_deployment(
        self, remove, write, health, start, preflight,
        exists, pull, previous, verify, load
    ):
        load.return_value = self.release.copy()
        previous.return_value = None
        exists.return_value = False
        health.return_value = True

        report = {}
        deployment.deploy(report)

        self.assertEqual(report["status"], "DEPLOYED")
        self.assertTrue(report["deployment_success"])
        write.assert_called_once()

    @patch.object(deployment, "load_release")
    @patch.object(deployment, "verify_release")
    @patch.object(deployment, "load_previous_release")
    @patch.object(deployment, "pull_image")
    @patch.object(deployment, "container_exists")
    @patch.object(deployment, "preflight")
    @patch.object(deployment, "restore_previous")
    def test_first_release_preflight_failure(
        self, restore, preflight, exists,
        pull, previous, verify, load
    ):
        load.return_value = self.release
        previous.return_value = None
        exists.return_value = False
        preflight.side_effect = RuntimeError("Health check failed")

        report = {}
        deployment.deploy(report)

        self.assertEqual(report["status"], "REJECTED")
        restore.assert_not_called()


if __name__ == "__main__":
    unittest.main()
