"""Test legacy application recovery during migration."""

import unittest
from unittest.mock import DEFAULT, patch, call

from deploy import release_shield_deploy as deployment


class TestLegacyRecovery(unittest.TestCase):
    """Verify recovery after failed initial deployment."""

    def test_legacy_recovery(self):
        """Restore the original container without trusting it as v2."""
        legacy_id = "a" * 64

        release = {
            "image": deployment.REGISTRY + "@sha256:" + "b" * 64,
            "pipeline_id": "10",
            "commit_sha": "c" * 40,
            "snapshot": "/tmp/test-release",
        }

        report = {}

        with patch.multiple(
            deployment,
            load_release=DEFAULT,
            verify_release=DEFAULT,
            load_previous_release=DEFAULT,
            pull_image=DEFAULT,
            container_exists=DEFAULT,
            preflight=DEFAULT,
            run=DEFAULT,
            start_container=DEFAULT,
            wait_for_health=DEFAULT,
            remove_container=DEFAULT,
            write_json=DEFAULT,
        ) as mocks:
            mocks["load_release"].return_value = release
            mocks["load_previous_release"].return_value = None

            mocks["container_exists"].side_effect = [
                False, True, True, True
            ]

            mocks["run"].side_effect = [
                legacy_id,
                "",
                "",
                "/" + deployment.BACKUP,
                "",
                "",
            ]

            mocks["start_container"].side_effect = RuntimeError(
                "Candidate failed runtime verification"
            )

            mocks["wait_for_health"].return_value = True

            deployment.deploy(report)

            self.assertEqual(report["status"], "LEGACY_RECOVERED")
            self.assertTrue(report["legacy_recovery_success"])
            self.assertTrue(report["failed_candidate_removed"])

            mocks["write_json"].assert_not_called()
            mocks["verify_release"].assert_called_once_with(release)

            mocks["run"].assert_has_calls([
                call([
                    deployment.DOCKER,
                    "rename",
                    legacy_id,
                    deployment.CONTAINER,
                ]),
                call([
                    deployment.DOCKER,
                    "start",
                    legacy_id,
                ]),
            ])


if __name__ == "__main__":
    unittest.main()
