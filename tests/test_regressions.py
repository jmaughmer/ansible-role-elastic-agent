"""Focused, non-provisioning regression checks for the Elastic Agent role."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]


def load_yaml(relative_path):
    with (ROOT / relative_path).open(encoding="utf-8") as stream:
        return yaml.safe_load(stream)


class Ea01AuthorizationNoLogTest(unittest.TestCase):
    def test_every_kibana_request_in_the_authenticated_block_is_masked(self):
        tasks = load_yaml("tasks/token.yml")
        lookup = next(
            task for task in tasks
            if task.get("name") == "Token | Look up enrollment tokens in Kibana"
        )
        uri_tasks = [
            task for task in lookup["block"]
            if "ansible.builtin.uri" in task
        ]
        self.assertTrue(uri_tasks)
        for task in uri_tasks:
            with self.subTest(task=task["name"]):
                self.assertEqual(task.get("no_log"), "{{ elastic_agent_no_log }}")


class Ea02MalformedStateTest(unittest.TestCase):
    def test_invalid_state_is_treated_as_absent_and_valid_state_is_retained(self):
        fingerprint = "a" * 64
        salt = "s" * 32
        cases = [
            ("malformed", "{not-json", True, False, ""),
            ("empty", "", True, False, ""),
            ("truncated", '{"fingerprint":', True, False, ""),
            ("list", "[]", True, False, ""),
            ("scalar", "42", True, False, ""),
            ("missing fingerprint", json.dumps({"salt": salt}), True, False, ""),
            ("invalid salt", json.dumps({"salt": "short", "fingerprint": fingerprint}), True, False, ""),
            ("valid", json.dumps({"salt": salt, "fingerprint": fingerprint}), True, True, fingerprint),
            ("valid without fleet state", json.dumps({"salt": salt, "fingerprint": fingerprint}), False, False, fingerprint),
        ]
        for name, content, fleet_state, enrolled, expected_fingerprint in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                fixture = Path(directory)
                (fixture / "state.json").write_text(content, encoding="utf-8")
                if fleet_state:
                    (fixture / "fleet.enc").write_text("enrolled", encoding="utf-8")
                environment = os.environ.copy()
                environment.update({
                    "ANSIBLE_NOCOLOR": "1",
                    "ANSIBLE_RETRY_FILES_ENABLED": "0",
                })
                result = subprocess.run(
                    [
                        "ansible-playbook", "-i", "localhost,", "-c", "local",
                        str(ROOT / "tests/fixtures/facts.yml"),
                        "-e", f"fixture_dir={directory}",
                        "-e", f"expected_enrolled={str(enrolled).lower()}",
                        "-e", f"expected_fingerprint={expected_fingerprint}",
                    ],
                    cwd=ROOT,
                    env=environment,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(
                    result.returncode, 0,
                    msg=f"{name} failed:\n{result.stdout}\n{result.stderr}",
                )


class Ea03PerHostKibanaContextTest(unittest.TestCase):
    def test_lookup_uses_only_the_current_hosts_context_and_policy(self):
        path = ROOT / "tasks/token.yml"
        text = path.read_text(encoding="utf-8")
        tasks = load_yaml("tasks/token.yml")
        lookup = next(
            task for task in tasks
            if task.get("name") == "Token | Look up enrollment tokens in Kibana"
        )
        self.assertEqual(lookup["when"], "_ea_token_source == 'kibana'")
        self.assertNotIn("ansible_play_hosts", text)
        self.assertNotIn("_ea_kibana_lookup_host", text)
        policy_lookup = next(
            task for task in lookup["block"]
            if task.get("name") == "Token | Look up the agent policy"
        )
        self.assertIn("elastic_agent_policy_id", policy_lookup["ansible.builtin.uri"]["url"])
        self.assertNotIn("_ea_kibana_policies", text)


if __name__ == "__main__":
    unittest.main()
