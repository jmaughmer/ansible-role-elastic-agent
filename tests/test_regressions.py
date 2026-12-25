"""Focused, non-provisioning regression checks for the Elastic Agent role."""

from pathlib import Path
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


if __name__ == "__main__":
    unittest.main()
