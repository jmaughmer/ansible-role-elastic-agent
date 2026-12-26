"""EA-09 execution-backed suppression checks for the real Fleet check tasks.

Only a loopback HTTP server and temporary playbooks are used.  The playbook
includes the role's actual tasks/fleet_check.yml, so these tests exercise the
same URI retry, registration, and assertion path as the role without Molecule,
a live Fleet service, or any Fleet checkout/environment dependency.
"""

import http.server
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
RESPONSE_CANARY = "ea-fleet-response-canary-13th"


def load_yaml(relative_path):
    with (ROOT / relative_path).open(encoding="utf-8") as stream:
        return yaml.safe_load(stream)


class Ea09FleetCheckSuppressionTest(unittest.TestCase):
    def test_fleet_check_tasks_are_unconditionally_masked(self):
        tasks = load_yaml("tasks/fleet_check.yml")
        probe = next(task for task in tasks if "ansible.builtin.uri" in task)
        assertion = next(
            task for task in tasks if "ansible.builtin.assert" in task
        )
        self.assertIs(probe.get("no_log"), True)
        self.assertIs(assertion.get("no_log"), True)
        self.assertNotIn(
            "_ea_fleet_status",
            assertion["ansible.builtin.assert"]["fail_msg"],
        )
        self.assertIs(load_yaml("defaults/main.yml")["elastic_agent_no_log"], True)

    def run_replay(
        self, response_status, response_body, no_log=None, retries=1,
        response_reason=None,
    ):
        requests = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                body = json.dumps(response_body).encode("utf-8")
                if response_reason is None:
                    self.send_response(response_status)
                else:
                    self.send_response(response_status, response_reason)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            play = [{
                "name": "EA-09 actual fleet_check.yml loopback replay",
                "hosts": "localhost",
                "connection": "local",
                "gather_facts": False,
                "vars": {
                    "_ea_needs_enroll": True,
                    "_ea_fleet_status_url": base + "/api/status",
                    "_ea_fleet_url": base,
                    "_ea_fleet_ca_file": "",
                    "_ea_has_fleet_ca": False,
                    "elastic_agent_api_timeout": 2,
                    "elastic_agent_task_retries": retries,
                    "elastic_agent_task_delay": 0,
                    # This is the role default; an explicit legacy-false
                    # override below must not make the tasks disclose output.
                    "elastic_agent_no_log": True,
                },
                "tasks": [{
                    "ansible.builtin.include_tasks": str(
                        ROOT / "tasks/fleet_check.yml"
                    ),
                }],
            }]
            with tempfile.TemporaryDirectory() as directory:
                playbook = Path(directory) / "playbook.yml"
                playbook.write_text(
                    yaml.safe_dump(play, sort_keys=False), encoding="utf-8"
                )
                environment = os.environ.copy()
                environment.update({
                    "ANSIBLE_NOCOLOR": "1",
                    "ANSIBLE_RETRY_FILES_ENABLED": "0",
                    "ANSIBLE_LOCALHOST_WARNING": "False",
                    "ANSIBLE_INVENTORY_UNPARSED_WARNING": "False",
                    "ANSIBLE_PYTHON_INTERPRETER": "/usr/bin/python3",
                })
                environment.pop("ANSIBLE_NO_LOG", None)
                for key in list(environment):
                    if key.startswith("EA_FLEET_"):
                        environment.pop(key)
                command = [
                    "ansible-playbook",
                    "-vvv",
                    "--forks",
                    "1",
                    "-i",
                    "localhost,",
                    "-c",
                    "local",
                    str(playbook),
                ]
                if no_log is not None:
                    command.extend([
                        "-e", f"elastic_agent_no_log={str(no_log).lower()}"
                    ])
                result = subprocess.run(
                    command,
                    cwd=ROOT,
                    env=environment,
                    text=True,
                    capture_output=True,
                    check=False,
                    timeout=180,
                )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        return result, requests

    def assert_masked(self, result):
        combined = result.stdout + result.stderr
        # Keep a failing assertion from copying the canary into test output.
        safe_output = combined.replace(RESPONSE_CANARY, "<response-canary>")
        for output in (result.stdout, result.stderr, combined):
            self.assertEqual(output.count(RESPONSE_CANARY), 0, safe_output)
        return safe_output

    def test_verbose_success_with_legacy_false_never_emits_response(self):
        result, requests = self.run_replay(
            200,
            {"status": "HEALTHY", "response": RESPONSE_CANARY},
            no_log=False,
        )
        safe_output = self.assert_masked(result)
        self.assertEqual(result.returncode, 0, safe_output)
        self.assertEqual(requests, ["/api/status"])
        self.assertIn(
            "Fleet | Check Fleet Server is reachable and trusted", safe_output
        )

    def test_verbose_http_error_with_legacy_false_is_sanitized_and_fails(self):
        result, requests = self.run_replay(
            500,
            {"error": RESPONSE_CANARY},
            no_log=False,
            retries=2,
            # Put the canary in uri's msg as well as its JSON response.  This
            # covers both retry diagnostics and the assertion failure path.
            response_reason=RESPONSE_CANARY,
        )
        safe_output = self.assert_masked(result)
        self.assertNotEqual(result.returncode, 0, safe_output)
        # Ansible's until retries are in addition to the initial request.
        self.assertEqual(requests, ["/api/status"] * 3)
        self.assertIn("Fleet | Verify Fleet Server answered", safe_output)

    def test_default_true_unhealthy_response_is_sanitized_and_fails(self):
        result, requests = self.run_replay(
            200,
            {"status": "DEGRADED", "response": RESPONSE_CANARY},
        )
        safe_output = self.assert_masked(result)
        self.assertNotEqual(result.returncode, 0, safe_output)
        self.assertEqual(requests, ["/api/status"])
        self.assertIn("Fleet | Verify Fleet Server answered", safe_output)


if __name__ == "__main__":
    unittest.main()
