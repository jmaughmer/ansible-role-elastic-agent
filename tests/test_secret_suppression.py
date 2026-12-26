"""EA-09 mocked, execution-backed Fleet secret-suppression checks.

The replay includes the real Fleet task files.  HTTP is served only on
loopback; no Molecule, Kibana, Elasticsearch, keystore, or service operation is
performed.  The pinned dependency is used for the default-true control.  The
legacy-false replay uses a temporary clone of the Fleet corrective source, so
Agent's immutable published pin is deliberately left unchanged.
"""

import http.server
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
import urllib.parse

import yaml


ROOT = Path(__file__).resolve().parents[1]
ES_SECRET = "fleet-super-secret-service-token"
PUBLISHED_SECRET = "fleet-published-api-key-secret"


def load_yaml(relative_path):
    with (ROOT / relative_path).open(encoding="utf-8") as stream:
        return yaml.safe_load(stream)


def redact(output):
    return output.replace(ES_SECRET, "<REDACTED>").replace(
        PUBLISHED_SECRET, "<REDACTED>"
    )


def walk_tasks(value):
    if isinstance(value, list):
        for item in value:
            yield from walk_tasks(item)
    elif isinstance(value, dict):
        if "name" in value:
            yield value
        for key in ("tasks", "block", "rescue", "always"):
            if key in value:
                yield from walk_tasks(value[key])


class Ea09FleetSecretSuppressionTest(unittest.TestCase):
    agent_secret_tasks = {
        "molecule/default/converge.yml": {
            "Publish elastic_fleet_enrollment_tokens",
        },
        "molecule/default/prepare.yml": {
            "Install the HTTP certificate, key and CA from ansible-role-elastic-tls",
            "Create the keystore and the superuser",
            "Wait for the cluster",
            "Create the service tokens for Kibana and Fleet Server",
            "Keep the service tokens on the controller",
            "Install the certificate, key and CA from ansible-role-elastic-tls",
            "Configure Kibana",
            "Wait for Kibana",
            "Look up the agent policies",
            "Create the agent policies",
            "Read the enrollment tokens of molecule-b",
            "Keep the enrollment token of molecule-b on the controller",
        },
        "molecule/default/verify.yml": {
            "List the online agents",
        },
    }

    @classmethod
    def setUpClass(cls):
        cls._temporary = tempfile.TemporaryDirectory()
        cls.work = Path(cls._temporary.name)
        cls._pinned = None
        cls._corrected = None

    @classmethod
    def tearDownClass(cls):
        cls._temporary.cleanup()

    @classmethod
    def clone_fleet(cls, source, destination, revision=None):
        if not source.is_dir():
            raise RuntimeError(f"Fleet source is required for the real-task replay: {source}")
        result = subprocess.run(
            [
                "git",
                "-c",
                f"safe.directory={source}",
                "-c",
                f"safe.directory={source}/.git",
                "clone",
                "--quiet",
                "--no-hardlinks",
                str(source),
                str(destination),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(f"Could not clone Fleet replay source: {result.stderr}")
        if revision:
            result = subprocess.run(
                ["git", "-C", str(destination), "checkout", "--quiet", revision],
                capture_output=True,
                text=True,
                check=False,
            )
            if result.returncode != 0:
                raise RuntimeError(f"Could not check out Fleet replay revision: {result.stderr}")
        return destination

    @classmethod
    def pinned_fleet(cls):
        if cls._pinned is not None:
            return cls._pinned
        requirements = load_yaml("requirements.yml")
        fleet_requirement = next(
            role for role in requirements["roles"] if role["name"] == "elastic_fleet"
        )
        pin = fleet_requirement["version"]
        generated = ROOT / ".ansible/roles/elastic_fleet"
        metadata_file = generated / "meta/.galaxy_install_info"
        metadata = (
            yaml.safe_load(metadata_file.read_text(encoding="utf-8"))
            if metadata_file.is_file()
            else {}
        )
        if (
            (generated / "tasks/elasticsearch_check.yml").is_file()
            and (generated / "tasks/agent_policies.yml").is_file()
            and metadata.get("version") == pin
        ):
            cls._pinned = generated
        else:
            sibling = ROOT.parent / "ansible-role-elastic-fleet"
            cls._pinned = cls.clone_fleet(
                sibling, cls.work / "pinned-fleet", revision=pin
            )
        return cls._pinned

    @classmethod
    def corrected_fleet(cls):
        if cls._corrected is not None:
            return cls._corrected
        source = Path(
            os.environ.get(
                "EA_FLEET_CORRECTED_ROOT",
                str(ROOT.parent / "ansible-role-elastic-fleet"),
            )
        )
        revision = os.environ.get("EA_FLEET_CORRECTED_REVISION")
        cls._corrected = cls.clone_fleet(
            source, cls.work / "corrected-fleet", revision=revision
        )
        return cls._corrected

    def test_agent_molecule_and_local_secret_tasks_are_unconditional(self):
        fleet_vars = load_yaml(
            "molecule/default/inventory/group_vars/fleet_server.yml"
        )
        self.assertIs(fleet_vars["elastic_fleet_no_log"], True)

        for relative_path, expected_names in self.agent_secret_tasks.items():
            tasks = {
                task.get("name"): task
                for task in walk_tasks(load_yaml(relative_path))
            }
            for name in expected_names:
                with self.subTest(file=relative_path, task=name):
                    self.assertIn(name, tasks)
                    self.assertIs(tasks[name].get("no_log"), True)

        for path in (ROOT / "tasks").glob("*.yml"):
            with self.subTest(agent_task=path.name):
                self.assertNotIn(
                    'no_log: "{{ elastic_fleet_no_log }}"',
                    path.read_text(encoding="utf-8"),
                )

    def run_replay(self, fleet_root, no_log, failure=None):
        state = {"requests": [], "published_responses": 0}

        class Handler(http.server.BaseHTTPRequestHandler):
            def send_json(self, status, value):
                body = json.dumps(value).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                parsed = urllib.parse.urlsplit(self.path)
                state["requests"].append(
                    (self.command, parsed.path, self.headers.get("Authorization"))
                )
                if parsed.path == "/":
                    if failure == "elasticsearch":
                        self.send_json(401, {"error": ES_SECRET})
                    else:
                        self.send_json(200, {"version": {"number": "9.5.4"}})
                elif parsed.path.startswith("/api/fleet/agent_policies/"):
                    self.send_json(200, {"id": "agent-policy", "name": "Agent Policy"})
                elif parsed.path.startswith("/api/fleet/enrollment_api_keys"):
                    if failure == "policies":
                        self.send_json(500, {"error": PUBLISHED_SECRET})
                    else:
                        state["published_responses"] += 1
                        self.send_json(200, {
                            "total": 1,
                            "perPage": 100,
                            "page": 1,
                            "items": [{
                                "policy_id": "agent-policy",
                                "active": True,
                                "name": "Default (fixture)",
                                "api_key": PUBLISHED_SECRET,
                            }],
                        })
                else:
                    self.send_json(404, {"error": "not found"})

            def do_POST(self):
                parsed = urllib.parse.urlsplit(self.path)
                state["requests"].append(
                    (self.command, parsed.path, self.headers.get("Authorization"))
                )
                self.send_json(500, {"error": "unexpected mutation"})

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                base = f"http://127.0.0.1:{server.server_port}"
                play = [{
                    "name": "EA-09 real Fleet task replay",
                    "hosts": "localhost",
                    "connection": "local",
                    "gather_facts": False,
                    "vars": {
                        "elastic_fleet_elasticsearch_hosts": [base],
                        "elastic_fleet_elasticsearch_url": base,
                        "_ef_es_auth_headers": {
                            "Authorization": f"Bearer {ES_SECRET}",
                        },
                        "_ef_es_ca_file": "",
                        "elastic_fleet_api_timeout": 5,
                        "elastic_fleet_task_retries": 1,
                        "elastic_fleet_task_delay": 0,
                        "elastic_fleet_version": "9.5.4",
                        "_ef_kibana_url": base,
                        "elastic_fleet_agent_policies": [{
                            "id": "agent-policy",
                            "name": "Agent Policy",
                        }],
                        "elastic_fleet_policy_namespace": "default",
                        "elastic_fleet_agent_policy_description": "fixture",
                        "elastic_fleet_enrollment_token_name": "Default",
                        "elastic_fleet_public_urls": [base],
                    },
                    "module_defaults": {
                        "ansible.builtin.uri": {
                            "headers": {"Authorization": "ApiKey fixture-key"},
                        },
                    },
                    "tasks": [
                        {
                            "ansible.builtin.include_tasks": str(
                                fleet_root / "tasks/elasticsearch_check.yml"
                            ),
                        },
                        {
                            "ansible.builtin.include_tasks": str(
                                fleet_root / "tasks/agent_policies.yml"
                            ),
                        },
                    ],
                }]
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
                })
                environment.pop("ANSIBLE_NO_LOG", None)
                result = subprocess.run(
                    [
                        "ansible-playbook",
                        "-vvv",
                        "-i",
                        "localhost,",
                        "-c",
                        "local",
                        str(playbook),
                        "-e",
                        f"elastic_fleet_no_log={str(no_log).lower()}",
                    ],
                    cwd=ROOT,
                    env=environment,
                    text=True,
                    capture_output=True,
                    check=False,
                    timeout=60,
                )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        return result, state

    def assert_masked(self, result):
        output = result.stdout + result.stderr
        safe_output = redact(output)
        self.assertEqual(output.count(ES_SECRET), 0, safe_output)
        self.assertEqual(output.count(PUBLISHED_SECRET), 0, safe_output)
        return safe_output

    def assert_successful_replay(self, result, state):
        safe_output = self.assert_masked(result)
        self.assertEqual(result.returncode, 0, safe_output)
        self.assertTrue(any(
            authorization == f"Bearer {ES_SECRET}"
            for _, _, authorization in state["requests"]
        ), "The Elasticsearch credential path was not exercised")
        self.assertTrue(any(
            path.startswith("/api/fleet/enrollment_api_keys")
            for _, path, _ in state["requests"]
        ), "The enrollment-token path was not exercised")
        self.assertGreater(state["published_responses"], 0)
        self.assertFalse(any(
            method == "POST" for method, _, _ in state["requests"]
        ), "The replay unexpectedly attempted a mutation")

    def test_default_true_control_uses_pinned_real_tasks(self):
        result, state = self.run_replay(self.pinned_fleet(), True)
        self.assert_successful_replay(result, state)

    def test_legacy_false_replay_masks_both_secrets(self):
        result, state = self.run_replay(self.corrected_fleet(), False)
        self.assert_successful_replay(result, state)

    def test_sanitized_error_controls(self):
        for failure, phrase in (
            ("elasticsearch", "elasticsearch"),
            ("policies", "enrollment"),
        ):
            with self.subTest(failure=failure):
                result, _ = self.run_replay(
                    self.corrected_fleet(), False, failure=failure
                )
                safe_output = self.assert_masked(result)
                self.assertNotEqual(result.returncode, 0, safe_output)
                self.assertIn(phrase, safe_output.lower())


if __name__ == "__main__":
    unittest.main()
