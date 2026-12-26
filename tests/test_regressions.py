"""Focused, non-provisioning regression checks for the Elastic Agent role."""

import base64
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


def load_yaml(relative_path):
    with (ROOT / relative_path).open(encoding="utf-8") as stream:
        return yaml.safe_load(stream)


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


class Ea01AuthorizationNoLogTest(unittest.TestCase):
    api_key = "test-api-key"

    def test_secret_bearing_tasks_are_unconditionally_masked(self):
        for path in (ROOT / "tasks").glob("*.yml"):
            with self.subTest(path=path.name):
                self.assertNotIn(
                    'no_log: "{{ elastic_agent_no_log }}"',
                    path.read_text(encoding="utf-8"),
                )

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
                self.assertIs(task.get("no_log"), True)

        self.assertIs(load_yaml("defaults/main.yml")["elastic_agent_no_log"], True)
        molecule = (ROOT / "molecule/default/inventory/group_vars/elastic_agent.yml").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("elastic_agent_no_log: false", molecule)

    def run_token_replay(self, policy_status=200, extra_vars=()):
        requests = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                parsed = urllib.parse.urlsplit(self.path)
                requests.append((parsed.path, self.headers.get("Authorization")))
                if parsed.path == "/api/fleet/agent_policies/agent-policy":
                    status = policy_status
                    value = (
                        {"id": "agent-policy"} if status == 200
                        else {"error": "policy fixture missing"}
                    )
                elif parsed.path == "/api/fleet/enrollment_api_keys":
                    status = 200
                    value = {
                        "total": 1,
                        "perPage": 100,
                        "items": [{
                            "policy_id": "agent-policy",
                            "active": True,
                            "api_key": "token-test",
                        }],
                    }
                else:
                    status = 404
                    value = {"error": "not found"}
                body = json.dumps(value).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            environment = os.environ.copy()
            environment.update({
                "ANSIBLE_NOCOLOR": "1",
                "ANSIBLE_RETRY_FILES_ENABLED": "0",
            })
            command = [
                "ansible-playbook", "-vvv", "-i", "localhost,", "-c", "local",
                str(ROOT / "tests/fixtures/token.yml"),
                "-e", f"mock_kibana_url=http://127.0.0.1:{server.server_port}",
                "-e", "expected_token=token-test",
            ]
            for extra_var in extra_vars:
                command.extend(["-e", extra_var])
            result = subprocess.run(
                command,
                cwd=ROOT,
                env=environment,
                text=True,
                capture_output=True,
                check=False,
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        return result, requests

    def test_verbose_replay_masks_api_key_with_legacy_switch_false(self):
        result, requests = self.run_token_replay(
            extra_vars=("elastic_agent_no_log=false",)
        )
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, output)
        self.assertEqual(output.count(self.api_key), 0, output)
        self.assertEqual(
            [path for path, _ in requests],
            [
                "/api/fleet/agent_policies/agent-policy",
                "/api/fleet/enrollment_api_keys",
            ],
        )
        self.assertTrue(all(
            authorization == "ApiKey test-api-key"
            for _, authorization in requests
        ))

    def test_default_true_control_and_sanitized_error(self):
        result, _ = self.run_token_replay()
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, output)
        self.assertEqual(output.count(self.api_key), 0, output)

        error_result, _ = self.run_token_replay(
            policy_status=404,
            extra_vars=("elastic_agent_no_log=false",),
        )
        error_output = error_result.stdout + error_result.stderr
        self.assertNotEqual(error_result.returncode, 0, error_output)
        self.assertEqual(error_output.count(self.api_key), 0, error_output)
        self.assertIn("does not exist", error_output)

    def test_verbose_enrollment_rescue_replay_redacts_command_output(self):
        secret = "super-secret-token"
        with tempfile.TemporaryDirectory() as directory:
            service_tasks = load_yaml("tasks/service.yml")
            enrollment_names = {
                "Service | Record enrollment state before enrolling",
                "Service | Enroll in Fleet",
            }
            enrollment_tasks = [
                task for task in service_tasks
                if task.get("name") in enrollment_names
            ]
            self.assertEqual(len(enrollment_tasks), 2)
            enrollment_tasks_file = Path(directory) / "enrollment-tasks.yml"
            enrollment_tasks_file.write_text(
                yaml.safe_dump(enrollment_tasks, sort_keys=False), encoding="utf-8"
            )
            fake_cli = Path(directory) / "fake-elastic-agent"
            fake_cli.write_text(
                "#!/bin/sh\n"
                "printf 'fake enroll stdout:'\n"
                "printf ' %s' \"$@\"\n"
                "printf '\\n'\n"
                "printf 'fake enroll stderr:' >&2\n"
                "printf ' %s' \"$@\" >&2\n"
                "printf '\\n' >&2\n"
                "exit 2\n",
                encoding="utf-8",
            )
            fake_cli.chmod(0o755)
            environment = os.environ.copy()
            environment.update({
                "ANSIBLE_NOCOLOR": "1",
                "ANSIBLE_RETRY_FILES_ENABLED": "0",
            })
            result = subprocess.run(
                [
                    "ansible-playbook", "-vvv", "-i", "localhost,", "-c", "local",
                    str(ROOT / "tests/fixtures/enrollment_rescue.yml"),
                    "-e", f"enrollment_tasks_file={enrollment_tasks_file}",
                    "-e", f"fake_enroll_cli={fake_cli}",
                    "-e", f"fixture_state_dir={directory}",
                    "-e", "elastic_agent_no_log=false",
                ],
                cwd=ROOT,
                env=environment,
                text=True,
                capture_output=True,
                check=False,
            )
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        self.assertEqual(output.count(secret), 0, output)
        self.assertIn("elastic-agent enroll failed", output)
        self.assertIn("journalctl -u elastic-agent", output)
        self.assertNotIn("fake enroll stderr", output)

    def test_enrollment_diagnostics_do_not_interpolate_secret_results(self):
        service_tasks = load_yaml("tasks/service.yml")
        enroll = next(
            task for task in service_tasks
            if task.get("name") == "Service | Enroll in Fleet"
        )
        sensitive_markers = (
            "_ea_enroll", "_ea_enrollment_token", "_ea_state_desired", "_ea_state_raw",
        )
        for task in enroll["rescue"]:
            with self.subTest(task=task["name"]):
                serialized = yaml.safe_dump(task, sort_keys=False)
                if any(marker in serialized for marker in sensitive_markers):
                    self.assertIs(task.get("no_log"), True)
                if "ansible.builtin.fail" in task or "ansible.builtin.debug" in task:
                    module = task.get("ansible.builtin.fail", task.get("ansible.builtin.debug", {}))
                    message = module.get("msg", "")
                    self.assertFalse(any(marker in message for marker in sensitive_markers))

        enrollment_tasks = load_yaml("tasks/enrollment.yml")
        for task in enrollment_tasks:
            if "ansible.builtin.debug" in task or "ansible.builtin.fail" in task:
                module = task.get("ansible.builtin.debug", task.get("ansible.builtin.fail", {}))
                message = module.get("msg", "")
                self.assertFalse(any(marker in message for marker in sensitive_markers))


class Ea09EnrollmentStateSuppressionTest(unittest.TestCase):
    salt = "S" * 32
    fingerprint = "a" * 64
    state_tasks = {
        "tasks/facts.yml": {
            "Facts | Read the recorded enrollment state",
            "Facts | Set Elastic Agent facts",
            "Facts | Decode the recorded enrollment state",
            "Facts | Ignore malformed enrollment state",
            "Facts | Normalize the recorded enrollment state",
            "Facts | Derive version and enrollment facts",
        },
        "tasks/enrollment.yml": {
            "Enrollment | Choose fingerprint salt",
            "Enrollment | Work out the enrollment for this host",
            "Enrollment | Decide what this host needs",
            "Enrollment | Report a re-enrollment that was skipped",
        },
        "tasks/service.yml": {
            "Service | Write enrollment state",
            "Service | Report a failed enrollment state recording",
            "Service | Restore the previous enrollment state",
            "Service | Remove state recorded for a failed enrollment",
            "Service | Report a failed enrollment",
        },
    }

    def test_every_enrollment_state_task_has_unconditional_no_log(self):
        for relative_path, expected_names in self.state_tasks.items():
            tasks = {
                task.get("name"): task
                for task in walk_tasks(load_yaml(relative_path))
            }
            for name in expected_names:
                with self.subTest(file=relative_path, task=name):
                    self.assertIn(name, tasks)
                    self.assertIs(tasks[name].get("no_log"), True)

    def run_state_replay(self, content, enrolled):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            (fixture / "state.json").write_bytes(content)
            (fixture / "fleet.enc").write_text("enrolled", encoding="utf-8")
            environment = os.environ.copy()
            environment.update({
                "ANSIBLE_NOCOLOR": "1",
                "ANSIBLE_RETRY_FILES_ENABLED": "0",
            })
            result = subprocess.run(
                [
                    "ansible-playbook", "-vvv", "-i", "localhost,", "-c", "local",
                    str(ROOT / "tests/fixtures/facts.yml"),
                    "-e", f"fixture_dir={directory}",
                    "-e", f"expected_enrolled={str(enrolled).lower()}",
                    "-e", f"expected_fingerprint={self.fingerprint if enrolled else ''}",
                    # This legacy setting must not re-enable state output.
                    "-e", "elastic_agent_no_log=false",
                ],
                cwd=ROOT,
                env=environment,
                text=True,
                capture_output=True,
                check=False,
                timeout=60,
            )
        return result, base64.b64encode(content).decode("ascii")

    def test_verbose_real_task_replays_never_emit_state_or_salt(self):
        valid = json.dumps({
            "salt": self.salt,
            "fingerprint": self.fingerprint,
        }, sort_keys=True).encode("utf-8")
        malformed = b'{"salt":"' + self.salt.encode("ascii") + b'","fingerprint":'
        for name, content, enrolled in (
            ("valid", valid, True),
            ("malformed", malformed, False),
        ):
            with self.subTest(case=name):
                result, encoded = self.run_state_replay(content, enrolled)
                output = result.stdout + result.stderr
                # Never put a canary into a unittest failure message either.
                safe_output = output.replace(encoded, "<base64-state>")
                safe_output = safe_output.replace(self.salt, "<salt>")
                if enrolled:
                    safe_output = safe_output.replace(self.fingerprint, "<fingerprint>")
                self.assertEqual(result.returncode, 0, safe_output)
                self.assertEqual(output.count(encoded), 0, safe_output)
                self.assertEqual(output.count(self.salt), 0, safe_output)
                if enrolled:
                    self.assertEqual(output.count(self.fingerprint), 0, safe_output)
                for task_name in (
                    "Facts | Read the recorded enrollment state",
                    "Facts | Decode the recorded enrollment state",
                    "Facts | Normalize the recorded enrollment state",
                ):
                    self.assertIn(task_name, output)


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
        self.assertIn("_ea_token_source == 'kibana'", lookup["when"])
        self.assertNotIn("ansible_play_hosts", text)
        self.assertNotIn("_ea_kibana_lookup_host", text)
        policy_lookup = next(
            task for task in lookup["block"]
            if task.get("name") == "Token | Look up the agent policy"
        )
        self.assertIn("elastic_agent_policy_id", policy_lookup["ansible.builtin.uri"]["url"])
        self.assertNotIn("_ea_kibana_policies", text)


class Ea04PaginationTest(unittest.TestCase):
    def test_active_token_on_a_later_server_capped_page(self):
        requested_pages = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path == "/api/fleet/agent_policies/agent-policy":
                    self.send_json(200, {"id": "agent-policy"})
                    return
                if parsed.path != "/api/fleet/enrollment_api_keys":
                    self.send_json(404, {"error": "not found"})
                    return
                page = int(urllib.parse.parse_qs(parsed.query).get("page", ["1"])[0])
                requested_pages.append(page)
                # The server caps the requested 100-item page to 50 items.
                # The only active key is on page three, after 123 total keys.
                start = (page - 1) * 50
                items = [
                    {
                        "policy_id": "agent-policy",
                        "active": index == 110,
                        "api_key": f"token-{index}",
                    }
                    for index in range(start, min(start + 50, 123))
                ]
                self.send_json(200, {
                    "total": 123,
                    "page": page,
                    "perPage": 50,
                    "items": items,
                })

            def send_json(self, status, value):
                body = json.dumps(value).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            environment = os.environ.copy()
            environment.update({
                "ANSIBLE_NOCOLOR": "1",
                "ANSIBLE_RETRY_FILES_ENABLED": "0",
            })
            result = subprocess.run(
                [
                    "ansible-playbook", "-i", "localhost,", "-c", "local",
                    str(ROOT / "tests/fixtures/token.yml"),
                    "-e", f"mock_kibana_url=http://127.0.0.1:{server.server_port}",
                    "-e", "expected_token=token-110",
                ],
                cwd=ROOT,
                env=environment,
                text=True,
                capture_output=True,
                check=False,
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        self.assertEqual(
            result.returncode, 0,
            msg=f"pagination fixture failed:\n{result.stdout}\n{result.stderr}",
        )
        self.assertEqual(requested_pages, [1, 2, 3])

    def test_active_token_on_omitted_page_when_later_pages_honor_request(self):
        requested_pages = []
        requested_page_sizes = []
        mutating_requests = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path == "/api/fleet/agent_policies/agent-policy":
                    self.send_json(200, {"id": "agent-policy"})
                    return
                if parsed.path != "/api/fleet/enrollment_api_keys":
                    self.send_json(404, {"error": "not found"})
                    return
                query = urllib.parse.parse_qs(parsed.query)
                page = int(query.get("page", ["1"])[0])
                requested_page_size = int(query.get("perPage", ["100"])[0])
                requested_pages.append(page)
                requested_page_sizes.append(requested_page_size)
                # The first response is capped to 50 items. Later responses
                # honor the perPage value in each request instead of applying
                # that cap, which exposes the old hard-coded 100-item requests.
                response_page_size = 50 if page == 1 else requested_page_size
                start = (page - 1) * response_page_size
                items = [
                    {
                        # An active token for another policy must not be reused.
                        "policy_id": "other-policy" if index == 10 else "agent-policy",
                        "active": index in (10, 60),
                        "api_key": f"token-{index}",
                    }
                    for index in range(start, min(start + response_page_size, 123))
                ]
                self.send_json(200, {
                    "total": 123,
                    "page": page,
                    "perPage": response_page_size,
                    "items": items,
                })

            def do_POST(self):
                mutating_requests.append(self.path)
                self.send_json(500, {"error": "token creation is not allowed"})

            def send_json(self, status, value):
                body = json.dumps(value).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            environment = os.environ.copy()
            environment.update({
                "ANSIBLE_NOCOLOR": "1",
                "ANSIBLE_RETRY_FILES_ENABLED": "0",
            })
            # A second identical run must reuse the token without creating one.
            results = []
            for _ in range(2):
                results.append(subprocess.run(
                    [
                        "ansible-playbook", "-i", "localhost,", "-c", "local",
                        str(ROOT / "tests/fixtures/token.yml"),
                        "-e", f"mock_kibana_url=http://127.0.0.1:{server.server_port}",
                        "-e", "expected_token=token-60",
                    ],
                    cwd=ROOT,
                    env=environment,
                    text=True,
                    capture_output=True,
                    check=False,
                ))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        for result in results:
            self.assertEqual(
                result.returncode, 0,
                msg=f"pagination fixture failed:\n{result.stdout}\n{result.stderr}",
            )
            self.assertIn("changed=0", result.stdout)
        self.assertEqual(requested_pages, [1, 2, 3] * 2)
        self.assertEqual(requested_page_sizes, [100, 50, 50] * 2)
        self.assertEqual(mutating_requests, [])


class Ea05CheckModeTest(unittest.TestCase):
    def test_check_mode_makes_no_kibana_request_and_resolves_a_placeholder(self):
        requests = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                body = b'{"error": "check mode must not call this fixture"}'
                self.send_response(500)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            environment = os.environ.copy()
            environment.update({
                "ANSIBLE_NOCOLOR": "1",
                "ANSIBLE_RETRY_FILES_ENABLED": "0",
            })
            result = subprocess.run(
                [
                    "ansible-playbook", "--check", "-i", "localhost,", "-c", "local",
                    str(ROOT / "tests/fixtures/token.yml"),
                    "-e", f"mock_kibana_url=http://127.0.0.1:{server.server_port}",
                    "-e", "expected_token=check-mode-placeholder",
                ],
                cwd=ROOT,
                env=environment,
                text=True,
                capture_output=True,
                check=False,
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        self.assertEqual(
            result.returncode, 0,
            msg=f"check-mode fixture failed:\n{result.stdout}\n{result.stderr}",
        )
        self.assertEqual(requests, [])

    def test_fleet_probe_is_guarded_in_check_mode(self):
        tasks = load_yaml("tasks/fleet_check.yml")
        request = next(task for task in tasks if "ansible.builtin.uri" in task)
        self.assertIn("not ansible_check_mode", request["when"])


class Ea06EnrollmentRecoveryTest(unittest.TestCase):
    def test_state_is_recorded_before_enroll_with_separate_recovery(self):
        tasks = load_yaml("tasks/service.yml")
        record = next(
            task for task in tasks
            if task.get("name") == "Service | Record enrollment state before enrolling"
        )
        enroll = next(
            task for task in tasks
            if task.get("name") == "Service | Enroll in Fleet"
        )
        self.assertLess(tasks.index(record), tasks.index(enroll))
        self.assertIn("ansible.builtin.copy", record["block"][0])
        self.assertIn("rescue", record)
        self.assertIn(
            "before enrollment", record["rescue"][0]["ansible.builtin.fail"]["msg"]
        )
        self.assertTrue(any("ansible.builtin.command" in task for task in enroll["block"]))
        self.assertFalse(any("ansible.builtin.copy" in task for task in enroll["block"]))
        rescue_names = [task.get("name") for task in enroll["rescue"]]
        self.assertIn("Service | Restore the previous enrollment state", rescue_names)
        self.assertIn("Service | Report a failed enrollment", rescue_names)


class Ea07CertificateChangeGateTest(unittest.TestCase):
    def test_enrolled_agents_do_not_install_certificates_when_reenroll_is_disabled(self):
        tasks = load_yaml("tasks/certificates.yml")
        guard = "not (_ea_is_enrolled | bool) or (elastic_agent_reenroll_on_change | bool)"
        for task in tasks:
            with self.subTest(task=task["name"]):
                conditions = task.get("when", [])
                if not isinstance(conditions, list):
                    conditions = [conditions]
                self.assertIn(guard, conditions)


class Ea08ReadyStateTest(unittest.TestCase):
    def test_preflight_rejects_states_wait_cannot_accept(self):
        variables = load_yaml("vars/main.yml")
        allowed = variables["_ea_ready_state_names"]
        self.assertEqual(allowed, ["HEALTHY", "DEGRADED"])
        for state in ("STARTING", "CONFIGURING", "FAILED", "STOPPING", "STOPPED", "UPGRADING", "ROLLBACK"):
            self.assertNotIn(state, allowed)

        preflight = load_yaml("tasks/preflight.yml")
        enrollment = next(
            task for task in preflight
            if task.get("name") == "Preflight | Verify enrollment settings"
        )
        self.assertIn(
            "elastic_agent_ready_states | difference(_ea_ready_state_names) | length == 0",
            enrollment["ansible.builtin.assert"]["that"],
        )
        wait_text = (ROOT / "tasks/wait_ready.yml").read_text(encoding="utf-8")
        self.assertIn("_ea_fleet_state == 'HEALTHY'", wait_text)
        self.assertIn("_ea_agent_state in elastic_agent_ready_states", wait_text)


class EaFipsConditionalTest(unittest.TestCase):
    def run_fips_replay(self, key_fixture):
        environment = os.environ.copy()
        environment.update({
            "ANSIBLE_NOCOLOR": "1",
            "ANSIBLE_RETRY_FILES_ENABLED": "0",
        })
        key_path = ROOT / "tests" / "fixtures" / key_fixture
        return subprocess.run(
            [
                "ansible-playbook", "-i", "localhost,", "-c", "local",
                str(ROOT / "tests/fixtures/fips_preflight.yml"),
                "-e", f"fips_key_file={key_path}",
            ],
            cwd=ROOT,
            env=environment,
            text=True,
            capture_output=True,
            check=False,
            timeout=60,
        )

    def test_static_import_replay_preserves_fips_key_detection(self):
        preflight = load_yaml("tasks/preflight.yml")
        fips_task = next(
            task for task in preflight
            if task.get("name") == "Preflight | Verify the private key can be read in FIPS mode"
        )
        conditions = fips_task["ansible.builtin.assert"]["that"]
        self.assertTrue(conditions)
        for condition in conditions:
            self.assertIsInstance(condition, str)

        fixture_text = (ROOT / "tests/fixtures/fips_preflight.yml").read_text(encoding="utf-8")
        self.assertIn(
            "ansible.builtin.import_tasks: ../../tasks/preflight.yml", fixture_text
        )

        encrypted = self.run_fips_replay("fips_encrypted_key.pem")
        encrypted_output = encrypted.stdout + encrypted.stderr
        self.assertNotEqual(encrypted.returncode, 0, encrypted_output)
        self.assertIn("traditional encrypted PEM", encrypted_output)
        self.assertNotIn("Conditional expressions must be strings", encrypted_output)

        unencrypted = self.run_fips_replay("fips_unencrypted_key.pem")
        unencrypted_output = unencrypted.stdout + unencrypted.stderr
        self.assertEqual(unencrypted.returncode, 0, unencrypted_output)
        self.assertNotIn("Conditional expressions must be strings", unencrypted_output)


class X03FleetDependencyTest(unittest.TestCase):
    pin = "0b1cf5be96821caa55c9f86cdcfb1a8f9826ff90"
    corrected = "60bcf81cda4a6a8b8239c85198f5890fb6d82fda"
    source = "https://github.com/jmaughmer/ansible-role-elastic-fleet.git"
    bundle = ROOT / "tests/fixtures/fleet_replay.bundle"

    @classmethod
    def setUpClass(cls):
        cls._temporary = tempfile.TemporaryDirectory()
        cls.work = Path(cls._temporary.name)
        cls.fleet_root = cls.work / "fleet-local"
        try:
            cls.clone_fleet_fixture()
            cls.generate_dependency()
        except Exception:
            cls._temporary.cleanup()
            raise

    @classmethod
    def tearDownClass(cls):
        cls._temporary.cleanup()

    @classmethod
    def run_command(cls, command, timeout=120):
        return subprocess.run(
            command, capture_output=True, text=True, check=False, timeout=timeout
        )

    @classmethod
    def require_success(cls, result, description):
        if result.returncode != 0:
            raise RuntimeError(
                f"{description} failed (rc={result.returncode}):\n"
                f"{result.stdout}\n{result.stderr}"
            )

    @classmethod
    def clone_fleet_fixture(cls):
        # The tracked bundle contains the exact published commits and their
        # history.  Clone it locally; never require a sibling checkout, network,
        # generated role, or environment variable in a clean archive.
        if not cls.bundle.is_file():
            raise RuntimeError(f"Tracked Fleet Git bundle is missing: {cls.bundle}")
        clone = cls.run_command(
            [
                "git", "clone", "--quiet", "--no-checkout", "--no-hardlinks",
                str(cls.bundle), str(cls.fleet_root),
            ]
        )
        cls.require_success(clone, "Cloning the tracked Fleet Git bundle")
        for revision in (cls.pin, cls.corrected):
            present = cls.run_command(
                [
                    "git", "-C", str(cls.fleet_root), "cat-file", "-e",
                    f"{revision}^{{commit}}",
                ]
            )
            cls.require_success(present, f"Reading tracked Fleet revision {revision}")

    @classmethod
    def generate_dependency(cls):
        # Derive the Galaxy requirement from the real agent requirements, but
        # point its source at the temporary clone so generation is offline-safe.
        requirements = yaml.safe_load((ROOT / "requirements.yml").read_text(encoding="utf-8"))
        fleet = next(role for role in requirements["roles"] if role["name"] == "elastic_fleet")
        requirement = dict(fleet)
        requirement["src"] = str(cls.fleet_root)
        requirement_file = cls.work / "galaxy-requirements.yml"
        requirement_file.write_text(
            yaml.safe_dump({"roles": [requirement]}, sort_keys=False), encoding="utf-8"
        )
        cls.generated_roles = cls.work / ".ansible/roles"
        result = cls.run_command(
            [
                "ansible-galaxy", "role", "install", "-r", str(requirement_file),
                "-p", str(cls.generated_roles), "--force", "--no-deps",
            ]
        )
        cls.require_success(result, "Generating the Fleet dependency with Ansible Galaxy")
        cls.generated = cls.generated_roles / "elastic_fleet"
        if not (cls.generated / "meta/.galaxy_install_info").is_file():
            raise RuntimeError("Ansible Galaxy did not generate installation metadata")

    def pinned_file(self, relative_path):
        result = subprocess.run(
            ["git", "-C", str(self.fleet_root), "show", f"{self.pin}:{relative_path}"],
            capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8"))
        return result.stdout

    def test_pin_is_on_the_published_remote_branch(self):
        # This is a mandatory published-remote control, not a fallback for the
        # tracked bundle.  A network or clone failure must fail the test.
        remote = self.run_command(
            ["git", "ls-remote", self.source, "refs/heads/main"], timeout=30
        )
        self.assertEqual(remote.returncode, 0, remote.stdout + remote.stderr)
        lines = remote.stdout.strip().splitlines()
        self.assertEqual(len(lines), 1, remote.stdout + remote.stderr)
        published_branch, ref = lines[0].split()
        self.assertEqual(ref, "refs/heads/main")
        self.assertRegex(published_branch, r"^[0-9a-f]{40}$")

        requirements = load_yaml("requirements.yml")
        fleet = next(role for role in requirements["roles"] if role["name"] == "elastic_fleet")
        self.assertEqual(fleet["version"], self.pin)

        with tempfile.TemporaryDirectory() as directory:
            fleet_root = Path(directory) / "fleet-remote"
            clone = self.run_command(
                [
                    "git", "clone", "--quiet", "--no-checkout", "--no-hardlinks",
                    self.source, str(fleet_root),
                ]
            )
            self.assertEqual(clone.returncode, 0, clone.stdout + clone.stderr)
            branch = self.run_command(
                ["git", "-C", str(fleet_root), "rev-parse", "origin/main"]
            )
            self.assertEqual(branch.returncode, 0, branch.stdout + branch.stderr)
            self.assertEqual(branch.stdout.strip(), published_branch)

            present = self.run_command(
                [
                    "git", "-C", str(fleet_root), "cat-file", "-e",
                    f"{fleet['version']}^{{commit}}",
                ]
            )
            if present.returncode != 0:
                fetch = self.run_command(
                    ["git", "-C", str(fleet_root), "fetch", "--quiet", "origin", fleet["version"]]
                )
                self.assertEqual(fetch.returncode, 0, fetch.stdout + fetch.stderr)
            result = self.run_command(
                [
                    "git", "-C", str(fleet_root), "merge-base", "--is-ancestor",
                    fleet["version"], published_branch,
                ]
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_pin_is_on_the_tracked_published_history(self):
        result = self.run_command(
            [
                "git", "-C", str(self.fleet_root), "merge-base", "--is-ancestor",
                self.pin, self.corrected,
            ]
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_tracked_bundle_manifest_records_the_exact_revisions(self):
        manifest = load_yaml("tests/fixtures/fleet_bundle.yml")
        self.assertEqual(manifest["role"], "elastic_fleet")
        self.assertEqual(manifest["src"], self.source)
        self.assertEqual(manifest["bundle"], self.bundle.name)
        self.assertEqual(manifest["pinned"], self.pin)
        self.assertEqual(manifest["corrected"], self.corrected)

    def test_all_fleet_requirements_use_the_immutable_pin(self):
        for relative_path in (
            "requirements.yml",
            "examples/requirements.yml",
            "molecule/default/requirements.yml",
        ):
            with self.subTest(requirements=relative_path):
                roles = load_yaml(relative_path)["roles"]
                fleet = next(role for role in roles if role["name"] == "elastic_fleet")
                self.assertEqual(fleet["src"], self.source)
                self.assertEqual(fleet["version"], self.pin)
                self.assertRegex(fleet["version"], r"^[0-9a-f]{40}$")
        self.assertIn(self.pin, (ROOT / "README.md").read_text(encoding="utf-8"))

    def test_agent_and_fleet_server_select_different_flavors(self):
        role_defaults = load_yaml("defaults/main.yml")
        self.assertEqual(role_defaults["elastic_agent_fleet_role"], "elastic_fleet")
        package_tasks = load_yaml("tasks/package.yml")
        configure = next(
            task for task in package_tasks
            if task.get("name") == "Package | Configure the package repository"
        )
        include_role = configure["ansible.builtin.include_role"]
        self.assertEqual(include_role["name"], "{{ elastic_agent_fleet_role }}")
        self.assertEqual(
            configure["vars"]["elastic_fleet_package_flavor"], "basic"
        )

        fleet_defaults = yaml.safe_load(self.pinned_file("defaults/main.yml"))
        self.assertEqual(fleet_defaults["elastic_fleet_package_flavor"], "servers")

    def assert_generated_role(self, generated):
        for relative_path in ("tasks/install.yml", "defaults/main.yml"):
            self.assertEqual(
                (generated / relative_path).read_bytes(), self.pinned_file(relative_path)
            )
        metadata_path = generated / "meta/.galaxy_install_info"
        self.assertTrue(metadata_path.is_file(), metadata_path)
        metadata = yaml.safe_load(metadata_path.read_text(encoding="utf-8"))
        self.assertEqual(metadata["version"], self.pin)
        install = (generated / "tasks/install.yml").read_text(encoding="utf-8")
        self.assertNotIn("ELASTIC_AGENT_FLAVOR: servers", install)
        install_tasks = yaml.safe_load(install)
        package_tasks = [
            task for task in install_tasks
            if "ansible.builtin.dnf" in task or "ansible.builtin.apt" in task
        ]
        self.assertEqual(len(package_tasks), 2)
        for task in package_tasks:
            with self.subTest(generated=generated, task=task["name"]):
                self.assertEqual(
                    task["environment"]["ELASTIC_AGENT_FLAVOR"],
                    "{{ elastic_fleet_package_flavor }}",
                )

    def test_generated_dependency_matches_the_pinned_source(self):
        # This temporary Galaxy installation is mandatory, so a clean clone
        # verifies generated metadata instead of skipping an absent .ansible dir.
        self.assert_generated_role(self.generated)
        # If this checkout already has an installed dependency, verify that
        # real generated copy too; it is never a substitute for the clean-clone
        # installation above.
        checkout_generated = ROOT / ".ansible/roles/elastic_fleet"
        if checkout_generated.exists():
            self.assert_generated_role(checkout_generated)


class X01MoleculeSafetyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenario = load_yaml("molecule/default/molecule.yml")

    def test_vmids_fail_closed_and_automatic_destroy_is_removed(self):
        self.assertNotIn("destroy", self.scenario["scenario"]["test_sequence"])
        for index, platform in enumerate(self.scenario["platforms"]):
            expected = (
                "${LAB_VMID_%d:?LAB_VMID_%d is required; use mlab on the control CT}"
                % (index, index)
            )
            with self.subTest(platform=platform["name"]):
                self.assertEqual(platform["newid"], expected)
                unset = subprocess.run(
                    ["bash", "-c", f"unset LAB_VMID_{index}; printf '%s\\n' \"{expected}\""],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(unset.returncode, 0)
                environment = os.environ.copy()
                environment[f"LAB_VMID_{index}"] = str(9400 + index)
                supplied = subprocess.run(
                    ["bash", "-c", f"printf '%s\\n' \"{expected}\""],
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(supplied.returncode, 0, supplied.stderr)
                self.assertEqual(supplied.stdout.strip(), str(9400 + index))

    def test_only_the_mlab_runbook_is_documented(self):
        molecule = (ROOT / "molecule/default/molecule.yml").read_text(encoding="utf-8")
        for old_id in ("9280", "9281", "9282", "9283", "9284"):
            self.assertNotIn(old_id, molecule)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("Direct `molecule test` invocation is prohibited", readme)
        self.assertIn("/root/labnet/mlab test -s default", readme)
        command_lines = [
            line.strip() for line in readme.splitlines()
            if line.strip().startswith(("molecule ", "LAB_TEMPLATE="))
        ]
        self.assertFalse(any(line.startswith("molecule ") for line in command_lines))
        self.assertFalse(any(" molecule test" in line for line in command_lines))


class X07KibanaFailoverExampleTest(unittest.TestCase):
    def test_agent_example_uses_the_kibana_vip(self):
        group_vars = (ROOT / "examples/inventory/group_vars/elastic_agent/main.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn('elastic_agent_kibana_url: "https://kibana.example.com:5601"', group_vars)
        self.assertNotIn('elastic_agent_kibana_url: "https://kb-1.example.com:5601"', group_vars)
        inventory = (ROOT / "examples/inventory/hosts.yml").read_text(encoding="utf-8")
        self.assertIn("Kibana Keepalived VIP", inventory)


if __name__ == "__main__":
    unittest.main()
