# Changelog

## Unreleased

### Upgrade notes (action needed)

- **Elastic Agents install the `basic` package flavor.** `tasks/package.yml` passes
  `elastic_fleet_package_flavor: basic` to ansible-role-elastic-fleet's install tasks, so agents
  no longer get the heavier `servers` flavor (Fleet Server components) by default; Fleet Server
  hosts keep `servers` through the Fleet role's own `elastic_fleet_package_flavor`. The package
  records the flavor at first install in `/var/lib/elastic-agent/.flavor`; whether an upgraded
  host switches flavor is untested — confirm on one upgraded host, and reinstall the package if
  a flavor switch is actually required.
- **The Kibana CA precedence changed.** An explicit `elastic_agent_kibana_ca_certificate_path` (or inline `…_certificate`) now wins over the Fleet CA fallback, so Kibana and Fleet Server CAs can differ.

### Added

- `--check` completes end to end: certificate verification, token lookups, Fleet liveness checks and the agent-wait loop are skipped in check mode, and the README lists exactly what `--check` previews versus skips.
- Enrollment-token lookup from Kibana runs on a Kibana host itself instead of `run_once` with `delegate_to`, so Kibana URL, credentials and the CA path evaluate in that host's own context. Tokens are read back via `hostvars`.
- The FIPS private-key check reads the key file on disk when `key.path` is used, so an encrypted key is rejected before the agent starts failing, instead of only checking inline `key.content`.
- An unused `kibana-ca.crt` is removed when Kibana CA management turns off.
- Tag coverage: `elastic_agent_enroll` includes the enrollment step and `elastic_agent_service` includes the Fleet liveness check.

### Fixed

- Token and policy assertions fail with readable messages: `no_log` was dropped from the four `ansible.builtin.assert` tasks that never handled secret values, so their `fail_msg` is no longer masked by `Output intercepted`.
- The Kibana-CA assertion no longer demands a CA file for plain-HTTP Kibana URLs, matching the README (system trust store over HTTPS, no CA needed over HTTP).
- Dead facts removed (`Facts | Query Elastic Agent service state`, `_ea_is_running`), and the FIPS slurp keeps `no_log`.
- Molecule bring-up: `prepare.yml` keeps a working resolver and picks the DHCP DNS in the default route's subnet (the old rule wrote the retired `.1` gateway on the lab's VLAN 10), and package priming falls back to `apt-get` on Debian-family guests.
- `molecule/default/verify.yml` asserts the enrolled agent reports the `basic` flavor.
- README clarifies that only EL 9/10 rebuilds are supported additions, and the "Not covered by the scenario" list names the untested role paths.
