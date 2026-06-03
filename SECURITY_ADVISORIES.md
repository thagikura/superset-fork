<!--
Licensed to the Apache Software Foundation (ASF) under one
or more contributor license agreements.  See the NOTICE file
distributed with this work for additional information
regarding copyright ownership.  The ASF licenses this file
to you under the Apache License, Version 2.0 (the
"License"); you may not use this file except in compliance
with the License.  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an
"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
KIND, either express or implied.  See the License for the
specific language governing permissions and limitations
under the License.
-->

# Third-Party Dependency Security Advisories

This document tracks known vulnerabilities in third-party dependencies that
**do not yet have a released fix**, along with a risk assessment specific to
how Superset uses the affected library.

---

## CVE-2026-44405 / GHSA-paramiko-2026 — paramiko SHA-1 in RSA key operations

| Field | Value |
|---|---|
| **CVE** | [CVE-2026-44405](https://nvd.nist.gov/vuln/detail/CVE-2026-44405) |
| **GHSA** | [GHSA-paramiko-2026](https://github.com/advisories/GHSA-paramiko-2026) |
| **Severity** | LOW (CVSS 3.1 Base Score: 3.4) |
| **CWE** | CWE-327 — Use of a Broken or Risky Cryptographic Algorithm |
| **Affected versions** | paramiko ≤ 4.0.0 |
| **Installed version** | paramiko 3.5.1 (pinned in `pyproject.toml` as `>=3.4.0`) |
| **Fix available** | No released version with a fix; commit [a448945](https://github.com/paramiko/paramiko/commit/a4489456b6f65281e172380cc4826cee5e851dbb) exists on main |
| **Vector** | `CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:C/C:N/I:L/A:N` |

### Description

In paramiko through 4.0.0, `rsakey.py` allows the SHA-1 algorithm for RSA key
operations. SHA-1 is considered cryptographically weak and is susceptible to
collision attacks, though practical exploitation in the context of SSH key
authentication remains difficult.

### Exposure Analysis

paramiko enters Superset through two paths:

1. **Direct import** — `superset/extensions/ssh.py`

   ```python
   from paramiko import RSAKey
   ...
   private_key = RSAKey.from_private_key(
       private_key_file, ssh_tunnel.private_key_password
   )
   ```

   `RSAKey.from_private_key()` is the only direct call into paramiko. It is
   invoked inside `SSHManager.create_tunnel()` when a database connection is
   configured with SSH tunnel **private-key authentication**.

2. **Transitive dependency** — `sshtunnel==0.4.0` depends on paramiko and
   uses it internally for all SSH transport operations. `sshtunnel` is used
   in:
   - `superset/extensions/ssh.py` — `sshtunnel.open_tunnel()`
   - `superset/models/core.py` — `Database.get_sqla_engine()` context manager

#### Files and functions that use the vulnerable API

| File | Function / Usage |
|---|---|
| `superset/extensions/ssh.py:24` | `from paramiko import RSAKey` |
| `superset/extensions/ssh.py:75` | `RSAKey.from_private_key()` — parses PEM private key |
| `superset/extensions/ssh.py:80` | `sshtunnel.open_tunnel()` — opens SSH tunnel (paramiko transport internally) |
| `superset/models/core.py:456-460` | `ssh_manager_factory.instance.create_tunnel()` — triggers tunnel creation |
| `superset/databases/ssh_tunnel/models.py` | `SSHTunnel` model — stores tunnel credentials |
| `superset/commands/database/test_connection.py` | Tests database connections through SSH tunnels |

#### Reachability in production

The vulnerable code path is reachable **only when all of the following are true**:

1. An operator has configured at least one database connection with an SSH tunnel
2. The SSH tunnel uses **private-key authentication** (not password-only)
3. The RSA private key triggers SHA-1 based signature operations in paramiko

For password-only SSH tunnels, the `RSAKey.from_private_key()` call is never
reached, but `sshtunnel` still uses paramiko internally for the SSH transport
layer, which may negotiate SHA-1 based algorithms depending on server
configuration.

### Risk Level for This Codebase: LOW

- **Attack vector is Adjacent Network** with **High complexity** — an attacker
  must be on the same network segment as the Superset-to-database SSH tunnel
  and perform an active man-in-the-middle attack.
- **No confidentiality impact** — the vulnerability affects only integrity
  (low), allowing potential signature forgery under very constrained conditions.
- **Feature is opt-in** — SSH tunneling is not enabled by default. It requires
  explicit operator configuration per database connection.
- **Some database engines disable SSH tunneling entirely** — BigQuery, Athena,
  YDB, Datastore, and SQLite all set `disable_ssh_tunneling = True`.
- **CVSS 3.1 score is 3.4 (LOW)**.

### Recommended Workarounds

Since no patched release of paramiko is available, consider the following
mitigations:

1. **Use Ed25519 or ECDSA keys instead of RSA** — These key types are not
   affected by the SHA-1 weakness in `rsakey.py`. Operators can regenerate
   SSH tunnel keys using:
   ```bash
   ssh-keygen -t ed25519 -f superset_tunnel_key
   ```

2. **Prefer password authentication for SSH tunnels** — This avoids the
   `RSAKey.from_private_key()` code path entirely, though paramiko is still
   used by sshtunnel for transport.

3. **Restrict SSH server algorithms** — Configure the SSH server (that
   Superset tunnels through) to disallow SHA-1 based algorithms:
   ```
   # In sshd_config on the tunnel server
   HostKeyAlgorithms ssh-ed25519,rsa-sha2-256,rsa-sha2-512
   PubkeyAcceptedAlgorithms ssh-ed25519,rsa-sha2-256,rsa-sha2-512
   ```

4. **Network-level controls** — Ensure the network path between Superset and
   the SSH tunnel endpoint is trusted (e.g., VPN, private subnet, mTLS
   overlay) to reduce the Adjacent Network attack vector.

5. **Use direct database connections** — Where feasible, connect to databases
   directly (without SSH tunneling) using TLS-encrypted connections, removing
   paramiko from the active code path.

### Can the Dependency Be Removed or Replaced?

**Removal is not straightforward.** paramiko is a core dependency for two reasons:

- It is a **direct dependency** (`pyproject.toml`: `paramiko>=3.4.0`) used for
  RSA key parsing in SSH tunnel setup.
- It is a **transitive dependency** via `sshtunnel==0.4.0`, which has no
  alternative SSH library backend.

**Potential alternatives:**

| Alternative | Feasibility | Notes |
|---|---|---|
| `asyncssh` | Medium | Async SSH library; would require significant refactoring of the synchronous `SSHManager` |
| `fabric` / `invoke` | Low | Higher-level tools, not drop-in replacements for tunnel forwarding |
| `ssh2-python` (libssh2) | Medium | C-based bindings; different API surface, would need custom tunnel implementation |
| Pin to paramiko commit `a448945` | Low | Installing from git commits is fragile for production dependencies |

**Recommendation:** Monitor the paramiko project for a release containing
commit `a448945`. Once available, update the version pin in `pyproject.toml`.
In the interim, use the Ed25519/ECDSA key workaround and SSH server algorithm
restrictions described above.

### Tracking

- [ ] paramiko releases a version with the fix (post-4.0.0)
- [ ] Update `pyproject.toml` version pin when fix is released
- [ ] Update `requirements/base.txt` and `requirements/development.txt`
- [ ] Remove this advisory entry once the fix is applied
