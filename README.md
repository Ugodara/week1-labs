# Container Vulnerability Triage — Postgres & Redis

**Scan tool:** Trivy
**Scope:** `postgres:15` (Debian 13.6), `redis:7.0` (Debian 12.7), and the bundled `usr/local/bin/gosu` binary in each image
**Prepared by:** DevSecOps
**Last updated:** _fill in date_

---

## Purpose

This document triages raw Trivy scan output into an actionable, time-boxed patch plan. Each container has hundreds of findings; most are low-exploitability noise (local privilege escalation via `mount(8)`, PAM edge cases, etc.) that don't reflect real risk for how these containers actually run. This README isolates the handful of CVEs that are both **severe** and **reachable**, and gives a concrete 2-hour remediation plan for each image.

---

## Summary of Findings

| Image | Total Vulns | Critical | High | Medium | Low | Unknown |
|---|---|---|---|---|---|---|
| `postgres:15` (debian 13.6) | 299 | 17 | 38 | 86 | 127 | 31 |
| `usr/local/bin/gosu` (Postgres image) | 39 | 1 | 14 | 21 | 2 | 1 |
| `redis:7.0` (debian 12.7) | 265 | 8 | 38 | 107 | 103 | 9 |
| `usr/local/bin/gosu` (Redis image) | 104 | 4 | 45 | 50 | 4 | 1 |

Additionally, a **HIGH severity secret** (an exposed asymmetric private key) was detected at `/etc/ssl/private/ssl-cert-snakeoil.key` in the Postgres image.

---

## Triage Methodology

CVEs were ranked using three factors, in order:

1. **Fix availability** — Is there a patched version to upgrade to right now, or is this "monitor and mitigate"?
2. **Reachability** — Is the vulnerable code path actually exercised by how this container runs (e.g., is TLS enabled, is XML parsing exposed, does the process run privileged mount operations)?
3. **Severity** — CVSS/vendor severity rating, used as a tiebreaker once fixability and reachability are established.

Findings that are CRITICAL/HIGH but require local access, privileged mount operations, or an unused code path (e.g., `util-linux`/`libblkid` privilege-escalation bugs, PAM edge cases) were deprioritized regardless of severity label, since they don't reflect the actual attack surface of these containers.

---

## Postgres (`postgres:15`) — Top 3 Priorities (2-hour window)

| Rank | CVE | Component | Severity | Fix Available | Justification |
|---|---|---|---|---|---|
| 1 | **CVE-2025-68121** | Go stdlib `crypto/tls` (in `gosu`) | Critical | Yes — Go 1.24.13 / 1.25.7 / 1.26.0-rc.3 | Cert validation bypass during TLS session resumption. Fixable now; `gosu` runs at container entrypoint/privilege-drop, so a broken trust chain here has outsized blast radius. |
| 2 | **CVE-2026-6653** | `libxml2` | Critical | No (monitor) | DoS via crafted XML. Postgres links libxml2 for `xml`/`xpath()` functions — directly reachable if the app feeds untrusted XML into Postgres. Mitigate via input validation until a Debian build lands. |
| 3 | **CVE-2026-13221** | Perl (`perl`, `perl-base`, `libperl5.40`, etc.) | Critical | No (monitor) | Silently incorrect regex matching — a correctness bug, not just a crash. Lower direct exposure unless PL/Perl is in use, but CRITICAL and touches multiple packages. |

### Additional urgent item (not a CVE)
**Exposed private key** at `/etc/ssl/private/ssl-cert-snakeoil.key` — Debian's auto-generated self-signed cert. Action: confirm nothing in production trusts/serves this cert. If unused, it's noise. If in active use, rotate immediately — this is a bigger risk than any CVE above.

### Deprioritized (despite HIGH rating)
- `util-linux` / `libblkid` / `libmount` / `bsdutils` family (CVE-2026-53615, -53612, -53613, -53614, -13595, -27456, -3184) — local privilege escalation via `mount(8)`/loop devices. Not relevant unless the container performs privileged mount operations.
- `ncurses` / `gnupg` / `krb5` HIGH findings — no interactive terminal, GPG, or Kerberos use in this container's runtime path.

---

## Redis (`redis:7.0`) — Top 3 Priorities (2-hour window)

| Rank | CVE | Component | Severity | Fix Available | Justification |
|---|---|---|---|---|---|
| 1 | **CVE-2026-31789** | `libssl3` (OpenSSL) | Critical | Yes — 3.0.19-1~deb12u2 | Heap buffer overflow via oversized X.509 cert. Directly reachable if Redis TLS (`tls-port`) is enabled. Simple `apt-get upgrade` + rebuild — highest value-per-minute fix available. |
| 2 | **CVE-2025-68121** | Go stdlib `crypto/tls` (in `gosu`) | Critical | Yes — Go 1.24.13 / 1.25.7 / 1.26.0-rc.3 | Same TLS session-resumption cert bypass as the Postgres image. Rebuilding `gosu` closes this finding across both images if base tooling is standardized. |
| 3 | **CVE-2026-33845** | `libgnutls30` (GnuTLS) | Critical | Yes — 3.7.9-2+deb12u7 | DoS via DTLS zero-length fragment. Free, fast fix; lower real-world exposure than #1/#2 since Redis doesn't use DTLS directly (library present via transitive dependency), but still worth clearing while patching. |

### Accepted risk (documented, not patched)
**CVE-2023-45853** (`zlib`, CRITICAL) — Debian has marked this `will_not_fix`. The vulnerable API (`zipOpenNewFileInZip4_6`) is a write-side minizip function not exercised by Redis's runtime decompression path. No fix will ship; log as accepted risk rather than tracking as open.

### Deprioritized (despite HIGH/CRITICAL rating)
- `util-linux` / `libblkid` / `bsdutils` / `mount` family — same local-privesc-via-mount reasoning as Postgres; several explicitly `will_not_fix` by Debian.
- **101 of 104 Go stdlib CVEs in `gosu`** — mostly `net/http`, `html/template`, and `crypto/x509` issues from Go 1.17–1.23 relevant to running an HTTP/web server. `gosu` only execs and drops privileges; it doesn't serve HTTP or parse HTML. The single Go version bump for CVE-2025-68121 (Rank #2) resolves nearly all of these as a side effect.
- PAM, systemd, ncurses, coreutils HIGH findings — no PAM auth, systemd, or interactive terminal use inside this container.

---

## Recommended Actions (Next 2 Hours)

1. **Rebuild `gosu`** in both images against a patched Go toolchain (1.24.13 / 1.25.7 / 1.26.0-rc.3 or later) — resolves CVE-2025-68121 in both containers plus dozens of secondary Go stdlib findings in Redis.
2. **Redis image:** `apt-get update && apt-get upgrade libssl3 libgnutls30` and rebuild — resolves CVE-2026-31789 and CVE-2026-33845.
3. **Postgres image:** confirm whether XML functions (`xml_parse`, `xpath()`) and PL/Perl are in active use.
   - If yes: add input validation/size limits at the app layer for XML input as an interim mitigation for CVE-2026-6653; monitor the Debian security tracker for both CVE-2026-6653 and CVE-2026-13221.
   - If no: lower urgency, but keep tracked for the next scheduled base-image rebuild.
4. **Postgres image:** verify the snakeoil private key at `/etc/ssl/private/ssl-cert-snakeoil.key` is not in active use. Rotate immediately if it is.
5. Log CVE-2023-45853 (zlib, Redis) as accepted risk per Debian's `will_not_fix` status.

---

## Notes

- Fixed versions and "no fix available" status reflect the Trivy scan snapshot at time of writing; re-verify against the Debian security tracker before closing tickets, as fixes for the monitor-only items may land at any time.
- This triage assumes standard deployment patterns (no privileged mount operations, TLS termination via system OpenSSL/GnuTLS where applicable). Re-evaluate reachability if your deployment topology differs (e.g., privileged containers, custom entrypoints, PL/Perl or XML-heavy workloads).