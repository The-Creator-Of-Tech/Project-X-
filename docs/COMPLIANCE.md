# Project X — privacy, lawful use and release boundaries

**Independent compliance review (26 December 2026).** This is an implementation
assessment of the local Project X source, not legal advice, certification, or
permission to process any particular person's data. Validate the current build
and applicable law with the data owner and qualified counsel before customer
or regulated use.

## 1. Permitted deployment

Project X is a defensive, local single-operator investigation desk for **existing
authorized logs and captures**. Use fictional data for training. Import real
evidence only when the organization has authorized the operator, collection,
purpose, time/site scope, permitted source data, retention and intended recipients.
A site label is an organizational filter, not a security tenant or a statement
that the operator owns a network. Do not import other people's traffic,
credentials, private messages, or unrelated records without a legitimate approved
need. Do not use the tool to make automatic allegations, take containment actions,
or claim a network is clean. No active scans, exploits, automatic remediation,
external analysis provider, or external AI are implemented in the reviewed
backend. The deterministic assistant reads retained evidence rather than an LLM.

The reviewed `app.py` is bound to `127.0.0.1`. It uses an unpredictable per-process
session token, exact Host validation, an HttpOnly SameSite=Strict cookie, exact
loopback Origin and JSON content type for POST, no-store response caching policy,
and a local-only content security policy. Routine HTTP request logging is
disabled. These controls reduce remote-web exposure but do not make a desktop
secure against local malware, other local processes, stolen session URLs, shared
OS accounts, or a compromised browser. The launch URL contains a bearer secret;
keep it private, do not screenshot or share it, and stop the service when not
working. The browser may retain a URL in history despite no-store/referrer
controls. Use a dedicated trusted browser profile and OS account; the token
changes on restart. Do not bind to another interface, port-forward, expose through
a tunnel/reverse proxy, or run as an administrator/root only for convenience.
There is no TLS, per-person credential or role model suitable for hosted use.

## 2. Data flow and minimization

| Stage | Observed source behavior | Privacy and operating requirement |
|---|---|---|
| Input | `core.py` parses a bounded upload (8 MiB, 20,000 records). Data formats currently include Zeek/Suricata/Windows/SIEM JSON Lines and classic Ethernet PCAP. No capture driver, network probing or payload execution. | Export only relevant records from authorized systems. Minimize usernames, identifiers and unnecessary payloads at source where investigation permits. If redaction is authorized, preserve original evidence separately and label the derived export. |
| Local archive | The complete original bytes are stored in SQLite `imports.raw`, including bytes of rejected rows when at least one supported row is imported. Normalized records retain observable IPs, domain, host, user, summary, timestamps, source line/frame, exact byte offset/length and SHA-256. Raw archive capped at 256 MiB and 128 imports; database/index/WAL growth is additional. | Treat the entire database as potentially confidential. Raw PCAP and unstructured logs can contain credentials, personal data, payloads and proprietary information. Limited normalized fields are **not** anonymization. |
| Search and source verification | Exact site/time/entity queries search retained indexed records. The source endpoint validates stored artifact/record/projection digests and can return original JSONL line or Base64 original PCAP record. No match or unsupported row proves neither absence nor safety. | Restrict workspace access; inspect raw data only as necessary. Search results are stored projections; verify source proof before relying on an observation. Never execute content found in a source record. |
| Investigation and notes | Local database stores cases, selected same-site evidence, human rationale/disposition, task owner/verification, and a chronological audit/event history. | Notes can identify employees or contain customer secrets; only record necessary facts, label uncertainty, avoid speculation about individuals. Owner fields are labels, not authenticated identities. |
| Report | Selected case data, evidence metadata/references, audit, account/host/IP/domain values and notes are included in the exported report. The reviewed report excludes raw source content and supplies a SHA-256 digest of the canonical retained report. | Exported reports are still sensitive. Review and minimize before sharing, verify recipient authorization, encrypt transfer/storage with organization-approved means, and record disclosure. Copied/redacted reports are derivative records; their hashes are not the original report hash. |
| Storage/backup | Default database is under the operator's user profile at `~/.project-x/workspace.sqlite`; alternate workspace path can be supplied. SQLite uses WAL. No application-level encryption, access-control lists, automated backup or retention-expiry mechanism is implemented. | Use a privately permissioned folder and OS full-disk encryption; avoid synced/shared folders. Separate workspaces by customer/purpose. Close the service before consistent backup; preserve the SQLite database and any required sidecars with verified restore and encrypted access controls. |

Hash verification detects differences in stored evidence/metadata/projections,
not authenticity of the source sensor or malicious modification by a local
administrator who can rewrite bytes and their stored digests. The audit table
is mutable at the database layer and not attributable to individually authenticated
people. The application is not a forensic chain-of-custody or immutable archive.
Use documented original collection, acquisition details and custodian, trusted
time synchronization, external immutable evidence store/checkpoints and independent
hash verification if formal evidentiary requirements apply.

## 3. Retention, consent and incident notification

Before import, record the organization's authorization and processing purpose.
Determine applicable lawful basis/consent or alternative legal authority; obtain
notice or approval as required. Decide which fields are necessary, what may be
shared, and the responsible incident/privileged data owner. Do not interpret
operator consent as permission to collect personal data belonging to others.

There is **no per-artifact deletion, anonymization, automated expiration, legal
hold, data-subject request handling or secure erasure workflow** in the reviewed
implementation. Raw evidence and notes persist until the operator removes the
private workspace and copies. Set an approved retention policy before collection,
review its expiry, and preserve legal holds before deletion. For training,
use a disposable workspace containing fictional records. For genuine incident
work, retain originals in the approved organization-controlled evidence store.
When lawful to retire the workspace, stop the service and handle the database,
WAL/SHM sidecars, exports, backups, browser downloads and OS/cloud copies under the
organization's authorized secure-deletion process. Ordinary file deletion is not
guaranteed secure erasure, especially on SSDs. Do not delete evidence merely to
free capacity or violate an approved retention/legal hold.

### India-specific considerations (not legal conclusions)

- The [Digital Personal Data Protection Act, 2023, official text](https://www.meity.gov.in/static/uploads/2024/06/2bf1f0e9f04e6fb4f8fef35e82c42aa5.pdf)
  establishes a framework for lawful digital personal-data processing. The
  [official commencement notification](https://www.meity.gov.in/static/uploads/2025/11/c56ceae6c383460ca69577428d36828b.pdf)
  and [DPDP Rules, 2025](https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf#page=24)
  phase provisions into force on different dates. Do not assume all obligations
  are already in force, or that local processing alone makes the deployment
  compliant. Confirm current applicability, purposes, notice/authority, safeguards,
  processor obligations, retention/erasure, breach procedures and any sector-specific
  law with the organization before use.
- [CERT-In directions under IT Act section 70B, 28 April 2022](https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf)
  require covered entities to report specified incidents within six hours of
  notice and maintain covered ICT logs securely for a rolling 180 days in India;
  applicability, categories, FAQs and any updates should be checked on the
  [official CERT-In index](https://cert-in.org.in/Directions70B.jsp).
  **Project X neither continuously collects these logs nor reports incidents to
  CERT-In.** Its local retained exports do not substitute for a mandated logging
  or notification process. A human authorized incident owner is responsible.
- For other jurisdictions/customers, independently evaluate privacy, interception,
  employment-monitoring, cross-border transfer, sector regulations and contract
  requirements. This document grants no permission beyond the approved scope.

## 4. Third-party licensing and distribution

The reviewed Python backend uses only the Python standard library; there are no
required pip dependency packages, bundled Nmap/Npcap/Wireshark executables,
Zeek/Suricata engine binaries, or hosted model subscriptions. Importing an
authorized log in an interoperable format is not bundling or distributing the
original sensor software. The installed interpreter is covered by the
[Python Software Foundation license and component notices](https://docs.python.org/3/license.html),
and the underlying core database engine is
[SQLite (public domain dedication)](https://www.sqlite.org/copyright.html).
If distributing an interpreter/binary or browser as part of a future installer,
review its exact bundled version, licenses/notices, platform libraries and
redistribution obligations. No runtime installer is included in this source
release. Maintain an SBOM for a distributed package and document exact component
versions; no dependency security assurance follows simply from absence of pip
requirements. Keep the chosen Python/runtime/browser security-patched.

The reviewed Project X folder has no explicit top-level license. Establish source
ownership and a deliberate project license before open-source or commercial
redistribution; a public Git repository is not itself permission to reuse code.
Keep customer data, proprietary exports, secrets, SQLite databases, raw captures
and recovered credentials out of source control, CI artifacts and public ZIPs.
Review any future third-party assets, icons, data fixtures, rule sets and code
before distribution. Fictional fixtures must remain clearly labeled.

## 5. Explicit enterprise release blockers

| Blocker | Required gate before enterprise/hosted use |
|---|---|
| Identity and authorization | Individual accounts, role-based authorization, server-enforced project/tenant isolation, session lifecycle/logout/revocation, tested negative access/cross-tenant cases. |
| Data protection | Dedicated encrypted database/storage and backups with defensible key management, secure transport, audited access, redaction/minimization policy, scoped disclosure review. |
| Retention and rights | Configurable retention, legal holds, verified purge covering backups and exports, organizational data requests, documented notice/processing agreement. |
| Evidence integrity | Independent trusted custody/checkpoints, authenticated actor audit, signed manifests or tamper-resistant storage, tested recovery and proof of capture origin. |
| Operational resilience | Load and denial-of-service limits including concurrent workers, backup/restore/recovery drills, monitored capacity, patch/CVE management and change/release process, availability/incident support obligations. |
| Legal and product claims | Confirm rights/licenses and relevant privacy/incident obligations, organizational acceptance testing, independent security review. Do not claim ISO 27001, SOC 2, GDPR/DPDP/CERT-In compliance, 24/7 SOC monitoring, detection accuracy or production certification based on this local build. |

**Current recommendation:** local, private, authorized evaluation with fictional
or suitably scoped approved evidence only. The tool supports evidence-led
investigation and documented human review but does not replace a SIEM, EDR,
continuous log collection, regulatory reporting systems, or a professional
incident response team.
