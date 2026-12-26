# Project X — Local investigation desk

Turn authorized, retained security telemetry into a reviewable case: import, find exact records, verify their provenance, record a human decision, and export the case. Project X is a separate local application, not a change to either NetFusion repository.

## Run it

Requires Python 3.10 or later and a modern browser. No Docker, package installation, API key, network capture driver, or cloud account required.

1. Extract the entire project ZIP to a normal folder. Keep the `static` folder alongside `app.py`.
2. On Windows, double-click `Start-Project-X.bat`. Keep the console open while using the app.
3. Or, from a terminal in the extracted folder, run `py -3 app.py` on Windows or `python3 app.py` on macOS/Linux. The program opens a browser on a loopback address. If no tab opens, copy the **complete private session URL** printed in the terminal into your browser. Don't share that URL or use the bare address to start a fresh session.
4. Stop with Ctrl+C in the console. If port 8717 is busy, start with `--port 8720`. Add `--no-browser` if you want to open the printed URL yourself.

The workspace defaults to `~/.project-x/workspace.sqlite` (on Windows, under your user profile). For a separate training workspace run `py -3 app.py --data demo.sqlite`, or substitute `python3` for `py -3`. Use a separate file for each client or purpose. Shut down the app before copying the workspace for backup; protect the copy like the source evidence.

## First case

1. **Evidence intake → Load training case** uses fictional records. With a real case, choose a stable site identifier, select the matching source format, and import your authorized export. No live collection occurs.
2. **Investigation**: choose the site and a UTC interval, then search alerts/signals, all observations, or an exact IP, domain, hostname, or user. Widen or narrow the interval deliberately. No match means no indexed match, not a clean bill of health.
3. Inspect the raw source and digests. Open a case from a result and link only relevant evidence from the same site. Use the deterministic assistant as a reading aid; review its citations and the actual records.
4. Record your disposition and rationale. If follow-up is required, assign an owner and document the retest result after carrying it out separately. Export the case report after checking it for sensitive identifiers.

| Input | Supported subset |
|---|---|
| Zeek | UTF-8 JSONL conn/DNS-style records with standard field names |
| Suricata | EVE JSONL alert, flow, DNS, HTTP and TLS records |
| Windows | JSONL with numeric event ID, exported source fields and timezone-aware timestamp; not native EVTX |
| SIEM | Normalized JSONL with timestamp; optional supported kind, severity (integer 0–3), src_ip, dst_ip, domain, host, user and summary |
| Packet capture | Classic Ethernet PCAP 2.4; metadata-only IPv4/IPv6 observations; not PCAPNG |

Limit: 8 MiB per evidence file. Unsupported/malformed rows aren't used as findings. Keep originals separately and inspect import counts. Never add a live system, customer evidence, or production export without authorization.

## Boundaries

Local single-user release, not a SIEM, scanner, endpoint agent, or hosted service. There is no active probe, exploit reproduction, remote enrichment, live alerting, autonomous remediation, or external AI. The assistant summarizes retained records; an alert or nearby events do not establish compromise or causality. SQLite and the exports can contain sensitive evidence or identifiers; they are not app-level encrypted or automatically redacted. Loopback session controls are not multi-user authentication. Checksums can expose retained-byte changes; they are not independent signatures, immutable logs, or formal chain-of-custody guarantees. Review reports before sharing. Do not expose the service to a network.

See [product research and pilot](docs/PRODUCT.md) and [team ownership](docs/TEAM.md). Run project tests from the extracted directory with `py -3 -m unittest discover -s tests` or `python3 -m unittest discover -s tests`.

## Validation

See [actual local test receipts](docs/TEST_RESULTS.md), [release gates](docs/RELEASE_GATES.md) and [privacy and compliance assessment](docs/COMPLIANCE.md). For the independent browser acceptance, install the optional Playwright test dependency and browser using the instructions in TEST_RESULTS.md. None of those packages is needed for normal use. This repository is a private-workstation pilot release candidate, not enterprise security certification.
