# Independent verification receipts — local candidate, 26 December 2026

## Functional and security
Actual Linux Python 3.12.16 run: **28/28 unittest cases passed in 3.718 s** (15 independent functional/regression cases, 12 security cases, one independent known-outcome replay). Tests exercise actual local SQLite persistence and authenticated ephemeral loopback HTTP, not mocked predictions. Five supported import formats; malformed inputs, duplicate and partial imports, exact scope, query integrity, source/metadata corruption, human review and retest, restart and report digest. Known-outcome case matched **3/3** expected in-window source records across Windows, Suricata and Zeek with no prefix/time/cross-site decoys. Verified artifact and exact source-record digests against independently constructed bytes. All inputs fictional.

Independent security review initially identified conflicting duplicate request length acceptance and silent omission after a normalized index mutation. Fixes deny ambiguous critical headers and check retained ingestion-time query keys in both directions before search. Rechecks cover moved/deleted rows and raw evidence integrity. Hashes are not protection against an administrator who can rewrite all stored evidence and digests. No claim of exhaustive pentest or certification.

## Performance
Independent reproducible Python harness: `python tests/benchmark.py --rows 10000 --batches 4 --workers 4` and `python tests/benchmark.py --rows 20000 --batches 4 --workers 8`. Python 3.12.16, SQLite 3.55.0, one host, synthetic authorized loopback, six imported source files; two imports overlap search. Timings in ms p50/p95:

| Operation | 60,000 observations / 4 clients | 120,000 observations / 8 clients |
|---|---:|---:|
| Import | 616.09 / 1742.02 | 1233.10 / 3264.86 |
| Sequential exact-host search | 22.55 / 31.81 | 41.89 / 54.54 |
| Concurrent exact-host search | 28.10 / 742.94 | 62.47 / 1307.32 |
| Pagination | 119.35 / 147.09 | 185.28 / 185.82 |
| Complete source verification | 151.90 / 182.21 | 316.94 / 335.19 |

Final runs: 30 and 62 admitted searches; zero unexpected errors, zero 503s in those runs, correct scoped/ordered results, SQLite integrity, duplicate replay and persistence on restart. Earlier saturation produced explicit 503 responses (bounded overload), not data loss. Raw verification reparses source files; latency increases with artifact size. Fixture generation excluded; this is not a hardware-independent SLA or load capacity promise, nor measured analyst time savings.

## Pending release checks
Actual human beta/pilot, customer value, legal review for organizational deployment, and Windows ACL enforcement have not been established. See RELEASE_GATES.md and COMPLIANCE.md. The Windows POSIX permission assertion is intentionally not applicable; Windows CI exercises separate portable functionality.

## Independent browser acceptance
**PASS** in actual Chromium 143.0.7499.0, headless automation on real local server:
- Desktop 1440×900: 9 layout stages, 0 px horizontal overflow, 2.626 s automation elapsed.
- Mobile 390×844: 9 layout stages, 0 px horizontal overflow, 2.583 s automation elapsed.
- Both: fictional manual import and rejected input, strict site search, raw record SHA, open case, related recommendations and explicit manual attachment (three source refs), assistant, disposition, task/retest, downloaded JSON report digest recomputation, restart/reopen.
- Zero external requests, JS errors or unexpected HTTP errors. The test uses its own temporary SQLite stores; all data fictional. This is scripted usability acceptance, not a human beta or a time-saving measurement.

Reproduce with `python -m pip install playwright==1.62.0`, `python -m playwright install chromium`, then `python tests/browser_acceptance.py`. The local run used a temporary Chromium binary via `PX_CHROMIUM` because the default binary was unavailable. The browser/test dependencies are not bundled with or required by the application. CI has not yet run on the destination repository.

## Remote cross-platform gate, candidate 1
[Run 51889095028](https://github.com/The-Creator-Of-Tech/Project-X-/actions/runs/51889095028): Ubuntu functional/security, Chromium browser and workload jobs passed. Windows functional/security failed with six SQLite test cleanup errors (transaction context managers do not close the SQLite handles) and one TCP aborted response when the admission limit was reached; one POSIX-only permission assertion was skipped as intended. No promotion occurred.

Candidate 2 explicitly closes independent test and benchmark SQLite handles after their transaction, synchronizes the admission-capacity test with the previous worker's teardown, and performs a short bounded header drain before returning HTTP 503 to saturated connections. Saturated requests are never dispatched, body processing remains disallowed, and the drain is limited to 8 KiB and 150 ms. Local Linux 28/28 regression tests passed after the change, and the 60,000-record ordinary workload passed with zero unexpected errors. Windows and other remote checks must pass again before promotion; no Windows ACL certification is claimed.
