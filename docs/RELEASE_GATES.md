# Project X release gates

**Product thesis:** local, reproducible triage of suspicious observations spanning retained network, endpoint and SIEM evidence for lean response teams. Existing platforms such as Security Onion, Malcolm and Elastic already provide powerful cross-source analysis; this product is an alternative workflow to trial, not a claim of technical superiority or unique features. Do not expose to public networks.

## Sources and decision
- [NIST SP 800-61r3](https://csrc.nist.gov/pubs/sp/800/61/r3/final), DE.AE-02/03 and RS.AN: event filtering, multi-source correlation, analysis and evidence.
- [CISA incident and vulnerability response playbook](https://www.cisa.gov/sites/default/files/publications/Cybersecurity_Incident_Vulnerability_Response_Playbooks_508C.pdf): scope, preserve data, log acquisition information, UTC timelines, and remediation/recovery.
- [Microsoft Security event 4625](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4625), [Zeek common logs](https://docs.zeek.org/en/current/reference/logs/index.html), [Suricata EVE JSON](https://docs.suricata.io/en/suricata-8.0.1/output/eve/eve-json-output.html): input semantics. An unsuccessful logon or an individual alert is not proof of an incident.
- [Security Onion workflow](https://docs.securityonion.net/en/2.4/introduction.html), [Malcolm artifact upload](https://malcolm.fyi/docs/upload.html), [Elastic investigation](https://www.elastic.co/docs/solutions/security/investigate): comparable tools.
- [NIST SSDF](https://csrc.nist.gov/pubs/sp/800/218/final): secure design, source review, executable testing and vulnerability response. Mapping is an engineering guide, not certification.

## Release checklist
1. Functional: independent tests over all supported file formats, exact site and time bounds, false prefix matches, duplicate import idempotency, review and retest persistence, input errors and report SHA verification.
2. Security: independent local audit covers auth, Origin/Host validation, input bounds, corruption checks, case scope and headers; fix identified defects or block release. A local session is not multitenant authorization.
3. Performance: synthetic workload baseline and bounded concurrent requests; publish actual timings, accepted/rejected counts, database checks. No throughput or response SLA based on this replay.
4. Usability: independent scripted desktop and narrow-screen browser acceptance; actual human workflows still require consent and a trial.
5. Compliance: check privacy, export sensitivity, retention, storage and licensing. No live/customer evidence in public source repository. See COMPLIANCE.md.
6. CI: exact candidate SHA reviewed independently, Ubuntu + Windows functional/security tests, real Chromium browser, synthetic benchmark. Do not promote a failed candidate.

## Real adoption experiment (not yet performed)
Recruit at least three authorized incident-response analysts/consultants. Use twenty de-identified, approved cases with known dispositions, decoys, varied source coverage and independently adjudicated evidence. Randomize order and counterbalance the standard tool workflow versus Project X per investigator. Measure active human investigation time, accuracy of findings and abstentions, source-reference completeness, false correlations, task handoff correctness and user-reported friction. Report medians, paired changes and uncertainty; target 30% median time savings with no meaningful accuracy or evidence-completeness loss. Do not manufacture testimonials; if users prefer an incumbent workflow, learn why and stop or adapt. No external analyst contact has been authorized or performed.
