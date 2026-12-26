# Team and release ownership

These are workstreams and responsibilities, not claims about headcount, credentials, or external certification. A small team can share workstreams; the acceptance reviewer should be separate from the implementer.

| Workstream | Owns | Release evidence |
|---|---|---|
| Product and operator research | User workflow, alternatives, pilot consent and success gates | Approved scope, feedback notes, measured pilot rather than adoption claims |
| Evidence/backend engineering | Parsers, validation, exact search, storage, source references | Supported-format fixtures, malformed input checks, deterministic provenance replay |
| UX engineering | Intake clarity, search, case/retest controls, export and onboarding | Clean first-run and case walkthrough; visible empty/error/limit states |
| Defensive IR/domain review | Dispositions, reasoning quality, annotation and retest meaning | Every example distinguishes observation from inference; no unsupported confirmation |
| Independent QA/privacy release review | Scope invariants, source redaction guidance, app isolation, packaging | Review agreed fixtures and negative tests; report limitations and block unsafe release |

Handoff: product writes acceptance examples → backend and UX implement against the same fixtures → domain reviewer checks labels and scenarios → independent QA reproduces from the delivery ZIP → release owner signs off on observed results and unresolved limitations. Any supported format or decision rule change should update tests, user guidance, and the pilot checklist together.

## Project X organization

- **Founder/CEO:** Ujjwal Chauhan, product direction and acceptance.
- **CTO / chief architect:** the coordinating assistant, scope, architecture, interfaces, integration, release gate and final accountability.
- **Cybersecurity division:** defensive pentest/security review, SOC workflow and threat research, application security.
- **Engineering division:** backend, frontend, evidence/data engineering, development operations and repeatable CI.
- **Product & UX division:** operator research, requirements, design, market comparison, technical writing.
- **Independent verification division:** functional QA, security reviewer, performance engineer, simulated usability reviewer, and compliance reviewer. Each is a distinct workstream; development owners do not self-approve. AI-agent reviews are not human professional endorsements. Close or defer findings honestly, record scoped test results, and distinguish scripted usability from genuine beta testing.

See RELEASE_GATES.md for release criteria and the post-release human trial.
