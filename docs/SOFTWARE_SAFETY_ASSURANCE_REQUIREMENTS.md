# Owner-approved software safety, security and regulatory assurance — 2026-12-14

Status: LOCKED REQUIREMENTS / SOURCE RECONCILIATION REQUIRED. This is a public-safe acceptance overlay, not a claim of implementation, certification or legal advice. Preserve existing SEC, FV, LANG, TI and Identity IDs and pinned evidence. Reuse existing implementations; map each SSA item to canonical existing IDs, source paths, tests, exact revision and independent evidence before engineering gaps. No duplicate subsystem, proprietary mechanism disclosure, malware creation, paid infrastructure or live safety-critical deployment authorized. Existing engineering sequence remains unchanged. Critical unresolved hazards or missing applicable evidence block release. Record applicability, rationale, owner, implementation, test/proof scope, assumptions, independent reviewer and residual risk. Status starts UNRECONCILED; never infer absence from inaccessible files. Legal requirements must be checked against current official texts and counsel before release.

## Local acceptance requirements

- SSA-12: Formal specification traceability, completeness review, contradiction, vacuity and independent oracle correctness
- SSA-13: Proof-tool pinning, trusted checker, proof replay, assumptions, bounds, counterexamples and unknown/timeout handling
- SSA-14: Implementation-to-model linkage and exact source/build/binary/configuration/hardware evidence; verify seL4 proof applicability
- SSA-15: Semantic/control/data-flow and cross-language composition analysis; no universal correctness claim
- SSA-16: Noninterference, access control, memory safety, IPC, timing, resource limits, fault propagation and recovery properties
- SSA-17: Hazard analysis validation, foreseeable misuse, numerical correctness, units, overflow, concurrency and common-cause failures
- SSA-18: Benign fault injection, mutation, differential, property, integration, hardware-in-loop and independent reproducibility; no malware creation
- SSA-19: SBOM, dependency provenance, signed build artifacts, update/rollback qualification and regression testing
- SSA-20: Independent evidence custody, verifier calibration, negative controls, scope/freshness/completeness and fail-closed release evidence
- SSA-21: Product-specific test plans for regulated sectors; distinguish simulation, model checked, implementation proved, and physical acceptance

## Cross-repository ownership
- TrillionOS-Security: SSA-01–11 — https://github.com/Anselm04/TrillionOS-Security/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-TestLab: SSA-12–21 — https://github.com/Anselm04/TrillionAI-TestLab/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Audit: SSA-22–33 — https://github.com/Anselm04/TrillionAI-Audit/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Identity: SSA-34–37 — https://github.com/Anselm04/TrillionAI-Identity/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Observability: SSA-38–41 — https://github.com/Anselm04/TrillionAI-Observability/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Ecosystem-Core: SSA-42–48 — https://github.com/Anselm04/TrillionAI-Ecosystem-Core/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md

## Source references
- Boyd Multerer interview (2023-11-21): https://www.youtube.com/watch?v=M6X-9o0VhLQ (full transcript reviewed; especially 1:22–2:43, 13:28–18:59, 21:11–22:05).
- DARPA HACMS linked demonstration: https://www.youtube.com/watch?v=OyqNpn6JpBk (available auto-caption transcript reviewed; demonstrated scope only).
- seL4 proof scope: https://sel4.systems/Verification/ ; https://docs.sel4.systems/projects/sel4/verified-configurations.html
- Research leads (further review required): https://www.kry10.com/ ; https://cymanii.org/ ; https://www.youtube.com/@UCIqVY1XFPOPIZ1z2A9TrmMA ; seL4 Munich 2022 and Minneapolis 2023 summit talks; DARPA HACMS and UNSW research. Do not claim complete transcript coverage of these collections.
- EU CRA: https://eur-lex.europa.eu/eli/reg/2024/2847/oj ; EU PLD: https://eur-lex.europa.eu/eli/dir/2024/2853/oj ; EU AI Act: https://eur-lex.europa.eu/eli/reg/2024/1689/oj (check amendments and national transposition).
- NZ legislation: https://www.legislation.govt.nz/ ; NIST SSDF: https://csrc.nist.gov/pubs/sp/800/218/final

## Regulatory foresight and emerging research — owner-directed 2026-12-14

LOCKED acceptance refinements SSA-49–78; not new standalone subsystems or verified gaps. Reconcile against existing IDs and actual code before implementing. Enacted/applicable, enacted/future, proposal, guidance and research must be separately classified. Legal applicability and official versions require product-specific review. No malware, live deployment, spending or automatic legal certification authorized. Existing engineering order and tester-only boundary preserved.

- SSA-57 (refines SSA-12–15,20): DARPA PROVERS/PEARLS-inspired proof dependency graph, incremental proof invalidation, AI-assisted proof repair proposals and independently checked replay; track proof coverage, assumptions, checker versions, false acceptance and cost; no generated proof accepted on model assertion.
- SSA-58 (refines SSA-15–18): TRACTOR-inspired memory-safe migration qualification: differential behavior, FFI/unsafe boundaries, undefined behavior and concurrency review, independently verified semantic equivalence where feasible; preserve existing source, no mandatory language rewrite.
- SSA-59 (refines SSA-17–21): CyPhER Forge-inspired civilian digital twins and hardware-in-loop: model fidelity, timing and uncertainty calibration, reproducible benign faults, independent physical evidence; simulation never substitutes for safety acceptance.
- SSA-60 (refines SSA-18–20): AIxCC-inspired authorized defensive vulnerability detection and patch evaluation with benign fixtures, independent regression and provenance; preserve tester-only boundary, no malware or autonomous customer code changes.
- SSA-61 (refines SSA-13,16,19): Crypto agility qualification: inventory-to-algorithm mapping, approved standardized PQC implementations (NIST FIPS 203/204/205 as appropriate), compatibility, downgrade rejection, rotation/revocation, performance and recovery; no custom cryptography or universal quantum-safety claim.
- SSA-62 (refines SSA-15–20): Agent and model assurance: untrusted prompts/skills/connectors, memory provenance, permission escalation, multi-agent cascading failures, tool argument authorization, model drift, synthetic-content provenance, data leakage, bounded resource usage and independent negative controls.
- SSA-63 (refines SSA-19–21): Machine-readable SBOM/AI or agent inventory and VEX, signed provenance, reproducible builds where feasible, dependency/license verification, supplier failure and substitution tests; distinguish unsupported from pass.
- SSA-64 (refines SSA-12,20–21): Test jurisdiction-specific control adapters, notification deadlines, accessibility, data rights, consent/withdrawal and deletion/retention interactions; verify actual behavior and legal applicability separately.

### Supplement ownership
- TrillionAI-Audit: SSA-49–56 — https://github.com/Anselm04/TrillionAI-Audit/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-TestLab: SSA-57–64 — https://github.com/Anselm04/TrillionAI-TestLab/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionOS-Security: SSA-65–68 — https://github.com/Anselm04/TrillionOS-Security/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Identity: SSA-69–71 — https://github.com/Anselm04/TrillionAI-Identity/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Observability: SSA-72–74 — https://github.com/Anselm04/TrillionAI-Observability/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Ecosystem-Core: SSA-75–78 — https://github.com/Anselm04/TrillionAI-Ecosystem-Core/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md

## Source snapshot — 2026-12-14
- EU CRA (enacted; reporting 2026-09-11; main obligations 2027-12-11): https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act
- EU Cybersecurity Act 2 COM(2026)11 (proposal): https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=celex:52026PC0011
- EU AI Omnibus enacted amendment: https://eur-lex.europa.eu/eli/reg/2026/1744/oj/eng
- EU Quantum Act (November 2026 proposal) and PQC roadmap (guidance): https://digital-strategy.ec.europa.eu/en/library/proposal-quantum-act ; https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography
- EU DORA: https://finance.ec.europa.eu/regulation-and-supervision/financial-services-legislation/implementing-and-delegated-acts/digital-operational-resilience-regulation_en
- NZ IPP3A: https://www.privacy.org.nz/privacy-principles/3a/ ; NZ infrastructure consultation: https://www.dpmc.govt.nz/our-programmes/national-security/critical-infrastructure
- UK bill (pending status check before reliance): https://bills.parliament.uk/Bills/4035 ; UK PSTI: https://www.gov.uk/government/publications/the-uk-product-security-and-telecommunications-infrastructure-product-security-regime ; UK guidance: https://www.gov.uk/government/collections/cyber-security-codes-of-practice
- Australia smart-device rules: https://www.homeaffairs.gov.au/about-us/our-portfolios/cyber-security/security-standards-for-smart-devices
- DARPA formal methods: https://www.darpa.mil/research/research-spotlights/formal-methods ; PROVERS: https://www.darpa.mil/research/programs/pipelined-reasoning-of-verifiers-enabling-robust-systems ; CyPhER Forge: https://www.darpa.mil/events/2026/cypher-forge ; AIxCC results (2025): https://www.darpa.mil/news/2025/aixcc-results
- ENISA threat landscape 2026 (2025 observation period): https://www.enisa.europa.eu/publications/enisa-threat-landscape-2026
- NIST agent standards initiative: https://www.nist.gov/news-events/news/2026/02/announcing-ai-agent-standards-initiative-interoperable-and-secure ; OWASP agentic guidance: https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/ ; Canadian guidance: https://www.cyber.gc.ca/en/guidance/careful-adoption-agentic-ai

## Whole-stack assurance and proactive cyber resilience — owner-directed 2026-12-14

LOCKED acceptance refinements SSA-79–102; reconcile with existing SEC/FV/LANG/TI/SSA and product requirements before implementation. These are not verified missing capabilities, not a second architecture and not authorization for production deployment, malware creation, offensive operations or spending. Preserve the existing engineering order, exact revision evidence and TestLab tester-only contract. Apply according to supported hardware, intended use, legal scope and risk; no guarantee of detecting or preventing all attacks. Public-safe requirements only.

- SSA-85 (refines SSA-12–21,57–64): Whole-stack assumption and assurance graph: hardware/firmware, compiler/linker, build, runtime, kernel, configuration, dependency, interface and application properties; compositional contracts, explicit trust assumptions and invalidation on change.
- SSA-86 (refines SSA-14,19,20): Compiler and binary assurance: pinned toolchain provenance, reproducibility where feasible, translation validation, source-to-binary linkage, trusted checker and independent build comparison; no claim of universal compiler correctness.
- SSA-87 (refines SSA-16–18,59): Defensive resilience qualification with benign faults, resource pressure, revoked credentials, unavailable dependencies, corrupted synthetic data, interrupted updates and recovery; verify containment and safety deadlines with independent observations.
- SSA-88 (refines SSA-17,20,62): Assess timing/side-channel leakage, hardware assumptions, concurrency and common-cause failures using authorized non-malicious tests and applicable formal methods; distinguish physical evidence from simulation.
- SSA-89 (refines SSA-18–20,60): Threat-to-control-to-test traceability; independent negative fixtures, false positive/negative rates, mitigation expiry, regression and recovery tests; no malware generation or live unauthorized attack.
- SSA-90 (refines SSA-12,20,21): Assurance of the assurance system itself: independent checker diversity where justified, blind fixtures, evidence integrity, reproducible results, disagreement handling and fail-closed decisions.

### Supplement ownership
- TrillionOS-Security: SSA-79–84 — https://github.com/Anselm04/TrillionOS-Security/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-TestLab: SSA-85–90 — https://github.com/Anselm04/TrillionAI-TestLab/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Audit: SSA-91–94 — https://github.com/Anselm04/TrillionAI-Audit/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Identity: SSA-95–96 — https://github.com/Anselm04/TrillionAI-Identity/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Observability: SSA-97–99 — https://github.com/Anselm04/TrillionAI-Observability/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Ecosystem-Core: SSA-100–102 — https://github.com/Anselm04/TrillionAI-Ecosystem-Core/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md

### References
- Boyd Multerer interview, 2:11–2:43 and 7:11–7:23: https://www.youtube.com/watch?v=M6X-9o0VhLQ
- NIST SP 800-160 Vol 2 Rev 1: https://csrc.nist.gov/pubs/sp/800/160/v2/r1/final
- NIST SP 800-193: https://csrc.nist.gov/pubs/sp/800/193/final
- NIST 2026 secure hardware workshop report announcement: https://csrc.nist.gov/News/2026/next-generation-secure-hardware-into-standards
- DARPA formal methods: https://www.darpa.mil/research/research-spotlights/formal-methods
- Vanta commercial benchmark (feature applicability and current evidence require review): https://www.vanta.com/
