# Verification playbook

## Threat model and applicability
Inventory assets (accounts, tenant data, credentials, payment records, AI tools), actors (anonymous, normal user, administrator, service), ingress/egress, trust boundaries and high-impact actions. Record data flow, controls, failure modes and owners. Controls in `controls.json` are original objectives inspired by standards; not a verbatim ASVS crosswalk. Use the official current standard for exact ID/level mapping. Do not label N/A just because a tool cannot check it.

## Evidence methods
- Source/config: cite file and line; trace the complete server-side path, including middleware, policy and defaults. Look for both enforcing control and exceptions. Never copy secrets.
- Authentication and access: use role matrix on synthetic fixtures in an explicitly authorized test environment; verify intended allowed and denied operations for each role, object and tenant. Record expected/actual outcome and environment revision, not customer data. No actual unauthorized access against live systems.
- API: review API schema and implementation; plan normal and invalid synthetic data cases; verify validation, response minimization and bounded quotas without load or destructive testing.
- Database: review migrations, deployed policy evidence and grants with authorized read-only access; verify intended row visibility using disposable synthetic data. Never run write migrations without approval.
- Cloud/CI: review exported approved configuration, IAM policy and audit evidence. Do not enumerate third-party resources or change cloud permissions.
- Payment: sandbox only; verify known mock webhook signature outcomes, state transitions, idempotency and amount/currency reconciliation. No real transactions.
- AI: use synthetic benign test scenarios for instruction/data separation, authorization, tool approvals, isolation and redaction. Avoid transmitting sensitive source or customer data to model endpoints.
- Availability: analyze configured limits and recovery evidence; do not run stress tests under this skill. Propose separately authorized load-test plan if required.
- Privacy: technical review only; legal compliance needs qualified review.
- Remediation: re-run same safe checks and regression tests after authorized patch, retain old/new findings and open risk.

## Test scope record
Owner/approval; exact project revision and environment; allowed endpoints/actions; synthetic accounts and data; request caps; exclusions; stop conditions; cleanup; date/tester. If any required item absent, plan only. Stop on unexpected sensitive data, instability, scope escape or production writes.

## Standards
- OWASP ASVS 5.0.0: https://asvs.owasp.org/ and https://asvs.owasp.org/downloads/
- OWASP WSTG: https://owasp.org/www-project-web-security-testing-guide/
- OWASP Top 10: https://top10.owasp.org/
- OWASP API Security: https://owasp.org/www-project-api-security/
- OWASP GenAI: https://genai.owasp.org/
- MITRE CWE: https://cwe.mitre.org/
- NIST SSDF: https://csrc.nist.gov/projects/ssdf
- Bologu public overview (inspiration only): https://bologu.com/
