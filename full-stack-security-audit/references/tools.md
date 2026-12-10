# Tool integrations (optional, user-approved)

The built-in runner is Python standard library only. External tools are not bundled and are not automatically invoked. Check installed versions, trusted configuration, scope and permissions before executing; isolate the scanner, disable outbound network unless expressly approved, and do not use project-provided scanner rules without reviewing them. Raw JSON can contain source or credentials; store in a protected directory outside the repository, do not paste into chats or commit, and dispose per policy. Never infer PASS from a clean scan or an import.

| Tool | Purpose | Integration |
|---|---|---|
| Gitleaks | Secrets, worktree and optionally authorized Git history | JSON import |
| Semgrep CE | SAST with trusted local rules | JSON import |
| OSV-Scanner v2 | Dependency advisories | JSON import |
| Trivy / Checkov | Image, IaC and configuration review | Manual normalization |
| CodeQL | Language-specific data-flow review | Manual normalization; building code needs explicit approval |
| Syft | SBOM | Manual inventory review |
| OWASP ZAP | Authorized passive inspection of staging traffic | Manual review; no automated active scan here |
| Playwright / Schemathesis | Approved local/staging regression | Human/agent reviewed plans; no automatic fuzzing |
| Promptfoo | Approved synthetic AI safety regression | Manual review; no real secrets or external model calls without approval |

Example command shapes, only after verifying flags with the installed version, in an isolated environment and with approved paths. Use a trusted scanner binary, trusted local rule files, and a new protected output folder. Review scanner exit codes and errors separately.

```sh
gitleaks dir /approved/project --redact=100 --report-format json --report-path /private/output/gitleaks.json
semgrep scan --config /trusted/rules --metrics off --disable-version-check --json --output /private/output/semgrep.json /approved/project
osv-scanner scan source --offline --format=json -L /approved/project/package-lock.json > /private/output/osv.json
```

OSV offline mode requires a separately prepared, fresh local advisory database. Do not download one or disclose dependencies without approval. Gitleaks may honor repository configuration/ignore rules; explicitly review those and establish the intended scope. Git history scanning is separate from worktree scanning. Semgrep rules require independent coverage/quality review. None of the commands is bundled or validated against a real installed scanner in this release.

Import results (example for Gitleaks):

```sh
python scripts/import_results.py --kind gitleaks --input /private/output/gitleaks.json --project /approved/project --out /private/output/gitleaks-candidates.json
```

`--kind semgrep` and `--kind osv` accept their respective JSON results. Imports retain rule identifier, location and advisory ID where available; no snippets or matched secrets. They do not auto-merge or deduplicate with the primary report; compare manually by location/root cause. Tool errors and zero results must be reviewed separately.

Official docs:
- https://github.com/gitleaks/gitleaks
- https://semgrep.dev/docs/
- https://google.github.io/osv-scanner/usage/
- https://google.github.io/osv-scanner/usage/offline-mode/
- https://www.zaproxy.org/docs/desktop/addons/passive-scanner/
- https://trivy.dev/ ; https://www.checkov.io/ ; https://github.com/anchore/syft
