# Verification checklist

Original control objectives, inspired by standards; not an exact ASVS mapping or certification. Each control requires evidence; default NOT_TESTED.

## Frontend
- FE-01: Context-aware HTML escaping
- FE-02: DOM rendering avoids unsafe sinks
- FE-03: HTML sanitization
- FE-04: CSP policy restricts scripts
- FE-05: CSP nonce lifecycle
- FE-06: Clickjacking protection
- FE-07: Client storage excludes secrets
- FE-08: Client bundle excludes confidential config
- FE-09: Source map publication policy
- FE-10: Third-party script inventory
- FE-11: SRI for eligible external resources
- FE-12: Cross-origin messaging validates origin
- FE-13: Browser cache excludes sensitive responses

## Backend
- BE-01: Server validates request schema
- BE-02: Reject unexpected fields
- BE-03: Parameterized database queries
- BE-04: Safe OS process invocation
- BE-05: Canonical filesystem path containment
- BE-06: Outbound destinations constrained
- BE-07: Redirect destinations constrained
- BE-08: Safe deserialization
- BE-09: Template data isolated from expressions
- BE-10: XML external entities disabled
- BE-11: Error responses omit internals
- BE-12: Request size limits
- BE-13: Server validates content type

## API security
- API-01: Inventory all API versions
- API-02: Authenticate protected routes
- API-03: Object-level authorization
- API-04: Function-level authorization
- API-05: Property-level write authorization
- API-06: Property-level read authorization
- API-07: Pagination and response limits
- API-08: Per-user request quotas
- API-09: Schema validation
- API-10: GraphQL query complexity limits
- API-11: WebSocket handshake and message authorization
- API-12: Service-to-service identity
- API-13: Deprecated endpoints disabled or governed

## Authentication
- AUTH-01: Password hashing algorithm and cost
- AUTH-02: Password length policy
- AUTH-03: Compromised password screening
- AUTH-04: Login throttling
- AUTH-05: MFA enrollment verification
- AUTH-06: MFA recovery protection
- AUTH-07: Account enumeration resistance
- AUTH-08: Password reset token expiry and single use
- AUTH-09: Email verification lifecycle
- AUTH-10: Session rotation after login
- AUTH-11: Session revocation after logout
- AUTH-12: JWT signature issuer audience and expiry validation
- AUTH-13: OAuth state PKCE and redirect validation

## Access control
- AC-01: Deny by default
- AC-02: Central server-side permission enforcement
- AC-03: Role assignment restricted
- AC-04: Object ownership verification
- AC-05: Tenant isolation on reads
- AC-06: Tenant isolation on writes
- AC-07: Tenant isolation on exports
- AC-08: Admin endpoints protected
- AC-09: Privilege escalation workflow
- AC-10: Service account scope
- AC-11: Authorization for background jobs
- AC-12: Permission changes invalidate caches
- AC-13: Negative role-matrix tests

## Database
- DB-01: Least privilege DB accounts
- DB-02: RLS enabled where necessary
- DB-03: RLS read policy
- DB-04: RLS insert policy
- DB-05: RLS update policy
- DB-06: RLS delete policy
- DB-07: Anonymous DB access bounded
- DB-08: Privileged service keys backend-only
- DB-09: Storage access rules
- DB-10: Database transport encryption
- DB-11: Backup encryption
- DB-12: Restore tested
- DB-13: Migration permission regression review

## Cryptography
- CRYPTO-01: Approved algorithms
- CRYPTO-02: Key length policy
- CRYPTO-03: Cryptographically secure random generator
- CRYPTO-04: Unique nonces where required
- CRYPTO-05: Authenticated encryption
- CRYPTO-06: Password hashes separate from encryption
- CRYPTO-07: Secrets not used as salts
- CRYPTO-08: Key rotation procedure
- CRYPTO-09: Key revocation procedure
- CRYPTO-10: Key storage and access controls
- CRYPTO-11: Signature verification fails closed
- CRYPTO-12: Sensitive data encrypted at rest as needed
- CRYPTO-13: No custom cryptographic protocol without review

## Secret management
- SECRET-01: No credentials in source
- SECRET-02: No confidential values in frontend env
- SECRET-03: No secrets in logs
- SECRET-04: No secrets in error responses
- SECRET-05: No secrets in build artifacts
- SECRET-06: No secrets in repository history
- SECRET-07: Environment files ignored
- SECRET-08: Secret manager access restricted
- SECRET-09: Production and development keys separated
- SECRET-10: Short-lived credentials where supported
- SECRET-11: Rotation after exposure
- SECRET-12: Revocation after employee offboarding
- SECRET-13: Test fixtures use synthetic credentials

## Network and TLS
- NET-01: HTTPS enforced
- NET-02: TLS protocol policy
- NET-03: Certificate hostname and expiry validation
- NET-04: HSTS policy
- NET-05: Origin ingress restrictions
- NET-06: Egress policy
- NET-07: Network segmentation
- NET-08: Private database connectivity
- NET-09: Firewall least privilege
- NET-10: Proxy trust boundaries
- NET-11: DNS ownership and stale records review
- NET-12: Administrative services restricted
- NET-13: Service discovery access controls

## Cloud
- CLOUD-01: Cloud IAM least privilege
- CLOUD-02: No unintended public storage
- CLOUD-03: Storage encryption configuration
- CLOUD-04: Cloud audit logging
- CLOUD-05: Workload identity rather than static keys
- CLOUD-06: Separate environment accounts
- CLOUD-07: Public IP inventory
- CLOUD-08: Managed database access restrictions
- CLOUD-09: Metadata service protections
- CLOUD-10: Backup access controls
- CLOUD-11: Cloud resource ownership tags
- CLOUD-12: Cloud security alert routing
- CLOUD-13: Review infrastructure drift

## Containers
- CONT-01: Non-root runtime
- CONT-02: No privileged containers
- CONT-03: Drop unnecessary capabilities
- CONT-04: Read-only filesystem where practical
- CONT-05: Image version pinning
- CONT-06: Trusted base images
- CONT-07: Image vulnerability review
- CONT-08: No secrets in image layers
- CONT-09: Resource limits
- CONT-10: Kubernetes RBAC least privilege
- CONT-11: Network policies
- CONT-12: Admission controls
- CONT-13: Secrets mounted with limited access

## Supply chain
- SUP-01: Dependency manifests inventoried
- SUP-02: Lockfile coverage
- SUP-03: Known vulnerability review
- SUP-04: Advisory data freshness
- SUP-05: Transitive dependency review
- SUP-06: Package source trust
- SUP-07: Dependency integrity verification
- SUP-08: Typosquat review
- SUP-09: Unused dependencies removed
- SUP-10: SBOM generation
- SUP-11: Build provenance
- SUP-12: Artifact signing or verification
- SUP-13: Update and patch ownership

## CI/CD
- CI-01: Least privilege pipeline tokens
- CI-02: Protected release branches
- CI-03: Required review
- CI-04: Untrusted pull request isolation
- CI-05: Secrets unavailable to untrusted jobs
- CI-06: Workflow action pinning
- CI-07: Artifact integrity
- CI-08: Deployment approval gates
- CI-09: Runner isolation
- CI-10: Environment separation
- CI-11: Pipeline audit logs
- CI-12: Security gate cannot silently fail
- CI-13: Rollback authorization

## Business logic
- BIZ-01: Document allowed state transitions
- BIZ-02: Reject out-of-order state changes
- BIZ-03: Enforce limits on server
- BIZ-04: Validate quantities and units
- BIZ-05: Check inventory atomically
- BIZ-06: Prevent duplicate operations
- BIZ-07: Concurrency invariants
- BIZ-08: Ownership at each step
- BIZ-09: Approval separation of duties
- BIZ-10: Time-window enforcement
- BIZ-11: Workflow cancellation rules
- BIZ-12: Audit sensitive transitions
- BIZ-13: Test failure and rollback scenarios

## Payments
- PAY-01: Server computes amount
- PAY-02: Currency validation
- PAY-03: Trusted product price lookup
- PAY-04: Webhook signature verification
- PAY-05: Webhook replay protection
- PAY-06: Idempotent transaction handling
- PAY-07: Payment confirmation server-side
- PAY-08: Order-payment association
- PAY-09: Refund permission
- PAY-10: Refund amount limits
- PAY-11: Subscription entitlement validation
- PAY-12: No sensitive card data in app logs
- PAY-13: Reconciliation of transaction states

## AI and LLM
- AI-01: Untrusted prompt data separated from instructions
- AI-02: Retrieved content treated as untrusted
- AI-03: Tool allowlists
- AI-04: Tool argument validation
- AI-05: Least privilege tool credentials
- AI-06: Approval for sensitive actions
- AI-07: Tenant-isolated retrieval
- AI-08: Sensitive output filtering
- AI-09: No secrets in system prompt
- AI-10: Token and spending limits
- AI-11: Model output treated as untrusted
- AI-12: Human review for consequential actions
- AI-13: Regression tests with synthetic prompt-injection scenarios

## Privacy and data
- PRIV-01: Personal data inventory
- PRIV-02: Purpose and minimization review
- PRIV-03: Retention policy
- PRIV-04: Deletion workflow
- PRIV-05: Export authorization
- PRIV-06: Sensitive data masking
- PRIV-07: Access logging
- PRIV-08: Consent controls where required
- PRIV-09: Third-party processor inventory
- PRIV-10: Data residency review
- PRIV-11: Nonproduction data sanitized
- PRIV-12: Backup retention aligned
- PRIV-13: Privacy incident escalation

## Files and storage
- FILE-01: Upload authorization
- FILE-02: Download authorization
- FILE-03: File size bounds
- FILE-04: Allowed file type verification
- FILE-05: Safe generated storage names
- FILE-06: Storage outside executable web root
- FILE-07: Path containment
- FILE-08: Malware review where applicable
- FILE-09: Archive expansion bounds
- FILE-10: Signed URL expiration
- FILE-11: Signed URL scope
- FILE-12: Content disposition for untrusted files
- FILE-13: Image metadata handling

## Architecture
- ARCH-01: Asset inventory
- ARCH-02: Data flow diagram
- ARCH-03: Trust boundary mapping
- ARCH-04: Threat model
- ARCH-05: Security requirements ownership
- ARCH-06: High-risk abuse-case review
- ARCH-07: Environment separation
- ARCH-08: Fail-closed design
- ARCH-09: Least privilege architecture
- ARCH-10: Service dependency failure review
- ARCH-11: Sensitive data classification
- ARCH-12: Security design review for changes
- ARCH-13: Residual risk acceptance owner

## Logging and incidents
- LOG-01: Authentication event logging
- LOG-02: Authorization denial logging
- LOG-03: Admin action audit
- LOG-04: Payment event audit
- LOG-05: Log access restriction
- LOG-06: Sensitive value redaction
- LOG-07: Log integrity controls
- LOG-08: Time synchronization
- LOG-09: Retention policy
- LOG-10: Detection alert ownership
- LOG-11: Incident response playbook
- LOG-12: Recovery communications
- LOG-13: Post-incident remediation tracking

## Availability
- AVAIL-01: Request timeout
- AVAIL-02: Upstream timeout
- AVAIL-03: Bounded retries
- AVAIL-04: Circuit breaker where useful
- AVAIL-05: Queue limits
- AVAIL-06: Worker concurrency bounds
- AVAIL-07: Memory limits
- AVAIL-08: Expensive query controls
- AVAIL-09: Per-tenant quotas
- AVAIL-10: Backpressure
- AVAIL-11: Health endpoint safe output
- AVAIL-12: Capacity and recovery planning
- AVAIL-13: Safe staging resilience test plan

## Deployment
- DEPLOY-01: Production debug disabled
- DEPLOY-02: Default accounts removed
- DEPLOY-03: Environment-specific settings
- DEPLOY-04: Secure cookie attributes
- DEPLOY-05: CORS origin policy
- DEPLOY-06: Deployment secrets separated
- DEPLOY-07: Build output reviewed
- DEPLOY-08: Public directory inventory
- DEPLOY-09: Error page redaction
- DEPLOY-10: Config drift review
- DEPLOY-11: Deployment rollback plan
- DEPLOY-12: Release version traceability
- DEPLOY-13: Production access approval

## Security verification
- TEST-01: SAST results reviewed
- TEST-02: Secret scanner coverage reviewed
- TEST-03: SCA results reviewed
- TEST-04: IaC scanner coverage reviewed
- TEST-05: Authorized staging DAST plan
- TEST-06: Role matrix regression
- TEST-07: Tenant isolation regression
- TEST-08: Session lifecycle regression
- TEST-09: Input validation regression
- TEST-10: Business invariants regression
- TEST-11: Payment sandbox regression
- TEST-12: AI safety regression
- TEST-13: Test environment cleanup

## Remediation and release
- FIX-01: Findings deduplicated
- FIX-02: Evidence and confidence recorded
- FIX-03: Severity rationale recorded
- FIX-04: Affected versions scoped
- FIX-05: Remediation owner
- FIX-06: Fix review
- FIX-07: Regression test added
- FIX-08: Retest evidence recorded
- FIX-09: Known risk acceptance documented
- FIX-10: Material coverage gaps disclosed
- FIX-11: Critical and high release blockers reviewed
- FIX-12: Report sanitized
- FIX-13: Follow-up and review date assigned
