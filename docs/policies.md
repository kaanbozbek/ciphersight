# Policies

A policy is an **organisational decision** about what fails a gate. It is deliberately separate from the
algorithm catalog (what is weak today, what is quantum-vulnerable) and from the cited standards: requiring
"P-384 only" is an organisation's choice, not a NIST requirement.

Built-in policies live in `policies/` and are embedded: `default` and the synthetic example `org-pqc-strict`.
Add your own with `--policies-dir` (server) or `--policy path/to/file.yaml` (CLI).

## Schema

```yaml
id: payments-baseline          # unique id, [a-z0-9-]
version: 3                     # bump on change; recorded with every scan result
name: Payments baseline
description: What this policy is for.
kind: custom
scope:
  repositories: ["*"]          # informational in this release: a policy applies wherever it is selected
  paths: []                    # optional path globs the policy applies to
constraints:
  fail_on_severity: high       # critical | high | medium | low — gate on classical severity at or above
  min_rsa_bits: 3072
  min_tls_version: "1.2"
  required_ec_curves: [P-256, P-384]   # optional allow-list of curves
  forbidden_algorithms: [DES, 3DES, RC4, RC2, MD4]
  forbidden_in_security_context: [MD5, SHA-1]   # allowed for checksums, not for security usage
  forbid_cert_validation_bypass: true
  forbid_private_keys: true
  pqc_vulnerable: report       # report | fail — fail only if you have a dated PQC mandate
  min_mlkem_param_set: "768"   # optional
  ignore_scopes: [test, docs, example]
  gate_new_only: true          # PR/diff gates fail only on NEW findings
exceptions:
  - id: EX-2026-014
    rule_id: CL-JAVA-CIPHER-001          # and/or fingerprint, path_glob
    path_glob: "legacy/partner/**"
    reason: Partner integration still requires 3DES; decommission tracked in MIGR-77.
    expires: "2027-03-31"                # required; expired exceptions stop applying and are flagged
    owner: payments-platform
notes:
  - Free-text notes shown in the UI.
```

Validation rejects unknown keys, exceptions without `reason` or `expires`, and invalid dates.

## Exceptions from the UI

The finding drawer can create an exception for one finding (reason and expiry required). UI exceptions are
stored in the database, apply on the next evaluation, are listed under **Policies → Exceptions**, can be
revoked, and every create/revoke is written to the audit log (`GET /api/v1/audit`).

## Gate semantics

* `scan --policy X` evaluates all active findings of the snapshot (exit 1 on fail).
* `diff --base A --head B` evaluates only findings that are new in B (`gate_new_only` semantics), so legacy
  debt does not block unrelated pull requests; renamed files keep their identity.
* Suppressed findings (active exception) and findings in `ignore_scopes` never fail a gate but stay visible.
