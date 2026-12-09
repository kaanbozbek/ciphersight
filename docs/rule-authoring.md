# Writing rules

Rules are YAML files in `rules/` (embedded into the binary). A custom pack can be loaded with
`--rules-dir DIR` (CLI) — the directory needs `rulepack.yaml`, `references.yaml` and `*.rules.yaml`.

```yaml
rules:
  - id: CL-PY-RSA-001                 # ^CL-[A-Z0-9]+(-[A-Z0-9]+)*-\d{3}$
    title: RSA key generation (Python)
    description: What is matched and why it matters.
    category: asymmetric              # asymmetric | symmetric | hash | mac | password | protocol | certificate | platform | pqc
    languages: [python]               # see docs/coverage.md; "any" for structural analyzers
    matcher:
      type: regex                     # regex | go-ast | builtin
      require_any: ['cryptography']   # optional: file must contain one of these first
      context: ''                     # optional: regex that must match within ±3 lines
      patterns:                       # ordered; first match per line wins
        - 'rsa\.generate_private_key\s*\([^)]*?key_size\s*=\s*(?P<bits>[\w.]+)'
    algorithm: RSA                    # literal or ${capture}
    key_bits: "${bits}"               # constants are resolved in the same file; unresolved → unknown
    curve: "${curve}"
    mode: "${mode}"
    iterations: "${iter}"
    defaults: {curve: NIST192p}       # documented library defaults when a capture is absent
    algorithm_only: false             # true: inventory evidence without parameters (no severity guess)
    operation: key_generation         # or auto
    severity: auto                    # auto = catalog + context; or a fixed level
    pqc_status: auto
    confidence: medium                # ceiling for this rule
    remediation: Use >= 3072-bit keys for new deployments; plan PQC migration.
    references: [nist-sp-800-131a-r2, nist-ir-8547]   # keys from references.yaml
    version: 1
    tests:                            # REQUIRED: at least one positive and one negative
      positive:
        - file: keys.py
          content: |
            k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
          expect_key_bits: 1024
          expect_severity: high
          expect_pqc: vulnerable
      negative:
        - file: a.py
          content: |
            # rsa.generate_private_key(key_size=1024) in a comment is not code
```

Capture names with special meaning: `alg`, `bits`, `curve`, `mode`, `iter`, `hash`, `version`,
`protocols` (TLS version lists), `ciphers` (cipher strings), `groups` (key-exchange group lists),
`disabled` (Java disabled-algorithm lists).

Expectations: `expect_algorithm`, `expect_parameter` (substring), `expect_key_bits`, `expect_severity`,
`expect_pqc`. Run `ciphersight rules test` (or `make rules-test`); CI fails on any failing rule test.

Guidelines:

* Match API shapes, not bare words; comments are stripped before matching.
* Never assert a vulnerability the code does not show (e.g. CBC without integrity context).
* Prefer `algorithm_only: true` for library-import evidence; let the catalog decide severity from parameters.
* Keep test content synthetic: no real hostnames, keys or organisation names.
* Bump `rulepack.yaml` `version` (CalVer) with every rule change.
