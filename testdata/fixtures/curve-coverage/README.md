# Curve / scheme coverage fixture

Synthetic snippets (not runnable programs) that exercise the elliptic-curve, national and pairing-curve
terms from the coverage matrix in `docs/coverage.md` across Java, Python, .NET, C/C++, JavaScript and
configuration files. `internal/app/coverage_test.go` asserts the expected findings.

Certificates and keys under `config/certs/` are synthetic and self-signed (`O=CipherSight Synthetic Fixture`,
`*.fixture.invalid`); their private keys were discarded at generation time.
