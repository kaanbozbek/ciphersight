# ADR-0004: Layered detection with honest confidence

Status: accepted (2026-12)

## Context
Full semantic analysis for every language would need per-language compilers or tree-sitter (CGO). Pure regex
scanning produces noise and false certainty.

## Decision
Four layers, each with a fixed confidence ceiling:

| Layer | Languages / formats | Confidence |
|---|---|---|
| Go AST (`go/parser`, import aliases, constants) | Go | high |
| Structural parsers | Kubernetes/cert-manager/OpenShift/Istio/Ansible YAML, X.509/PEM/DER, SSH keys, sshd/ssh config | high |
| Lexical rules on comment-stripped source with constant resolution | Java/Kotlin, Python, JS/TS, C#/.NET, C/C++, Rust, PHP, Ruby, shell/CI, configs | medium |
| Bare-word fallback | other text files (Swift, Perl, Lua, …) | low (severity capped at medium) |

Tree-sitter is deferred. Every finding carries its detection method and confidence; coverage lists which
analyzers ran and which files were unsupported.

## Consequences
+ No CGO; predictable performance; rules are data (YAML) with mandatory inline tests.
− Data flow across files/functions is not tracked (a key size passed through variables may stay `unknown`).
