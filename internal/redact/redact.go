// Package redact masks secrets in evidence strings. It is applied when findings are created and
// again at every egress point (API responses, exports, logs) as defence in depth.
package redact

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// MaxEvidence is the maximum evidence length (runes) kept after redaction.
const MaxEvidence = 200

const mask = "[REDACTED]"

var patterns = []*regexp.Regexp{
	// PEM private key blocks (single or multi-line) and their headers.
	regexp.MustCompile(`(?s)-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----.*?(-----END ([A-Z0-9 ]*)PRIVATE KEY-----|$)`),
	// Assignments of secret-ish keys: password=..., "token": "...", secret: ...
	regexp.MustCompile(`(?i)((?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|auth|credential|pwd)["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;}{)]+)`),
	// Authorization headers / bearer tokens.
	regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*`),
	regexp.MustCompile(`(?i)(basic\s+)[A-Za-z0-9+/]{8,}=*`),
	// JWT
	regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}`),
	// AWS access key id, GitHub tokens, Slack tokens, generic sk- keys
	regexp.MustCompile(`\b(AKIA|ASIA)[A-Z0-9]{16}\b`),
	regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`),
	regexp.MustCompile(`\bxox[abpsr]-[A-Za-z0-9-]{10,}\b`),
	regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}\b`),
	// URL embedded credentials: scheme://user:pass@host
	regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)[^@\s/]+(@)`),
	// Long hex strings (keys, digests used as keys) >= 32 hex chars.
	regexp.MustCompile(`\b[0-9a-fA-F]{32,}\b`),
	// Long base64 blobs >= 40 chars (key material, certificates bodies).
	regexp.MustCompile(`[A-Za-z0-9+/]{40,}={0,2}`),
}

var reCodeExpr = regexp.MustCompile(`^(?:[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+(?:\(.*)?|[A-Za-z_][A-Za-z0-9_]*\(.*|[0-9]+|true|false|null|None|nil)$`)

// Evidence redacts secrets from a single evidence snippet and bounds its length.
func Evidence(s string) string {
	s = strings.ReplaceAll(s, "\t", " ")
	s = strings.TrimSpace(s)
	s = String(s)
	// collapse internal whitespace runs
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > MaxEvidence {
		r := []rune(s)
		s = string(r[:MaxEvidence]) + "…"
	}
	return s
}

// String redacts secrets in arbitrary text without truncation.
func String(s string) string {
	if s == "" {
		return s
	}
	for i, re := range patterns {
		switch i {
		case 0:
			s = re.ReplaceAllStringFunc(s, func(m string) string {
				sub := re.FindStringSubmatch(m)
				return "-----BEGIN " + sub[1] + "PRIVATE KEY----- " + mask
			})
		case 1:
			s = re.ReplaceAllStringFunc(s, func(m string) string {
				sub := re.FindStringSubmatch(m)
				v := sub[2]
				if !(strings.HasPrefix(v, "\"") || strings.HasPrefix(v, "'")) && reCodeExpr.MatchString(v) {
					return m // a code expression (call/member access/number), not a literal secret
				}
				return sub[1] + mask
			})
		case 2, 3:
			s = re.ReplaceAllString(s, "${1}"+mask)
		case 9:
			s = re.ReplaceAllString(s, "${1}"+mask+"${2}")
		case 11:
			s = re.ReplaceAllStringFunc(s, func(m string) string {
				if strings.HasSuffix(m, "=") || (strings.ContainsAny(m, "0123456789") && strings.ToLower(m) != m && strings.ToUpper(m) != m) {
					return mask
				}
				return m
			})
		default:
			s = re.ReplaceAllString(s, mask)
		}
	}
	return s
}

// ContainsSecret is a conservative check used by tests and the egress guard.
func ContainsSecret(s string) bool {
	return String(s) != s
}

// SanitizeOrigin strips credentials, query and fragment from a remote URL for display/storage.
func SanitizeOrigin(raw string) string {
	raw = strings.TrimSpace(raw)
	if i := strings.Index(raw, "://"); i >= 0 {
		rest := raw[i+3:]
		if at := strings.LastIndex(strings.SplitN(rest, "/", 2)[0], "@"); at >= 0 {
			rest = rest[at+1:]
		}
		raw = raw[:i+3] + rest
	}
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	return raw
}

var reLiteral = regexp.MustCompile(`"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|\{\s*(?:\(byte\)\s*)?-?(?:0x)?[0-9A-Fa-f]+[^}]*\}|\[\s*(?:0x)?[0-9A-Fa-f]+\s*(?:,\s*(?:0x)?[0-9A-Fa-f]+\s*)+\]`)

// Literals masks every quoted string and numeric array initialiser in s. It is applied to evidence of rules
// whose matched text is itself secret material (hardcoded keys and IVs).
func Literals(s string) string {
	return reLiteral.ReplaceAllString(s, "[REDACTED]")
}
