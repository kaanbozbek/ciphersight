// Package risk applies contextual adjustments (scope, usage purpose, integrity context, detection
// confidence) on top of the catalog's baseline assessment. Unknown risk is surfaced, never hidden.
package risk

import (
	"path"
	"regexp"
	"strings"

	"github.com/kaanbozbek/ciphersight/internal/domain"
)

var (
	testSegs    = map[string]bool{"test": true, "tests": true, "__tests__": true, "spec": true, "specs": true, "testdata": true, "fixtures": true, "fixture": true, "mocks": true, "mock": true, "testing": true, "e2e": true}
	docsSegs    = map[string]bool{"docs": true, "doc": true, "documentation": true}
	exampleSegs = map[string]bool{"examples": true, "samples": true}
	vendorSegs  = map[string]bool{"vendor": true, "third_party": true, "thirdparty": true, "external": true, "node_modules": true}
	testFile    = regexp.MustCompile(`(?i)(_test\.go|^test_.*\.py|_test\.py|^conftest\.py|\.(test|spec)\.[jt]sx?|Tests?\.(java|kt)|IT\.java)$`)
)

// Scope classifies a repository path.
func Scope(p string) domain.Scope {
	segs := strings.Split(strings.ToLower(path.Dir(p)), "/")
	for _, s := range segs {
		switch {
		case vendorSegs[s]:
			return domain.ScopeVendor
		case testSegs[s]:
			return domain.ScopeTest
		}
	}
	if testFile.MatchString(path.Base(p)) {
		return domain.ScopeTest
	}
	for i, s := range segs {
		switch {
		case docsSegs[s]:
			return domain.ScopeDocs
		case exampleSegs[s]:
			return domain.ScopeExample
		case i == 0 && (s == "example" || s == "sample"):
			// only a top-level example/ dir; Java packages like com/example are production code
			return domain.ScopeExample
		}
	}
	switch strings.ToLower(path.Ext(p)) {
	case ".md", ".rst", ".adoc", ".txt":
		return domain.ScopeDocs
	}
	return domain.ScopeProduction
}

var (
	rePassword = regexp.MustCompile(`(?i)passw(or)?d|passwd|\bpwd\b|credential|hash_?pass|user_?pass|login`)
	reChecksum = regexp.MustCompile(`(?i)checksum|etag|cache_?key|cachekey|\bcache\b|fingerprint|dedup|content_?hash|file_?hash|md5sum|sha1sum|digest of (the )?file|non-?security|not for security|usedforsecurity\s*=\s*False|gravatar|partition|shard|bucket`)
	reSecurity = regexp.MustCompile(`(?i)\bsign|signature|verif|hmac|token|\bauth|nonce|session|secret|integrity|tamper|\bmac\b|certificate|jwt`)
	reMAC      = regexp.MustCompile(`(?i)\bhmac\b|hmac\.|Mac\.getInstance|createHmac|\bpoly1305\b|encrypt_?then_?mac|\.Sum\(nil\)\s*.*hmac|crypto/hmac`)
)

// Usage determines the purpose of a hash from a rule hint and nearby source context.
func Usage(hint, window string) string {
	if hint != "" {
		return hint
	}
	switch {
	case rePassword.MatchString(window):
		return "password"
	case reChecksum.MatchString(window):
		return "checksum"
	case reSecurity.MatchString(window):
		return "security"
	}
	return "unknown"
}

// HasMAC reports whether the file shows MAC/integrity primitives (used to contextualise CBC/CTR).
func HasMAC(content string) bool { return reMAC.MatchString(content) }

// Input for contextual adjustment.
type Input struct {
	Severity   domain.Severity
	Scope      domain.Scope
	Confidence domain.Confidence
	Family     string
	Mode       string
	FileHasMAC bool
}

// Adjust returns the contextualised severity plus rationale lines.
func Adjust(in Input) (domain.Severity, []string) {
	sev := in.Severity
	var why []string
	if (in.Mode == "CBC" || in.Mode == "CTR" || in.Mode == "CFB" || in.Mode == "OFB") && in.FileHasMAC && sev == domain.SeverityUnknown {
		sev = domain.SeverityLow
		why = append(why, "A MAC/HMAC is used in the same file; integrity protection is likely (not verified).")
	}
	switch in.Scope {
	case domain.ScopeTest, domain.ScopeDocs, domain.ScopeExample:
		if domain.SeverityRank(sev) > domain.SeverityRank(domain.SeverityInfo) {
			why = append(why, "Located in "+string(in.Scope)+" scope: not treated as production risk (classical severity reduced to info; PQC status kept for inventory).")
			sev = domain.SeverityInfo
		}
	case domain.ScopeVendor:
		if domain.SeverityRank(sev) > domain.SeverityRank(domain.SeverityLow) && sev != domain.SeverityUnknown {
			why = append(why, "Located in vendored/third-party code: capped at low; remediate by upgrading the dependency.")
			sev = domain.SeverityLow
		}
	}
	if in.Confidence == domain.ConfidenceLow && domain.SeverityRank(sev) > domain.SeverityRank(domain.SeverityMedium) {
		why = append(why, "Regex-only (low confidence) detection: severity capped at medium until verified.")
		sev = domain.SeverityMedium
	}
	return sev, why
}
