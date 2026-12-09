// Package policy evaluates organisational policies (YAML) against findings. Policies are an organisation's
// own requirements and are kept separate from the official standards referenced by rules.
package policy

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/kaanbozbek/ciphersight/internal/catalog"
	"github.com/kaanbozbek/ciphersight/internal/domain"
)

// Constraints are the policy knobs.
type Constraints struct {
	FailOnSeverity             string   `yaml:"fail_on_severity" json:"fail_on_severity"`
	MinRSABits                 int      `yaml:"min_rsa_bits" json:"min_rsa_bits"`
	MinTLSVersion              string   `yaml:"min_tls_version" json:"min_tls_version"`
	RequiredECCurves           []string `yaml:"required_ec_curves" json:"required_ec_curves"`
	ForbiddenAlgorithms        []string `yaml:"forbidden_algorithms" json:"forbidden_algorithms"`
	ForbiddenInSecurityContext []string `yaml:"forbidden_in_security_context" json:"forbidden_in_security_context"`
	ForbidCertValidationBypass bool     `yaml:"forbid_cert_validation_bypass" json:"forbid_cert_validation_bypass"`
	ForbidPrivateKeys          bool     `yaml:"forbid_private_keys" json:"forbid_private_keys"`
	PQCVulnerable              string   `yaml:"pqc_vulnerable" json:"pqc_vulnerable"` // report | fail
	IgnoreScopes               []string `yaml:"ignore_scopes" json:"ignore_scopes"`
	GateNewOnly                bool     `yaml:"gate_new_only" json:"gate_new_only"`
	MinPQCParamSet             string   `yaml:"min_mlkem_param_set,omitempty" json:"min_mlkem_param_set,omitempty"`
}

// Exception suppresses matching findings until it expires.
type Exception struct {
	ID          string `yaml:"id" json:"id"`
	RuleID      string `yaml:"rule_id,omitempty" json:"rule_id,omitempty"`
	Fingerprint string `yaml:"fingerprint,omitempty" json:"fingerprint,omitempty"`
	PathGlob    string `yaml:"path_glob,omitempty" json:"path_glob,omitempty"`
	Reason      string `yaml:"reason" json:"reason"`
	Expires     string `yaml:"expires" json:"expires"` // YYYY-MM-DD (required)
	Owner       string `yaml:"owner,omitempty" json:"owner,omitempty"`
}

// Policy is an organisational policy document.
type Policy struct {
	ID          string      `yaml:"id" json:"id"`
	Version     int         `yaml:"version" json:"version"`
	Name        string      `yaml:"name" json:"name"`
	Description string      `yaml:"description" json:"description"`
	Kind        string      `yaml:"kind" json:"kind"` // builtin | custom
	Scope       Scope       `yaml:"scope" json:"scope"`
	Constraints Constraints `yaml:"constraints" json:"constraints"`
	Exceptions  []Exception `yaml:"exceptions" json:"exceptions"`
	Notes       []string    `yaml:"notes" json:"notes"`
	Source      string      `yaml:"-" json:"source"`
}

// Scope limits where a policy applies.
type Scope struct {
	Repositories []string `yaml:"repositories" json:"repositories"`
	Paths        []string `yaml:"paths" json:"paths"`
}

var reID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

// Parse decodes and validates a policy.
func Parse(b []byte, source string) (*Policy, error) {
	var p Policy
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	p.Source = source
	return &p, p.Validate()
}

// Validate checks policy consistency.
func (p *Policy) Validate() error {
	var errs []error
	if !reID.MatchString(p.ID) {
		errs = append(errs, fmt.Errorf("policy id %q invalid", p.ID))
	}
	if p.Version < 1 {
		errs = append(errs, fmt.Errorf("policy %s: version must be >= 1", p.ID))
	}
	c := p.Constraints
	if c.FailOnSeverity != "" && c.FailOnSeverity != "none" && !domain.ValidSeverity(domain.Severity(c.FailOnSeverity)) {
		errs = append(errs, fmt.Errorf("policy %s: invalid fail_on_severity %q", p.ID, c.FailOnSeverity))
	}
	if c.MinTLSVersion != "" {
		if fam, _ := catalog.NormalizeTLSVersion(c.MinTLSVersion); fam == "" {
			errs = append(errs, fmt.Errorf("policy %s: invalid min_tls_version %q", p.ID, c.MinTLSVersion))
		}
	}
	for _, cv := range c.RequiredECCurves {
		if catalog.NormalizeCurve(cv) == "" {
			errs = append(errs, fmt.Errorf("policy %s: unknown curve %q", p.ID, cv))
		}
	}
	if c.PQCVulnerable != "" && c.PQCVulnerable != "report" && c.PQCVulnerable != "fail" {
		errs = append(errs, fmt.Errorf("policy %s: pqc_vulnerable must be report|fail", p.ID))
	}
	ids := map[string]bool{}
	for _, e := range p.Exceptions {
		if e.ID == "" || ids[e.ID] {
			errs = append(errs, fmt.Errorf("policy %s: exception id missing or duplicate", p.ID))
		}
		ids[e.ID] = true
		if strings.TrimSpace(e.Reason) == "" {
			errs = append(errs, fmt.Errorf("policy %s: exception %s needs a reason", p.ID, e.ID))
		}
		if _, err := time.Parse("2006-01-02", e.Expires); err != nil {
			errs = append(errs, fmt.Errorf("policy %s: exception %s needs expires: YYYY-MM-DD", p.ID, e.ID))
		}
		if e.RuleID == "" && e.Fingerprint == "" && e.PathGlob == "" {
			errs = append(errs, fmt.Errorf("policy %s: exception %s must match on rule_id, fingerprint or path_glob", p.ID, e.ID))
		}
	}
	return errors.Join(errs...)
}

// LoadFile reads a policy from disk.
func LoadFile(p string) (*Policy, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	return Parse(b, p)
}

// LoadDir loads all *.yaml policies from an fs.
func LoadDir(fsys fs.FS, kind string) ([]*Policy, error) {
	ms, err := fs.Glob(fsys, "*.yaml")
	if err != nil {
		return nil, err
	}
	sort.Strings(ms)
	var out []*Policy
	for _, m := range ms {
		b, err := fs.ReadFile(fsys, m)
		if err != nil {
			return nil, err
		}
		p, err := Parse(b, path.Base(m))
		if err != nil {
			return nil, err
		}
		if p.Kind == "" {
			p.Kind = kind
		}
		out = append(out, p)
	}
	return out, nil
}

// Result of evaluating a policy.
type Result struct {
	PolicyID          string                   `json:"policy_id"`
	PolicyVersion     int                      `json:"policy_version"`
	Outcome           string                   `json:"outcome"` // pass | fail
	GateScope         string                   `json:"gate_scope"`
	Violations        int                      `json:"violations"`
	FailingFindings   []string                 `json:"failing_findings"` // fingerprints
	Suppressed        int                      `json:"suppressed"`
	ExpiredExceptions []string                 `json:"expired_exceptions"`
	Exceptions        []domain.PolicyException `json:"-"`
}

func globMatch(glob, p string) bool {
	re := "^" + strings.NewReplacer(`\*\*/`, `(.*/)?`, `\*\*`, `.*`, `\*`, `[^/]*`, `\?`, `[^/]`).Replace(regexp.QuoteMeta(glob)) + "$"
	ok, _ := regexp.MatchString(re, p)
	return ok
}

// ExceptionsFrom converts policy-file exceptions to domain exceptions.
func (p *Policy) ExceptionsFrom() []domain.PolicyException {
	var out []domain.PolicyException
	for _, e := range p.Exceptions {
		t, err := time.Parse("2006-01-02", e.Expires)
		var exp *time.Time
		if err == nil {
			exp = &t
		}
		out = append(out, domain.PolicyException{ID: e.ID, PolicyID: p.ID, RuleID: e.RuleID, Fingerprint: e.Fingerprint, PathGlob: e.PathGlob,
			Reason: e.Reason, ExpiresAt: exp, CreatedBy: e.Owner, Source: "policy-file"})
	}
	return out
}

func matches(ex domain.PolicyException, f *domain.Finding, repoID string) bool {
	if ex.RepoID != "" && ex.RepoID != repoID {
		return false
	}
	if ex.RuleID != "" && ex.RuleID != f.RuleID {
		return false
	}
	if ex.Fingerprint != "" && ex.Fingerprint != f.Fingerprint {
		return false
	}
	if ex.PathGlob != "" && !globMatch(ex.PathGlob, f.Location.Path) {
		return false
	}
	return true
}

// Violations computes policy violations for one finding (ignoring exceptions).
func (p *Policy) ViolationsFor(f *domain.Finding) []domain.PolicyViolation {
	c := p.Constraints
	for _, s := range c.IgnoreScopes {
		if string(f.Scope) == s {
			return nil
		}
	}
	if len(p.Scope.Paths) > 0 {
		in := false
		for _, g := range p.Scope.Paths {
			if globMatch(g, f.Location.Path) {
				in = true
			}
		}
		if !in {
			return nil
		}
	}
	var v []domain.PolicyViolation
	add := func(con, msg string) {
		v = append(v, domain.PolicyViolation{PolicyID: p.ID, Constraint: con, Message: msg})
	}
	if c.FailOnSeverity != "" && c.FailOnSeverity != "none" && f.Severity != domain.SeverityUnknown &&
		domain.SeverityRank(f.Severity) >= domain.SeverityRank(domain.Severity(c.FailOnSeverity)) {
		add("fail_on_severity", fmt.Sprintf("classical severity %s >= %s", f.Severity, c.FailOnSeverity))
	}
	fam := f.Facts["family"]
	if c.MinRSABits > 0 && fam == "rsa" && f.KeyBitsKnown && f.KeyBits < c.MinRSABits {
		add("min_rsa_bits", fmt.Sprintf("RSA-%d below organisational minimum %d", f.KeyBits, c.MinRSABits))
	}
	if c.MinTLSVersion != "" && (fam == "tls" || fam == "ssl") && f.Facts["protocol_version"] != "" {
		mf, mv := catalog.NormalizeTLSVersion(c.MinTLSVersion)
		if catalog.TLSRank(fam, f.Facts["protocol_version"]) < catalog.TLSRank(mf, mv) && f.Operation == domain.OpProtocol {
			add("min_tls_version", fmt.Sprintf("allows %s %s; policy minimum is %s %s", strings.ToUpper(fam), f.Facts["protocol_version"], strings.ToUpper(mf), mv))
		}
	}
	if len(c.RequiredECCurves) > 0 {
		switch fam {
		case "ec", "ecdsa", "ecdh", "x25519", "ed25519":
			cv := f.Facts["curve"]
			if cv != "" {
				ok := false
				for _, rc := range c.RequiredECCurves {
					if catalog.NormalizeCurve(rc) == cv {
						ok = true
					}
				}
				if !ok {
					add("required_ec_curves", fmt.Sprintf("curve %s not in organisational allow-list %v", cv, c.RequiredECCurves))
				}
			}
		}
	}
	for _, a := range c.ForbiddenAlgorithms {
		if strings.EqualFold(a, f.Algorithm) {
			add("forbidden_algorithms", f.Algorithm+" is forbidden by policy")
		}
	}
	for _, a := range c.ForbiddenInSecurityContext {
		if strings.EqualFold(a, f.Algorithm) && f.Usage != "checksum" {
			add("forbidden_in_security_context", f.Algorithm+" is forbidden for security purposes (usage: "+f.Usage+")")
		}
	}
	if c.ForbidCertValidationBypass && f.Operation == domain.OpCertValidation {
		add("forbid_cert_validation_bypass", "certificate/hostname verification bypass")
	}
	if c.ForbidPrivateKeys && f.Operation == domain.OpKeyMaterial && (f.RuleID == "CL-KEY-001" || f.RuleID == "CL-K8S-SECRET-002") {
		add("forbid_private_keys", "private key material committed to the repository")
	}
	if c.PQCVulnerable == "fail" && f.PQCStatus == domain.PQCVulnerable {
		add("pqc_vulnerable", "quantum-vulnerable algorithm not allowed by policy")
	}
	if c.MinPQCParamSet != "" && fam == "mlkem" && f.Facts["param_set"] != "" && f.Facts["param_set"] < c.MinPQCParamSet && len(f.Facts["param_set"]) <= len(c.MinPQCParamSet) {
		add("min_mlkem_param_set", "ML-KEM-"+f.Facts["param_set"]+" below ML-KEM-"+c.MinPQCParamSet)
	}
	return v
}

// Evaluate applies exceptions and violations to findings in place and returns the gate result.
// isGated selects which findings count for the gate (e.g. only new findings for PR gates).
func (p *Policy) Evaluate(findings []domain.Finding, extra []domain.PolicyException, repoID string, now time.Time, isGated func(*domain.Finding) bool) Result {
	res := Result{PolicyID: p.ID, PolicyVersion: p.Version, Outcome: "pass", GateScope: "all", FailingFindings: []string{}, ExpiredExceptions: []string{}}
	if p.Constraints.GateNewOnly {
		res.GateScope = "new"
	}
	exs := append(p.ExceptionsFrom(), extra...)
	res.Exceptions = exs
	for _, e := range exs {
		if e.RevokedAt == nil && e.ExpiresAt != nil && !now.Before(*e.ExpiresAt) {
			res.ExpiredExceptions = append(res.ExpiredExceptions, e.ID)
		}
	}
	for i := range findings {
		f := &findings[i]
		f.Violations = p.ViolationsFor(f)
		if f.Violations == nil {
			f.Violations = []domain.PolicyViolation{}
		}
		for _, e := range exs {
			if e.PolicyID != "" && e.PolicyID != p.ID {
				continue
			}
			if e.Active(now) && matches(e, f, repoID) {
				f.Suppressed = true
				f.SuppressedReason = fmt.Sprintf("exception %s: %s", e.ID, e.Reason)
				if e.ExpiresAt != nil {
					f.SuppressedReason += " (expires " + e.ExpiresAt.Format("2006-01-02") + ")"
				}
				break
			}
		}
		if f.Suppressed {
			res.Suppressed++
			continue
		}
		if len(f.Violations) == 0 {
			continue
		}
		res.Violations++
		if isGated == nil || isGated(f) {
			res.FailingFindings = append(res.FailingFindings, f.Fingerprint)
		}
	}
	if len(res.FailingFindings) > 0 {
		res.Outcome = "fail"
	}
	return res
}
