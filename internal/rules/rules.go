// Package rules defines the versioned YAML rule schema, loads and validates rule packs.
package rules

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/kaanbozbek/ciphersight/internal/domain"
)

// Matcher types.
const (
	MatcherRegex   = "regex"
	MatcherGoAST   = "go-ast"
	MatcherBuiltin = "builtin"
)

// FieldMatch matches a struct field in a Go composite literal or assignment.
type FieldMatch struct {
	Name   string   `yaml:"name" json:"name"`     // e.g. crypto/tls.Config.InsecureSkipVerify
	Equals []string `yaml:"equals" json:"equals"` // literal or resolved selector values, e.g. "true", "crypto/tls.VersionTLS10"
}

// Matcher describes how a rule detects usage.
type Matcher struct {
	Type string `yaml:"type" json:"type"`
	// regex
	Patterns   []string `yaml:"patterns,omitempty" json:"patterns,omitempty"`
	RequireAny []string `yaml:"require_any,omitempty" json:"require_any,omitempty"` // file must also match one (e.g. import)
	Context    string   `yaml:"context,omitempty" json:"context,omitempty"`         // optional regex evaluated on a window around the match; if set it must match
	// go-ast
	Calls     []string     `yaml:"calls,omitempty" json:"calls,omitempty"` // fully-qualified pkg.Func
	Refs      []string     `yaml:"refs,omitempty" json:"refs,omitempty"`   // fully-qualified pkg.Ident (non-call references)
	Fields    []FieldMatch `yaml:"fields,omitempty" json:"fields,omitempty"`
	BitsArg   *int         `yaml:"bits_arg,omitempty" json:"bits_arg,omitempty"`
	IterArg   *int         `yaml:"iter_arg,omitempty" json:"iter_arg,omitempty"`
	CurveFrom []string     `yaml:"curve_arg_refs,omitempty" json:"curve_arg_refs,omitempty"`
	Imports   []string     `yaml:"imports,omitempty" json:"imports,omitempty"` // import paths (prefix match with trailing /...)
	// builtin
	Analyzer string `yaml:"analyzer,omitempty" json:"analyzer,omitempty"`

	compiled   []*regexp.Regexp
	requireAny []*regexp.Regexp
	context    *regexp.Regexp
}

// Compiled returns compiled regex patterns.
func (m *Matcher) Compiled() []*regexp.Regexp { return m.compiled }

// RequireAnyCompiled returns compiled file-level prerequisites.
func (m *Matcher) RequireAnyCompiled() []*regexp.Regexp { return m.requireAny }

// ContextCompiled returns the compiled context regex, if any.
func (m *Matcher) ContextCompiled() *regexp.Regexp { return m.context }

// TestCase is an inline positive/negative example.
type TestCase struct {
	File    string `yaml:"file" json:"file"`
	Content string `yaml:"content" json:"content"`
	// Optional expectations for positive cases
	ExpectAlgorithm string `yaml:"expect_algorithm,omitempty" json:"expect_algorithm,omitempty"`
	ExpectSeverity  string `yaml:"expect_severity,omitempty" json:"expect_severity,omitempty"`
	ExpectPQC       string `yaml:"expect_pqc,omitempty" json:"expect_pqc,omitempty"`
	ExpectKeyBits   int    `yaml:"expect_key_bits,omitempty" json:"expect_key_bits,omitempty"`
	ExpectParameter string `yaml:"expect_parameter,omitempty" json:"expect_parameter,omitempty"`
}

// Tests groups inline rule tests.
type Tests struct {
	Positive []TestCase `yaml:"positive" json:"positive"`
	Negative []TestCase `yaml:"negative" json:"negative"`
}

// Rule is a single detection rule.
type Rule struct {
	ID          string   `yaml:"id" json:"id"`
	Title       string   `yaml:"title" json:"title"`
	Description string   `yaml:"description" json:"description"`
	Category    string   `yaml:"category" json:"category"`
	Languages   []string `yaml:"languages" json:"languages"`
	Matcher     Matcher  `yaml:"matcher" json:"matcher"`
	// Templates: may reference named regex captures ${alg} ${bits} ${curve} ${mode} ${version} ${iter} ${hash}
	Algorithm  string `yaml:"algorithm" json:"algorithm"`
	Curve      string `yaml:"curve,omitempty" json:"curve,omitempty"`
	KeyBits    string `yaml:"key_bits,omitempty" json:"key_bits,omitempty"`
	Mode       string `yaml:"mode,omitempty" json:"mode,omitempty"`
	Iterations string `yaml:"iterations,omitempty" json:"iterations,omitempty"`
	Hash       string `yaml:"hash,omitempty" json:"hash,omitempty"`
	Usage      string `yaml:"usage,omitempty" json:"usage,omitempty"` // hint: checksum | password | security | signature
	// DefaultMode applies when an API defaults to a mode (e.g. Java Cipher.getInstance("AES") -> ECB with SunJCE).
	DefaultMode string `yaml:"default_mode,omitempty" json:"default_mode,omitempty"`
	// AlgorithmOnly marks identifiers that name an algorithm preference (e.g. SSH/JOSE names) where the key
	// size is defined by the keys in use: unknown key size is then reported as info, not unknown severity.
	AlgorithmOnly bool `yaml:"algorithm_only,omitempty" json:"algorithm_only,omitempty"`
	// MaskLiterals replaces every string literal and byte-array initialiser in the evidence with [REDACTED]
	// (used by rules whose match is itself a secret, e.g. hardcoded keys).
	MaskLiterals bool `yaml:"mask_literals,omitempty" json:"mask_literals,omitempty"`
	// Defaults supply capture values when absent (e.g. a provider's documented default key size).
	Defaults map[string]string `yaml:"defaults,omitempty" json:"defaults,omitempty"`
	// Resolve maps a capture name to a file-level regex (one group) used when the capture is missing.
	Resolve    map[string]string `yaml:"resolve,omitempty" json:"resolve,omitempty"`
	Operation  string            `yaml:"operation" json:"operation"`   // auto or domain.Operation
	Severity   string            `yaml:"severity" json:"severity"`     // auto or domain.Severity
	PQCStatus  string            `yaml:"pqc_status" json:"pqc_status"` // auto or domain.PQCStatus
	Confidence string            `yaml:"confidence" json:"confidence"`
	// Remediation is a short, rule-specific hint; migration intelligence adds structured guidance.
	Remediation string   `yaml:"remediation" json:"remediation"`
	References  []string `yaml:"references" json:"references"`
	Version     int      `yaml:"version" json:"version"`
	Tests       Tests    `yaml:"tests" json:"tests"`
	Source      string   `yaml:"-" json:"source"`
}

// AppliesTo reports whether the rule targets the language.
func (r *Rule) AppliesTo(lang string) bool {
	for _, l := range r.Languages {
		if l == lang || l == "any" {
			return true
		}
		if l == "javascript" && lang == "typescript" {
			return true
		}
	}
	return false
}

// Pack is a loaded, validated set of rules.
type Pack struct {
	Version    string                      `json:"version"`
	Rules      []*Rule                     `json:"rules"`
	References map[string]domain.Reference `json:"references"`
	byID       map[string]*Rule
}

// Get returns a rule by ID.
func (p *Pack) Get(id string) *Rule { return p.byID[id] }

// ResolveRefs maps reference keys to Reference objects.
func (p *Pack) ResolveRefs(keys []string) []domain.Reference {
	out := make([]domain.Reference, 0, len(keys))
	for _, k := range keys {
		if r, ok := p.References[k]; ok {
			out = append(out, r)
		}
	}
	return out
}

type packMeta struct {
	Version string `yaml:"version"`
}

type ruleFile struct {
	Rules []*Rule `yaml:"rules"`
}

// Load reads rulepack.yaml, references.yaml and all *.rules.yaml files from fsys.
func Load(fsys fs.FS) (*Pack, error) {
	p := &Pack{References: map[string]domain.Reference{}, byID: map[string]*Rule{}}
	meta, err := fs.ReadFile(fsys, "rulepack.yaml")
	if err != nil {
		return nil, fmt.Errorf("rulepack.yaml: %w", err)
	}
	var m packMeta
	if err := yaml.Unmarshal(meta, &m); err != nil {
		return nil, fmt.Errorf("rulepack.yaml: %w", err)
	}
	p.Version = m.Version
	refs, err := fs.ReadFile(fsys, "references.yaml")
	if err != nil {
		return nil, fmt.Errorf("references.yaml: %w", err)
	}
	var rf struct {
		References map[string]domain.Reference `yaml:"references"`
	}
	if err := yaml.Unmarshal(refs, &rf); err != nil {
		return nil, fmt.Errorf("references.yaml: %w", err)
	}
	p.References = rf.References
	entries, err := fs.Glob(fsys, "*.rules.yaml")
	if err != nil {
		return nil, err
	}
	sort.Strings(entries)
	var errs []error
	for _, e := range entries {
		b, err := fs.ReadFile(fsys, e)
		if err != nil {
			return nil, err
		}
		var f ruleFile
		dec := yaml.NewDecoder(strings.NewReader(string(b)))
		dec.KnownFields(true)
		if err := dec.Decode(&f); err != nil {
			return nil, fmt.Errorf("%s: %w", e, err)
		}
		for _, r := range f.Rules {
			r.Source = path.Base(e)
			if err := p.add(r); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", e, err))
			}
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return p, nil
}

var reRuleID = regexp.MustCompile(`^CL-[A-Z0-9]+(-[A-Z0-9]+)*-\d{3}$`)

func (p *Pack) add(r *Rule) error {
	if !reRuleID.MatchString(r.ID) {
		return fmt.Errorf("rule %q: id must match %s", r.ID, reRuleID)
	}
	if _, dup := p.byID[r.ID]; dup {
		return fmt.Errorf("rule %s: duplicate id", r.ID)
	}
	if r.Title == "" || r.Description == "" || r.Remediation == "" {
		return fmt.Errorf("rule %s: title, description and remediation are required", r.ID)
	}
	if len(r.Languages) == 0 {
		return fmt.Errorf("rule %s: languages required", r.ID)
	}
	if r.Version < 1 {
		return fmt.Errorf("rule %s: version must be >= 1", r.ID)
	}
	if r.Severity != "auto" && !domain.ValidSeverity(domain.Severity(r.Severity)) {
		return fmt.Errorf("rule %s: invalid severity %q", r.ID, r.Severity)
	}
	if r.PQCStatus != "auto" && !domain.ValidPQC(domain.PQCStatus(r.PQCStatus)) {
		return fmt.Errorf("rule %s: invalid pqc_status %q", r.ID, r.PQCStatus)
	}
	if !domain.ValidConfidence(domain.Confidence(r.Confidence)) {
		return fmt.Errorf("rule %s: invalid confidence %q", r.ID, r.Confidence)
	}
	if r.Operation == "" {
		r.Operation = "auto"
	}
	if r.Algorithm == "" {
		return fmt.Errorf("rule %s: algorithm required (literal or template)", r.ID)
	}
	if len(r.References) == 0 {
		return fmt.Errorf("rule %s: at least one reference required", r.ID)
	}
	for _, k := range r.References {
		if _, ok := p.References[k]; !ok {
			return fmt.Errorf("rule %s: unknown reference key %q", r.ID, k)
		}
	}
	if len(r.Tests.Positive) == 0 || len(r.Tests.Negative) == 0 {
		return fmt.Errorf("rule %s: at least one positive and one negative test required", r.ID)
	}
	m := &r.Matcher
	switch m.Type {
	case MatcherRegex:
		if len(m.Patterns) == 0 {
			return fmt.Errorf("rule %s: regex matcher needs patterns", r.ID)
		}
		for _, pat := range m.Patterns {
			re, err := regexp.Compile(pat)
			if err != nil {
				return fmt.Errorf("rule %s: bad pattern %q: %w", r.ID, pat, err)
			}
			m.compiled = append(m.compiled, re)
		}
		for _, pat := range m.RequireAny {
			re, err := regexp.Compile(pat)
			if err != nil {
				return fmt.Errorf("rule %s: bad require_any %q: %w", r.ID, pat, err)
			}
			m.requireAny = append(m.requireAny, re)
		}
		if m.Context != "" {
			re, err := regexp.Compile(m.Context)
			if err != nil {
				return fmt.Errorf("rule %s: bad context %q: %w", r.ID, m.Context, err)
			}
			m.context = re
		}
		for k, pat := range r.Resolve {
			if _, err := regexp.Compile(pat); err != nil {
				return fmt.Errorf("rule %s: bad resolve[%s]: %w", r.ID, k, err)
			}
		}
	case MatcherGoAST:
		if len(m.Calls)+len(m.Refs)+len(m.Fields)+len(m.Imports) == 0 {
			return fmt.Errorf("rule %s: go-ast matcher needs calls, refs, fields or imports", r.ID)
		}
	case MatcherBuiltin:
		if m.Analyzer == "" {
			return fmt.Errorf("rule %s: builtin matcher needs analyzer", r.ID)
		}
	default:
		return fmt.Errorf("rule %s: unknown matcher type %q", r.ID, m.Type)
	}
	p.Rules = append(p.Rules, r)
	p.byID[r.ID] = r
	return nil
}

var reTemplate = regexp.MustCompile(`\$\{([a-z_]+)\}`)

// Expand replaces ${name} placeholders with captured values.
func Expand(tmpl string, caps map[string]string) string {
	if tmpl == "" || !strings.Contains(tmpl, "${") {
		return tmpl
	}
	return reTemplate.ReplaceAllStringFunc(tmpl, func(m string) string {
		k := reTemplate.FindStringSubmatch(m)[1]
		return caps[k]
	})
}
