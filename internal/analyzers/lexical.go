package analyzers

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/rules"
)

// Lexical runs regex rules over comment-stripped source. It is language-aware (comment syntax,
// file-level import prerequisites, constant resolution) but not a parser: confidence comes from the rule
// (medium for API-shaped patterns, low for bare-word fallbacks).
type Lexical struct{}

// Name implements Analyzer.
func (Lexical) Name() string { return "lexical" }

// Supports implements Analyzer.
func (Lexical) Supports(f *File) bool {
	switch f.Lang {
	case LangUnknown, LangPEM, LangKeystore, LangDocs, LangSSHConfig:
		return false
	}
	return true
}

var reIdent = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]*$`)

// Analyze implements Analyzer.
func (Lexical) Analyze(f *File, pack *rules.Pack, res *Result) {
	stripped := StripComments(f.Lang, f.Content)
	text := string(stripped)
	// line offsets for fast line lookup
	offsets := []int{0}
	for i, b := range stripped {
		if b == '\n' {
			offsets = append(offsets, i+1)
		}
	}
	lineOf := func(off int) int { return sort.Search(len(offsets), func(i int) bool { return offsets[i] > off }) }
	matched := false
	for _, r := range pack.Rules {
		if r.Matcher.Type != rules.MatcherRegex || !r.AppliesTo(f.Lang) {
			continue
		}
		if req := r.Matcher.RequireAnyCompiled(); len(req) > 0 {
			ok := false
			for _, re := range req {
				if re.MatchString(text) {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		seen := map[int]bool{}
		for _, re := range r.Matcher.Compiled() {
			names := re.SubexpNames()
			for _, m := range re.FindAllStringSubmatchIndex(text, 200) {
				line := lineOf(m[0])
				if seen[line] {
					continue
				}
				if ctx := r.Matcher.ContextCompiled(); ctx != nil && !ctx.MatchString(f.Window(line, 3, 3)) {
					continue
				}
				caps := map[string]string{}
				for gi, name := range names {
					if gi == 0 || name == "" || m[2*gi] < 0 {
						continue
					}
					caps[name] = text[m[2*gi]:m[2*gi+1]]
				}
				obs := Observation{RuleID: r.ID, Line: line, Evidence: f.Line(line), Captures: caps, Method: "lexical"}
				if f.Lang == LangFallback {
					obs.Method = "regex-fallback"
				}
				resolveCaptures(r, text, &obs, isDataLang(f.Lang))
				seen[line] = true
				matched = true
				res.Observations = append(res.Observations, obs)
			}
		}
	}
	if matched || f.Lang != LangUnknown {
		res.Analyzers = append(res.Analyzers, "lexical")
	}
}

// resolveCaptures resolves identifier captures (e.g. key_size=KEY_BITS) to constants declared in the
// same file, applies rule-level resolve regexes and documented defaults.
// isDataLang reports configuration/data formats where identifier-to-constant resolution is meaningless
// (a YAML key named like the captured value is not a constant definition).
func isDataLang(l string) bool {
	switch l {
	case LangYAML, LangJSON, LangXML, LangProperties, LangConfig, LangNginx, LangHAProxy, LangOpenSSL, LangTerraform, LangSSHConfig:
		return true
	}
	return false
}

func resolveCaptures(r *rules.Rule, text string, obs *Observation, dataLang bool) {
	for k, pat := range r.Resolve {
		if strings.TrimSpace(obs.Captures[k]) != "" {
			continue
		}
		re := regexp.MustCompile(pat)
		if m := re.FindStringSubmatch(text); len(m) > 1 {
			obs.Captures[k] = m[1]
			obs.Rationale = append(obs.Rationale, "Value for "+k+" resolved from elsewhere in the same file.")
		}
	}
	for _, k := range []string{"bits", "iter", "alg", "curve", "hash", "version"} {
		if dataLang {
			break
		}
		v := strings.TrimSpace(obs.Captures[k])
		if v == "" || !reIdent.MatchString(v) {
			continue
		}
		if k == "bits" || k == "iter" {
			if _, err := strconv.Atoi(v); err == nil {
				continue
			}
		} else if k != "alg" || !isConstLike(v) {
			continue
		}
		name := v
		if i := strings.LastIndex(name, "."); i >= 0 {
			name = name[i+1:]
		}
		re := regexp.MustCompile(`(?m)\b` + regexp.QuoteMeta(name) + `\s*(?::\s*[\w<>\[\]]+\s*)?[:=]\s*["']?([\w\-/.]+)["']?\s*[;,)\n]`)
		all := re.FindAllStringSubmatch(text, 3)
		if len(all) == 0 {
			all = regexp.MustCompile(`(?m)^\s*#\s*define\s+`+regexp.QuoteMeta(name)+`\s+["']?([\w\-/.]+)`).FindAllStringSubmatch(text, 3)
		}
		if len(all) == 1 {
			obs.Captures[k] = all[0][1]
			obs.Rationale = append(obs.Rationale, "Resolved "+k+" from constant "+name+" in the same file.")
			obs.Confidence = domain.ConfidenceMedium
			continue
		}
		if k == "bits" || k == "iter" {
			obs.Captures[k] = ""
			obs.BitsDynamic = true
			obs.Rationale = append(obs.Rationale, "Parameter "+v+" is dynamic and could not be resolved statically.")
		}
	}
	for k, v := range r.Defaults {
		// A captured curve implies an EC-family key, so a default algorithm (typically RSA) must not override it.
		if k == "alg" && strings.TrimSpace(obs.Captures["curve"]) != "" {
			continue
		}
		if strings.TrimSpace(obs.Captures[k]) == "" && !(obs.BitsDynamic && k == "bits") {
			obs.Captures[k] = v
			obs.Rationale = append(obs.Rationale, "No explicit "+k+" found; documented default "+v+" assumed.")
		}
	}
}

func isConstLike(v string) bool {
	if strings.Contains(v, ".") {
		v = v[strings.LastIndex(v, ".")+1:]
	}
	return strings.ToUpper(v) == v || strings.HasPrefix(v, "k") || strings.Contains(strings.ToLower(v), "alg")
}
