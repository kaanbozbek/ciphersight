// Package engine combines analyzers, the algorithm catalog, contextual risk, migration intelligence and
// redaction into domain findings. It is the single detection code path shared by CLI, API and worker.
package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kaanbozbek/ciphersight/internal/analyzers"
	"github.com/kaanbozbek/ciphersight/internal/catalog"
	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/migration"
	"github.com/kaanbozbek/ciphersight/internal/redact"
	"github.com/kaanbozbek/ciphersight/internal/risk"
	"github.com/kaanbozbek/ciphersight/internal/rules"
)

// Engine analyses files into findings.
type Engine struct {
	Pack      *rules.Pack
	Analyzers []analyzers.Analyzer
	Now       func() time.Time
}

// New returns an engine with the default analyzer set.
func New(pack *rules.Pack) *Engine {
	e := &Engine{Pack: pack, Now: time.Now}
	e.Analyzers = []analyzers.Analyzer{analyzers.GoAST{}, analyzers.Lexical{}, analyzers.YAMLStructural{}, analyzers.SSHConfig{}, analyzers.X509{Now: func() time.Time { return e.Now() }}}
	return e
}

// FileResult is the outcome of analysing one file.
type FileResult struct {
	Findings    []domain.Finding
	Unsupported []domain.UnsupportedItem
	Notes       []string
	Analyzers   []string
	Language    string
}

// AnalyzeFile runs all supporting analyzers over the file content.
func (e *Engine) AnalyzeFile(p string, content []byte) FileResult {
	head := content
	if len(head) > 4096 {
		head = head[:4096]
	}
	f := &analyzers.File{Path: p, Lang: analyzers.DetectLanguage(p, head), Content: content}
	var res analyzers.Result
	for _, a := range e.Analyzers {
		if a.Supports(f) {
			a.Analyze(f, e.Pack, &res)
		}
	}
	out := FileResult{Unsupported: res.Unsupported, Notes: res.Notes, Analyzers: res.Analyzers, Language: f.Lang}
	hasMAC := risk.HasMAC(string(content))
	for _, o := range res.Observations {
		if fd, ok := e.build(f, o, hasMAC); ok {
			out.Findings = append(out.Findings, fd)
		}
	}
	// A line that holds a hardcoded key/IV must not leak through the evidence of any other rule on that line.
	secretLines := map[int]bool{}
	for _, fd := range out.Findings {
		if r := e.Pack.Get(fd.RuleID); r != nil && r.MaskLiterals {
			secretLines[fd.Location.Line] = true
		}
	}
	for i := range out.Findings {
		if secretLines[out.Findings[i].Location.Line] {
			out.Findings[i].EvidenceRedacted = redact.Literals(out.Findings[i].EvidenceRedacted)
		}
	}
	sort.SliceStable(out.Findings, func(i, j int) bool {
		if out.Findings[i].Location.Line != out.Findings[j].Location.Line {
			return out.Findings[i].Location.Line < out.Findings[j].Location.Line
		}
		return out.Findings[i].RuleID < out.Findings[j].RuleID
	})
	assignFingerprints(p, out.Findings)
	return out
}

var reNorm = strings.NewReplacer("\t", "", " ", "", "\r", "")

// assignFingerprints sets a line-shift-tolerant fingerprint: rule + normalised evidence + occurrence index.
func assignFingerprints(p string, fs []domain.Finding) {
	occ := map[string]int{}
	for i := range fs {
		base := fs[i].RuleID + "|" + reNorm.Replace(fs[i].EvidenceRedacted) + "|" + fs[i].Algorithm + "|" + fs[i].Parameter
		n := occ[base]
		occ[base] = n + 1
		h := sha256.Sum256([]byte(base + "|" + strconv.Itoa(n)))
		fs[i].Fingerprint = hex.EncodeToString(h[:12])
		fs[i].IdentityKey = IdentityKey(p, fs[i].Fingerprint)
	}
}

// IdentityKey combines path and fingerprint into the stable per-repository identity.
func IdentityKey(p, fp string) string { return p + "#" + fp }

func (e *Engine) build(f *analyzers.File, o analyzers.Observation, hasMAC bool) (domain.Finding, bool) {
	r := e.Pack.Get(o.RuleID)
	if r == nil {
		return domain.Finding{}, false
	}
	caps := o.Captures
	if caps == nil {
		caps = map[string]string{}
	}
	var rationale []string
	paramParts := []string{}

	algRaw := rules.Expand(r.Algorithm, caps)
	alg := catalog.Normalize(algRaw)

	// Protocol list (min vs allowed versions)
	if pl, ok := caps["protocols"]; ok {
		a, param, why := protocolList(pl)
		alg = a
		paramParts = append(paramParts, param)
		rationale = append(rationale, why...)
	}
	// Key-exchange group lists (TLS groups / curves)
	var groupPQC domain.PQCStatus
	var groupSev domain.Severity
	if gl, ok := caps["groups"]; ok {
		a, param, pqc, gsev, why := groupList(gl)
		alg, groupPQC, groupSev = a, pqc, gsev
		paramParts = append(paramParts, param)
		rationale = append(rationale, why...)
	}
	// Disabled-algorithm lists (java.security jdk.tls.disabledAlgorithms)
	var disabledSev domain.Severity
	if dl, ok := caps["disabled"]; ok {
		sev, param, why := disabledList(dl)
		alg = catalog.Canonical{Family: "tls", Name: "TLS", Primitive: catalog.PrimProtocol}
		disabledSev = sev
		paramParts = append(paramParts, param)
		rationale = append(rationale, why...)
	}
	// Cipher-suite strings
	var cipherSev domain.Severity
	if cs, ok := caps["ciphers"]; ok {
		a, sev, param, why := cipherString(cs)
		alg, cipherSev = a, sev
		paramParts = append(paramParts, param)
		rationale = append(rationale, why...)
	}

	if cv := catalog.NormalizeCurve(rules.Expand(r.Curve, caps)); cv != "" {
		switch {
		case cv == "X25519" || cv == "X448":
			alg = catalog.Canonical{Family: "x25519", Name: cv, Curve: cv, Primitive: catalog.PrimKeyAgree, Bits: catalog.CurveBits(cv)}
		case cv == "Ed25519" || cv == "Ed448":
			alg = catalog.Canonical{Family: "ed25519", Name: cv, Curve: cv, Primitive: catalog.PrimSignature, Bits: catalog.CurveBits(cv)}
		case alg.Family == "ec" || alg.Family == "ecdsa" || alg.Family == "ecdh" || alg.Family == "unknown":
			if alg.Family == "unknown" {
				alg = catalog.Canonical{Family: "ec", Name: "EC", Primitive: catalog.PrimUnknown}
			}
			alg.Curve, alg.Bits = cv, catalog.CurveBits(cv)
		}
	} else if (alg.Family == "ec" || alg.Family == "ecdsa" || alg.Family == "ecdh") && alg.Curve == "" && strings.Contains(r.Curve, "${") {
		rationale = append(rationale, "Curve could not be determined statically.")
	}
	if m := strings.ToUpper(rules.Expand(r.Mode, caps)); m != "" && alg.Mode == "" {
		alg.Mode = m
		if m == "GCM" || m == "CCM" {
			alg.Primitive = catalog.PrimAE
		}
	}
	if alg.Mode == "" && r.DefaultMode != "" && !strings.Contains(algRaw, "/") {
		switch alg.Family {
		case "aes", "des", "3des", "blowfish":
			alg.Mode = r.DefaultMode
			rationale = append(rationale, "No mode specified: the provider default ("+r.DefaultMode+") applies for common JCE providers.")
		case "rsa":
			alg.Mode = "PKCS1v1.5"
			alg.Primitive = catalog.PrimPKE
			rationale = append(rationale, "No padding specified: common JCE providers default to RSA/ECB/PKCS1Padding.")
		}
	}
	if h := rules.Expand(r.Hash, caps); h != "" && alg.Hash == "" {
		alg.Hash = catalog.Normalize(h).Name
	}

	bits, bitsKnown := 0, false
	if bt := strings.TrimSpace(rules.Expand(r.KeyBits, caps)); bt != "" {
		if v, err := strconv.Atoi(bt); err == nil && v > 0 {
			bits, bitsKnown = v, true
		}
	}
	if !bitsKnown && alg.Bits > 0 {
		bits, bitsKnown = alg.Bits, true
	}
	if o.BitsDynamic && !bitsKnown {
		rationale = append(rationale, "Key size depends on a runtime value: reported as unknown.")
	}
	if (alg.Family == "ec" || alg.Family == "ecdsa" || alg.Family == "ecdh") && alg.Curve == "" && bitsKnown && (bits == 256 || bits == 384 || bits == 521) {
		alg.Curve = catalog.NormalizeCurve("P-" + strconv.Itoa(bits))
		rationale = append(rationale, "Curve inferred from the key size ("+strconv.Itoa(bits)+" bits → "+alg.Curve+"); the API selects NIST curves by size.")
	}
	iter := 0
	if it := strings.TrimSpace(rules.Expand(r.Iterations, caps)); it != "" {
		iter, _ = strconv.Atoi(strings.ReplaceAll(it, "_", ""))
	}

	scope := risk.Scope(f.Path)
	usage := ""
	switch alg.Family {
	case "md5", "sha1", "sha2", "sha3", "blake2":
		usage = risk.Usage(r.Usage, f.Window(o.Line, 3, 2)+"\n"+f.Path)
	default:
		usage = r.Usage
	}

	a := catalog.Assess(catalog.AssessInput{Alg: alg, KeyBits: bits, BitsKnown: bitsKnown, Usage: usage, Iter: iter})
	sev, pqc, op := a.Severity, a.PQC, a.Operation
	if cipherSev != "" {
		sev = cipherSev
	}
	if disabledSev != "" {
		sev, pqc = disabledSev, domain.PQCUnknown
	}
	if groupPQC != "" {
		pqc = groupPQC
		if domain.SeverityRank(groupSev) > domain.SeverityRank(sev) {
			sev = groupSev
		}
	}
	if r.AlgorithmOnly && !bitsKnown && sev == domain.SeverityUnknown && (alg.Family == "rsa" || alg.Family == "dh" || alg.Family == "dsa" || alg.Family == "ec" || alg.Family == "ecdsa" || alg.Family == "ecdh") {
		sev = domain.SeverityInfo
		rationale = append(rationale, "Algorithm identifier only: the effective key size is defined by the keys in use (not visible here).")
	}
	if r.Severity != "auto" {
		sev = domain.Severity(r.Severity)
	}
	if r.PQCStatus != "auto" {
		pqc = domain.PQCStatus(r.PQCStatus)
	}
	if r.Operation != "auto" {
		op = domain.Operation(r.Operation)
	}
	rationale = append(a.Rationale, rationale...)
	rationale = append(rationale, o.Rationale...)

	conf := domain.Confidence(r.Confidence)
	if o.Confidence != "" && confRank(o.Confidence) < confRank(conf) {
		conf = o.Confidence
	}
	adj, why := risk.Adjust(risk.Input{Severity: sev, Scope: scope, Confidence: conf, Family: alg.Family, Mode: alg.Mode, FileHasMAC: hasMAC})
	sev = adj
	rationale = append(rationale, why...)

	// Parameter display
	if alg.Version != "" && len(paramParts) == 0 {
		paramParts = append(paramParts, alg.Version)
	}
	if alg.Curve != "" && alg.Name != alg.Curve {
		paramParts = append(paramParts, alg.Curve)
	}
	if alg.ParamSet != "" {
		paramParts = append(paramParts, alg.Name+"-"+alg.ParamSet)
	}
	if alg.Mode != "" {
		paramParts = append(paramParts, alg.Mode)
	}
	if alg.Hash != "" {
		paramParts = append(paramParts, alg.Hash)
	}
	if fv := caps["field"]; fv == "MinVersion" || fv == "MaxVersion" {
		paramParts = append(paramParts, strings.TrimSuffix(strings.ToLower(fv), "version"))
	}
	if iter > 0 {
		paramParts = append(paramParts, fmt.Sprintf("iterations=%d", iter))
	}
	if alg.LegacyName != "" {
		paramParts = append(paramParts, "legacy name "+alg.LegacyName)
	}
	for _, k := range []string{"termination", "state", "keyformat"} {
		if v := caps[k]; v != "" {
			paramParts = append(paramParts, k+"="+v)
		}
	}
	if caps["expires"] != "" && r.ID == "CL-CERT-001" {
		paramParts = append(paramParts, "expires "+caps["expires"])
	}

	evidence := redact.Evidence(o.Evidence)
	if r.MaskLiterals {
		evidence = redact.Literals(evidence)
	}
	if evidence == "" {
		evidence = "(no evidence line)"
	}
	algName := alg.Name
	if alg.Family == "unknown" {
		algName = "unknown"
		if strings.TrimSpace(algRaw) != "" && !strings.Contains(algRaw, "${") {
			paramParts = append(paramParts, "unrecognised identifier: "+redact.Evidence(algRaw))
		}
	}
	primitive := alg.Primitive
	if primitive == "" || primitive == catalog.PrimUnknown {
		primitive = catalog.PrimitiveForOperation(op)
	}
	fd := domain.Finding{
		RuleID: r.ID, RuleTitle: r.Title, Algorithm: algName, Primitive: primitive, Operation: op,
		KeyBits: bits, KeyBitsKnown: bitsKnown, Parameter: strings.Join(dedupe(paramParts), ", "),
		Location:         domain.Location{Path: f.Path, Line: o.Line},
		EvidenceRedacted: evidence, Confidence: conf, Severity: sev, PQCStatus: pqc, Scope: scope, Usage: usageOrNA(usage),
		DetectionMethod: o.Method, Rationale: dedupe(rationale), Lifecycle: domain.LifecycleNew,
		References: e.Pack.ResolveRefs(r.References), Violations: []domain.PolicyViolation{},
	}
	if !bitsKnown {
		fd.KeyBits = 0
	}
	fd.Facts = map[string]string{"family": alg.Family}
	for k, v := range map[string]string{"curve": alg.Curve, "mode": alg.Mode, "protocol_version": alg.Version, "param_set": alg.ParamSet, "hash": alg.Hash, "legacy_name": alg.LegacyName} {
		if v != "" {
			fd.Facts[k] = v
		}
	}
	fd.Recommendation = migration.For(migration.Input{Family: alg.Family, Algorithm: displayAlg(alg), Operation: op, Severity: sev, PQC: pqc, Mode: alg.Mode, Usage: usage, KeyBits: bits})
	if fd.Recommendation == nil && r.Remediation != "" && (sev != domain.SeverityInfo || pqc == domain.PQCVulnerable) {
		fd.Recommendation = &domain.Recommendation{Track: "classical", Summary: r.Remediation, Impact: "unknown"}
	}
	return fd, true
}

func displayAlg(c catalog.Canonical) string {
	if c.Family == "unknown" {
		return "the algorithm"
	}
	return c.Display()
}

func usageOrNA(u string) string {
	if u == "" {
		return "n/a"
	}
	return u
}

func confRank(c domain.Confidence) int {
	switch c {
	case domain.ConfidenceHigh:
		return 3
	case domain.ConfidenceMedium:
		return 2
	case domain.ConfidenceLow:
		return 1
	}
	return 0
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// protocolList parses a list like "TLSv1 TLSv1.1 TLSv1.2" or "TLSv1.2,TLSv1.3" and returns the lowest
// allowed version as the algorithm, distinguishing minimum vs allowed set.
func protocolList(s string) (catalog.Canonical, string, []string) {
	toks := strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == ',' || r == ':' || r == '"' || r == '\'' || r == ';' || r == '[' || r == ']'
	})
	// Exclusion-only lists (Postfix "!SSLv2, !SSLv3") and lower bounds (Postfix ">=TLSv1.2") are expanded
	// against the known version ladder so the lowest effectively allowed version is assessed.
	ladder := []string{"SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}
	excluded, positive, lower := map[string]bool{}, 0, ""
	for _, t := range toks {
		switch {
		case strings.HasPrefix(t, "!") || strings.HasPrefix(t, "-"):
			if fam, ver := catalog.NormalizeTLSVersion(t[1:]); fam != "" {
				excluded[fam+" "+ver] = true
			}
		case strings.HasPrefix(t, ">="):
			lower = t[2:]
		default:
			if fam, _ := catalog.NormalizeTLSVersion(t); fam != "" {
				positive++
			}
		}
	}
	if positive == 0 && (len(excluded) > 0 || lower != "") {
		lf, lv := catalog.NormalizeTLSVersion(lower)
		var exp []string
		for _, l := range ladder {
			fam, ver := catalog.NormalizeTLSVersion(l)
			if excluded[fam+" "+ver] || (lf != "" && catalog.TLSRank(fam, ver) < catalog.TLSRank(lf, lv)) {
				continue
			}
			exp = append(exp, l)
		}
		toks = exp
	}
	var allowed []string
	lowest := catalog.Canonical{}
	lr := 99
	for _, t := range toks {
		if strings.HasPrefix(t, "-") || strings.HasPrefix(t, "!") {
			continue
		}
		fam, ver := catalog.NormalizeTLSVersion(t)
		if fam == "" {
			continue
		}
		allowed = append(allowed, strings.ToUpper(fam)+" "+ver)
		if rk := catalog.TLSRank(fam, ver); rk < lr {
			lr = rk
			lowest = catalog.Normalize(t)
		}
	}
	if len(allowed) == 0 {
		return catalog.Canonical{Family: "tls", Name: "TLS", Primitive: catalog.PrimProtocol}, "unparsed protocol list", []string{"Protocol list could not be parsed."}
	}
	param := "allowed: " + strings.Join(allowed, ", ") + " (min " + strings.ToUpper(lowest.Family) + " " + lowest.Version + ")"
	return lowest, param, []string{"Configuration allows: " + strings.Join(allowed, ", ") + ". Assessment is based on the lowest allowed version."}
}

var weakCipherTokens = []struct {
	tok, alg string
	sev      domain.Severity
	why      string
}{
	{"NULL", "NULL", domain.SeverityCritical, "NULL ciphers provide no encryption."},
	{"EXPORT", "EXPORT", domain.SeverityCritical, "EXPORT-grade ciphers are trivially breakable (FREAK/Logjam)."},
	{"EXP-", "EXPORT", domain.SeverityCritical, "EXPORT-grade ciphers are trivially breakable."},
	{"ANULL", "anon", domain.SeverityHigh, "Anonymous key exchange (aNULL) provides no authentication."},
	{"ADH", "anon", domain.SeverityHigh, "Anonymous DH provides no authentication."},
	{"RC4", "RC4", domain.SeverityHigh, "RC4 is prohibited in TLS (RFC 7465)."},
	{"3DES", "3DES", domain.SeverityHigh, "3DES suites are vulnerable to Sweet32."},
	{"DES-CBC3", "3DES", domain.SeverityHigh, "3DES suites are vulnerable to Sweet32."},
	{"DES", "DES", domain.SeverityHigh, "Single-DES suites are breakable."},
	{"MD5", "MD5", domain.SeverityHigh, "MD5-based suites are deprecated."},
	{"SECLEVEL=0", "SECLEVEL=0", domain.SeverityHigh, "OpenSSL SECLEVEL=0 re-enables insecure algorithms and key sizes."},
	{"MODP768", "DH", domain.SeverityHigh, "IKE/IPsec MODP group 1 (768-bit DH) is breakable."},
	{"MODP1024", "DH", domain.SeverityHigh, "IKE/IPsec MODP group 2 (1024-bit DH) is below 112-bit security."},
	{"MODP1536", "DH", domain.SeverityMedium, "IKE/IPsec MODP group 5 (1536-bit DH) is below 112-bit security."},
}

// cipherString inspects an OpenSSL-style cipher string. Exclusions (!X, -X) are ignored.
func cipherString(s string) (catalog.Canonical, domain.Severity, string, []string) {
	toks := strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == ',' || r == ' ' || r == '"' || r == '\'' })
	var hits []string
	var worst domain.Severity
	var why []string
	worstAlg := ""
	for _, t := range toks {
		if strings.HasPrefix(t, "!") || strings.HasPrefix(t, "-") {
			continue
		}
		u := strings.ToUpper(strings.TrimPrefix(t, "+"))
		for _, w := range weakCipherTokens {
			if strings.Contains(u, w.tok) {
				if w.tok == "DES" && (strings.Contains(u, "3DES") || strings.Contains(u, "DES-CBC3") || strings.Contains(u, "DES-EDE")) {
					continue
				}
				hits = append(hits, t)
				why = append(why, w.why)
				if domain.SeverityRank(w.sev) > domain.SeverityRank(worst) {
					worst, worstAlg = w.sev, w.alg
				}
				break
			}
		}
	}
	if len(hits) == 0 {
		return catalog.Canonical{Family: "tls-ciphers", Name: "TLS cipher suites", Primitive: catalog.PrimProtocol}, domain.SeverityInfo,
			fmt.Sprintf("%d cipher tokens, no weak suites enabled", len(toks)), []string{"No known-weak cipher tokens enabled (inventory)."}
	}
	c := catalog.Normalize(worstAlg)
	if c.Family == "unknown" {
		c = catalog.Canonical{Family: "tls-ciphers", Name: "TLS cipher suites", Primitive: catalog.PrimProtocol}
	}
	return c, worst, "weak tokens enabled: " + strings.Join(dedupe(hits), " "), dedupe(why)
}

// groupList inspects a TLS key-exchange group/curve preference list (e.g. "X25519MLKEM768:X25519:prime256v1").
// PQC status follows the preferred (first) group; severity follows the weakest allowed group.
func groupList(s string) (catalog.Canonical, string, domain.PQCStatus, domain.Severity, []string) {
	toks := strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == ',' || r == ' ' || r == '"' || r == '\'' || r == ';' })
	var names []string
	var first catalog.Canonical
	worstSev := domain.SeverityInfo
	for _, t := range toks {
		if strings.HasPrefix(t, "-") || strings.HasPrefix(t, "!") || strings.EqualFold(t, "auto") {
			continue
		}
		c := catalog.Normalize(t)
		if c.Family == "ec" {
			c.Family, c.Name, c.Primitive = "ecdh", "ECDH", catalog.PrimKeyAgree
		}
		if !c.Known() {
			continue
		}
		names = append(names, t)
		if first.Family == "" {
			first = c
		}
		if a := catalog.Assess(catalog.AssessInput{Alg: c}); a.Severity != domain.SeverityUnknown && domain.SeverityRank(a.Severity) > domain.SeverityRank(worstSev) {
			worstSev = a.Severity
		}
	}
	if first.Family == "" {
		return catalog.Canonical{Family: "unknown", Name: "unknown", Primitive: catalog.PrimKeyAgree}, "unparsed group list", domain.PQCUnknown, domain.SeverityUnknown, []string{"Group list could not be parsed."}
	}
	pqc := domain.PQCVulnerable
	why := []string{"Key-exchange groups allowed: " + strings.Join(names, ", ") + "."}
	if first.Family == "hybrid-kem" || first.Family == "mlkem" {
		pqc = domain.PQCResistantCandidate
		why = append(why, "The preferred group is a hybrid/ML-KEM group; classical fallbacks remain negotiable with peers that lack support.")
	} else {
		why = append(why, "No PQC/hybrid group is preferred: recorded sessions remain exposed to harvest-now-decrypt-later.")
	}
	return first, "groups: " + strings.Join(names, ", "), pqc, worstSev, why
}

var mustDisable = []string{"SSLv3", "TLSv1", "TLSv1.1", "RC4", "DES", "3DES_EDE_CBC", "MD5withRSA", "NULL", "anon"}

// disabledList checks a java.security style disabled-algorithms list for legacy entries that are missing.
func disabledList(s string) (domain.Severity, string, []string) {
	have := map[string]bool{}
	for _, t := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '\\' || r == '\n' || r == '"' }) {
		t = strings.TrimSpace(t)
		if f := strings.Fields(t); len(f) > 0 {
			have[strings.ToLower(f[0])] = true
		}
	}
	var missing []string
	for _, m := range mustDisable {
		if !have[strings.ToLower(m)] {
			missing = append(missing, m)
		}
	}
	if len(missing) == 0 {
		return domain.SeverityInfo, "legacy algorithms disabled", []string{"All legacy protocols/algorithms checked by CipherSight are disabled."}
	}
	sev := domain.SeverityMedium
	for _, m := range missing {
		if m == "SSLv3" || m == "TLSv1" || m == "TLSv1.1" || m == "RC4" || m == "DES" || m == "NULL" || m == "anon" {
			sev = domain.SeverityHigh
		}
	}
	return sev, "not disabled: " + strings.Join(missing, ", "), []string{"The disabled-algorithms list does not include: " + strings.Join(missing, ", ") + ". These are re-enabled compared with current JDK defaults."}
}
