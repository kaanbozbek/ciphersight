package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/rules"
)

// ---------- SARIF 2.1.0 ----------

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool      `json:"tool"`
	Results []sarifResult  `json:"results"`
	Props   map[string]any `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  sarifText      `json:"fullDescription"`
	Help             sarifText      `json:"help"`
	HelpURI          string         `json:"helpUri,omitempty"`
	Properties       map[string]any `json:"properties"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties"`
	Suppressions        []sarifSupp       `json:"suppressions,omitempty"`
}

type sarifSupp struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhys `json:"physicalLocation"`
}

type sarifPhys struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int        `json:"startLine"`
	Snippet   *sarifText `json:"snippet,omitempty"`
}

func sarifLevel(s domain.Severity) string {
	switch s {
	case domain.SeverityCritical, domain.SeverityHigh:
		return "error"
	case domain.SeverityMedium, domain.SeverityUnknown:
		return "warning"
	}
	return "note"
}

// WriteSARIF writes a SARIF 2.1.0 log of active findings.
func WriteSARIF(w io.Writer, r *Report, pack *rules.Pack) error {
	idx := map[string]int{}
	var srules []sarifRule
	used := map[string]bool{}
	for _, f := range r.Findings {
		used[f.RuleID] = true
	}
	ids := make([]string, 0, len(used))
	for id := range used {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		ru := pack.Get(id)
		sr := sarifRule{ID: id, Name: id, Properties: map[string]any{"tags": []string{"cryptography"}}}
		if ru != nil {
			sr.Name = strings.ReplaceAll(ru.Title, " ", "")
			sr.ShortDescription = sarifText{ru.Title}
			sr.FullDescription = sarifText{ru.Description}
			sr.Help = sarifText{ru.Remediation}
			if refs := pack.ResolveRefs(ru.References); len(refs) > 0 {
				sr.HelpURI = refs[0].URL
			}
			sr.Properties["tags"] = []string{"cryptography", ru.Category}
		} else {
			sr.ShortDescription, sr.FullDescription, sr.Help = sarifText{id}, sarifText{id}, sarifText{id}
		}
		idx[id] = len(srules)
		srules = append(srules, sr)
	}
	results := []sarifResult{}
	for _, f := range r.Findings {
		alg := f.Algorithm
		if f.KeyBitsKnown {
			alg += "-" + strconv.Itoa(f.KeyBits)
		}
		if f.Parameter != "" {
			alg += " (" + f.Parameter + ")"
		}
		msg := fmt.Sprintf("%s: %s. Classical severity %s, PQC status %s, confidence %s.", f.RuleTitle, alg, f.Severity, f.PQCStatus, f.Confidence)
		if f.Recommendation != nil {
			msg += " Recommendation: " + f.Recommendation.Summary
		}
		res := sarifResult{RuleID: f.RuleID, RuleIndex: idx[f.RuleID], Level: sarifLevel(f.Severity), Message: sarifText{msg},
			Locations:           []sarifLocation{{PhysicalLocation: sarifPhys{ArtifactLocation: sarifArtifact{URI: f.Location.Path}, Region: sarifRegion{StartLine: max1(f.Location.Line), Snippet: &sarifText{f.EvidenceRedacted}}}}},
			PartialFingerprints: map[string]string{"ciphersight/v1": f.Fingerprint},
			Properties:          map[string]any{"severity": f.Severity, "pqc_status": f.PQCStatus, "confidence": f.Confidence, "scope": f.Scope, "algorithm": f.Algorithm, "lifecycle": f.Lifecycle}}
		if f.Suppressed {
			res.Suppressions = []sarifSupp{{Kind: "external", Justification: f.SuppressedReason}}
		}
		results = append(results, res)
	}
	log := sarifLog{Schema: "https://json.schemastore.org/sarif-2.1.0.json", Version: "2.1.0", Runs: []sarifRun{{
		Tool:    sarifTool{Driver: sarifDriver{Name: "CipherSight", Version: r.Tool.Version, InformationURI: "https://github.com/kaanbozbek/ciphersight", Rules: srules}},
		Results: results, Props: map[string]any{"rulepack_version": r.Tool.RulepackVersion, "commit": r.Repository.Commit},
	}}}
	if log.Runs[0].Tool.Driver.Rules == nil {
		log.Runs[0].Tool.Driver.Rules = []sarifRule{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

func max1(n int) int {
	if n < 1 {
		return 1
	}
	return n
}

// ---------- CycloneDX 1.6 CBOM ----------

type cdxBOM struct {
	BomFormat    string         `json:"bomFormat"`
	SpecVersion  string         `json:"specVersion"`
	SerialNumber string         `json:"serialNumber"`
	Version      int            `json:"version"`
	Metadata     cdxMeta        `json:"metadata"`
	Components   []cdxComponent `json:"components"`
}

type cdxMeta struct {
	Timestamp  string        `json:"timestamp"`
	Tools      cdxTools      `json:"tools"`
	Component  *cdxComponent `json:"component,omitempty"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxTools struct {
	Components []cdxComponent `json:"components"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxComponent struct {
	Type             string        `json:"type"`
	BomRef           string        `json:"bom-ref,omitempty"`
	Name             string        `json:"name"`
	Version          string        `json:"version,omitempty"`
	CryptoProperties *cdxCrypto    `json:"cryptoProperties,omitempty"`
	Evidence         *cdxEvidence  `json:"evidence,omitempty"`
	Properties       []cdxProperty `json:"properties,omitempty"`
}

type cdxEvidence struct {
	Occurrences []cdxOccurrence `json:"occurrences,omitempty"`
}

type cdxOccurrence struct {
	Location          string `json:"location"`
	Line              int    `json:"line,omitempty"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

type cdxCrypto struct {
	AssetType           string         `json:"assetType"`
	AlgorithmProperties *cdxAlgProps   `json:"algorithmProperties,omitempty"`
	CertificateProps    *cdxCertProps  `json:"certificateProperties,omitempty"`
	RelatedMaterial     *cdxRelated    `json:"relatedCryptoMaterialProperties,omitempty"`
	ProtocolProperties  *cdxProtoProps `json:"protocolProperties,omitempty"`
}

type cdxAlgProps struct {
	Primitive                string   `json:"primitive,omitempty"`
	ParameterSetIdentifier   string   `json:"parameterSetIdentifier,omitempty"`
	Curve                    string   `json:"curve,omitempty"`
	Mode                     string   `json:"mode,omitempty"`
	Padding                  string   `json:"padding,omitempty"`
	CryptoFunctions          []string `json:"cryptoFunctions,omitempty"`
	ClassicalSecurityLevel   *int     `json:"classicalSecurityLevel,omitempty"`
	NistQuantumSecurityLevel *int     `json:"nistQuantumSecurityLevel,omitempty"`
}

type cdxCertProps struct {
	NotValidAfter     string `json:"notValidAfter,omitempty"`
	CertificateFormat string `json:"certificateFormat,omitempty"`
}

type cdxRelated struct {
	Type string `json:"type"`
	Size *int   `json:"size,omitempty"`
}

type cdxProtoProps struct {
	Type    string `json:"type"`
	Version string `json:"version,omitempty"`
}

var cdxPrimitives = map[string]bool{"drbg": true, "mac": true, "block-cipher": true, "stream-cipher": true, "signature": true, "hash": true, "pke": true, "xof": true, "kdf": true, "key-agree": true, "kem": true, "ae": true, "combiner": true, "other": true, "unknown": true}

func cdxFunctions(op domain.Operation) []string {
	switch op {
	case domain.OpEncrypt:
		return []string{"encrypt", "decrypt"}
	case domain.OpHash:
		return []string{"digest"}
	case domain.OpMAC:
		return []string{"tag"}
	case domain.OpSignature:
		return []string{"sign", "verify"}
	case domain.OpKeyGen:
		return []string{"keygen"}
	case domain.OpKEM:
		return []string{"encapsulate", "decapsulate"}
	case domain.OpPasswordHash:
		return []string{"keyderive"}
	case domain.OpKeyExchange:
		return []string{"keygen", "other"}
	}
	return []string{"unknown"}
}

func quantumLevel(f domain.Finding) *int {
	set := func(n int) *int { return &n }
	ps := f.Facts["param_set"]
	switch f.Facts["family"] {
	case "mlkem":
		return map[string]*int{"512": set(1), "768": set(3), "1024": set(5)}[ps]
	case "mldsa":
		return map[string]*int{"44": set(2), "65": set(3), "87": set(5)}[ps]
	}
	if f.PQCStatus == domain.PQCVulnerable {
		return set(0)
	}
	return nil
}

func classicalLevel(f domain.Finding) *int {
	set := func(n int) *int { return &n }
	if !f.KeyBitsKnown {
		return nil
	}
	switch f.Facts["family"] {
	case "rsa", "dh", "dsa":
		switch {
		case f.KeyBits >= 15360:
			return set(256)
		case f.KeyBits >= 7680:
			return set(192)
		case f.KeyBits >= 3072:
			return set(128)
		case f.KeyBits >= 2048:
			return set(112)
		case f.KeyBits >= 1024:
			return set(80)
		}
	case "aes":
		return set(f.KeyBits)
	case "ec", "ecdsa", "ecdh", "x25519", "ed25519":
		return set(f.KeyBits / 2)
	}
	return nil
}

// WriteCBOM writes a CycloneDX 1.6 CBOM with one cryptographic-asset component per distinct asset and
// evidence occurrences for each location. No key material or file content is included.
func WriteCBOM(w io.Writer, r *Report) error {
	type agg struct {
		c   cdxComponent
		occ []cdxOccurrence
	}
	m := map[string]*agg{}
	var order []string
	for _, f := range r.Findings {
		if f.Suppressed {
			continue
		}
		name := f.Algorithm
		if f.KeyBitsKnown && (f.Facts["family"] == "rsa" || f.Facts["family"] == "aes" || f.Facts["family"] == "dh" || f.Facts["family"] == "dsa") {
			name += "-" + strconv.Itoa(f.KeyBits)
		}
		if pg := paramGroup(f); pg != "" {
			name += " " + pg
		}
		kind := assetType(f)
		key := kind + "|" + name + "|" + string(f.Operation)
		a, ok := m[key]
		if !ok {
			h := sha256.Sum256([]byte(key))
			comp := cdxComponent{Type: "cryptographic-asset", BomRef: "crypto-" + hex.EncodeToString(h[:8]), Name: name}
			cp := &cdxCrypto{AssetType: kind}
			switch kind {
			case "algorithm":
				prim := f.Primitive
				if !cdxPrimitives[prim] {
					prim = "other"
				}
				ap := &cdxAlgProps{Primitive: prim, Curve: f.Facts["curve"], CryptoFunctions: cdxFunctions(f.Operation),
					ClassicalSecurityLevel: classicalLevel(f), NistQuantumSecurityLevel: quantumLevel(f)}
				if ps := f.Facts["param_set"]; ps != "" {
					ap.ParameterSetIdentifier = ps
				} else if f.KeyBitsKnown {
					ap.ParameterSetIdentifier = strconv.Itoa(f.KeyBits)
				}
				switch strings.ToLower(f.Facts["mode"]) {
				case "cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr":
					ap.Mode = strings.ToLower(f.Facts["mode"])
				case "oaep":
					ap.Padding = "oaep"
				case "pkcs1v1.5":
					ap.Padding = "pkcs1v15"
				case "":
				default:
					ap.Mode = "other"
				}
				cp.AlgorithmProperties = ap
			case "certificate":
				cp.CertificateProps = &cdxCertProps{CertificateFormat: "X.509"}
			case "related-crypto-material":
				rel := &cdxRelated{Type: "private-key"}
				if f.RuleID == "CL-KEY-002" {
					rel.Type = "public-key"
				}
				if f.KeyBitsKnown {
					b := f.KeyBits
					rel.Size = &b
				}
				cp.RelatedMaterial = rel
			case "protocol":
				pp := &cdxProtoProps{Type: "tls", Version: f.Facts["protocol_version"]}
				if f.Facts["family"] != "tls" && f.Facts["family"] != "ssl" {
					pp.Type = "other"
				}
				cp.ProtocolProperties = pp
			}
			comp.CryptoProperties = cp
			comp.Properties = []cdxProperty{
				{Name: "ciphersight:severity", Value: string(f.Severity)},
				{Name: "ciphersight:pqc_status", Value: string(f.PQCStatus)},
				{Name: "ciphersight:operation", Value: string(f.Operation)},
			}
			a = &agg{c: comp}
			m[key] = a
			order = append(order, key)
		} else {
			// keep the worst severity / most exposed PQC status visible on the aggregate
			for i, p := range a.c.Properties {
				if p.Name == "ciphersight:severity" && domain.SeverityRank(f.Severity) > domain.SeverityRank(domain.Severity(p.Value)) {
					a.c.Properties[i].Value = string(f.Severity)
				}
			}
		}
		a.occ = append(a.occ, cdxOccurrence{Location: f.Location.Path, Line: max1(f.Location.Line), AdditionalContext: f.RuleID})
	}
	comps := []cdxComponent{}
	for _, k := range order {
		a := m[k]
		a.c.Evidence = &cdxEvidence{Occurrences: a.occ}
		comps = append(comps, a.c)
	}
	serialSeed := sha256.Sum256([]byte(r.Repository.Name + r.Repository.Commit + r.GeneratedAt.String()))
	u := hex.EncodeToString(serialSeed[:16])
	serial := fmt.Sprintf("urn:uuid:%s-%s-4%s-a%s-%s", u[0:8], u[8:12], u[13:16], u[17:20], u[20:32])
	meta := cdxMeta{Timestamp: r.GeneratedAt.UTC().Format("2006-01-02T15:04:05Z"),
		Tools:      cdxTools{Components: []cdxComponent{{Type: "application", Name: "CipherSight", Version: r.Tool.Version}}},
		Component:  &cdxComponent{Type: "application", Name: r.Repository.Name, Version: shortSHA(r.Repository.Commit)},
		Properties: []cdxProperty{{Name: "ciphersight:rulepack_version", Value: r.Tool.RulepackVersion}, {Name: "ciphersight:scan_mode", Value: string(r.Scan.Mode)}}}
	if r.Repository.Commit != "" {
		meta.Properties = append(meta.Properties, cdxProperty{Name: "ciphersight:commit", Value: r.Repository.Commit})
	}
	bom := cdxBOM{BomFormat: "CycloneDX", SpecVersion: "1.6", SerialNumber: serial, Version: 1, Metadata: meta, Components: comps}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(bom)
}

func shortSHA(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func assetType(f domain.Finding) string {
	switch {
	case f.RuleID == "CL-CERT-001" || f.RuleID == "CL-CERT-003" || f.Operation == domain.OpCertificate && f.Facts["family"] != "tls":
		return "certificate"
	case f.Operation == domain.OpKeyMaterial || f.RuleID == "CL-KEY-002":
		return "related-crypto-material"
	case f.Operation == domain.OpProtocol || f.Operation == domain.OpCertValidation || f.Facts["family"] == "tls" || f.Facts["family"] == "ssl":
		return "protocol"
	}
	return "algorithm"
}

// WriteDiffJSON writes a diff outcome (any JSON-marshalable value) with egress redaction already applied.
func WriteDiffJSON(w io.Writer, d any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(d)
}
