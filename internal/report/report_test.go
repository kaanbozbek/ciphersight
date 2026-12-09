package report_test

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/kaanbozbek/ciphersight/internal/app"
	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/report"
)

var update = flag.Bool("update", false, "update golden files")

func buildFixtureReport(t *testing.T) (*report.Report, *app.Service) {
	t.Helper()
	svc, err := app.New()
	if err != nil {
		t.Fatal(err)
	}
	fixed := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	svc.Now = func() time.Time { return fixed }
	svc.Engine.Now = svc.Now
	dir, _ := filepath.Abs("../../testdata/fixtures/sample-app")
	out, err := svc.ScanCurrent(context.Background(), dir, domain.ScanOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pr, _ := svc.ApplyPolicy(out, "default", nil, "", nil)
	rep := report.Build(report.Input{Version: "golden", RulepackVer: svc.Pack.Version, Repo: report.RepoInfo{Name: "sample-app", Snapshot: "directory"},
		Mode: out.Mode, Options: out.Options, Started: fixed, Finished: fixed, Baseline: "none", Findings: out.Findings, Coverage: out.Coverage, Policy: pr, Now: fixed})
	return rep, svc
}

func compile(t *testing.T, main string) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	dir, _ := filepath.Abs("../../testdata/schemas")
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		var id string
		if m, ok := doc.(map[string]any); ok {
			id, _ = m["$id"].(string)
		}
		if id == "" {
			id = "https://schemas.example.invalid/" + filepath.Base(f)
		}
		if err := c.AddResource(id, doc); err != nil {
			t.Fatal(err)
		}
		if filepath.Base(f) == main {
			main = id
		}
	}
	// CycloneDX refers to spdx/jsf by relative names
	s, err := c.Compile(main)
	if err != nil {
		t.Fatalf("compile %s: %v", main, err)
	}
	return s
}

func validate(t *testing.T, s *jsonschema.Schema, data []byte) {
	t.Helper()
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(inst); err != nil {
		t.Fatalf("schema validation failed: %v", err)
	}
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join("../../testdata/golden", name)
	if *update {
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("golden %s missing (run go test ./internal/report -update): %v", name, err)
	}
	if !bytes.Equal(bytes.TrimSpace(want), bytes.TrimSpace(got)) {
		t.Fatalf("golden %s differs; run `go test ./internal/report -update` if the change is intended", name)
	}
}

func TestSARIFValidAndGolden(t *testing.T) {
	rep, svc := buildFixtureReport(t)
	var b bytes.Buffer
	if err := report.WriteSARIF(&b, rep, svc.Pack); err != nil {
		t.Fatal(err)
	}
	validate(t, compile(t, "sarif-schema-2.1.0.json"), b.Bytes())
	golden(t, "sample-app.sarif.json", b.Bytes())
}

func TestCBOMValidAndGolden(t *testing.T) {
	rep, _ := buildFixtureReport(t)
	var b bytes.Buffer
	if err := report.WriteCBOM(&b, rep); err != nil {
		t.Fatal(err)
	}
	validate(t, compile(t, "bom-1.6.schema.json"), b.Bytes())
	var bom map[string]any
	_ = json.Unmarshal(b.Bytes(), &bom)
	if bom["specVersion"] != "1.6" || len(bom["components"].([]any)) == 0 {
		t.Fatal("CBOM has no components")
	}
	golden(t, "sample-app.cbom.json", b.Bytes())
}

func TestJSONGolden(t *testing.T) {
	rep, _ := buildFixtureReport(t)
	var b bytes.Buffer
	if err := report.WriteJSON(&b, rep); err != nil {
		t.Fatal(err)
	}
	var back report.Report
	if err := json.Unmarshal(b.Bytes(), &back); err != nil || back.Schema != report.SchemaVersion {
		t.Fatalf("round trip: %v", err)
	}
	// coverage paths are absolute-path free; golden is stable
	golden(t, "sample-app.report.json", b.Bytes())
}

func TestHTMLIsSelfContainedAndEscaped(t *testing.T) {
	rep, _ := buildFixtureReport(t)
	rep.Findings = append(rep.Findings, domain.Finding{RuleID: "CL-X-001", RuleTitle: `<img src=x onerror=alert(1)>`, Algorithm: `"><script>alert(2)</script>`,
		EvidenceRedacted: `<script>alert(3)</script>`, Location: domain.Location{Path: `a/<b>.py`, Line: 1}, Severity: domain.SeverityHigh, PQCStatus: domain.PQCUnknown,
		Lifecycle: domain.LifecycleNew})
	var b bytes.Buffer
	if err := report.WriteHTML(&b, rep); err != nil {
		t.Fatal(err)
	}
	h := b.String()
	for _, bad := range []string{"<script", "<img src=x", "<img ", "<link ", `src="http`, "cdn.", "@import"} {
		if strings.Contains(h, bad) {
			t.Errorf("HTML report contains %q", bad)
		}
	}
	for _, sec := range []string{"Executive summary", "Scan scope", "Risk distribution", "Post-quantum exposure", "Cryptographic inventory", "Migration backlog", "History", "Findings", "Methodology"} {
		if !strings.Contains(h, sec) {
			t.Errorf("HTML report missing section %q", sec)
		}
	}
	if !strings.Contains(h, "&lt;script&gt;alert(3)&lt;/script&gt;") {
		t.Error("evidence not escaped")
	}
}

// Guards against a vacuous validator: invalid documents must be rejected.
func TestSchemaValidatorsRejectInvalidDocuments(t *testing.T) {
	sarif := compile(t, "sarif-schema-2.1.0.json")
	bad := []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"message":{"text":"m"},"level":"fatal"}]}]}`)
	inst, _ := jsonschema.UnmarshalJSON(bytes.NewReader(bad))
	if sarif.Validate(inst) == nil {
		t.Fatal("SARIF validator accepted an invalid level")
	}
	cdx := compile(t, "bom-1.6.schema.json")
	badBom := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"cryptographic-asset","name":"x","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"quantum-magic"}}}]}`)
	inst2, _ := jsonschema.UnmarshalJSON(bytes.NewReader(badBom))
	if cdx.Validate(inst2) == nil {
		t.Fatal("CycloneDX validator accepted an invalid primitive")
	}
}
