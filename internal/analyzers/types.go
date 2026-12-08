// Package analyzers turns file content into rule observations. Analyzers never execute,
// compile or import repository code; they only parse text and structured data in memory.
package analyzers

import (
	"bytes"
	"path"
	"strings"

	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/rules"
)

// Observation is a raw detection produced by an analyzer for a rule.
type Observation struct {
	RuleID      string
	Line        int
	Evidence    string            // raw source line or synthesized description; redacted later
	Synthetic   bool              // evidence was synthesized (never raw secret-bearing content)
	Captures    map[string]string // named captures used by rule templates
	Method      string            // go-ast | lexical | yaml | x509 | regex-fallback
	Confidence  domain.Confidence // optional override
	Rationale   []string
	BitsDynamic bool // a key-size argument exists but could not be resolved statically
}

// File is a unit of analysis.
type File struct {
	Path    string
	Lang    string
	Content []byte
	lines   []string
}

// Lines returns the file split into lines (1-based access via Line).
func (f *File) Lines() []string {
	if f.lines == nil {
		f.lines = strings.Split(string(f.Content), "\n")
	}
	return f.lines
}

// Line returns the 1-based line, or "".
func (f *File) Line(n int) string {
	ls := f.Lines()
	if n < 1 || n > len(ls) {
		return ""
	}
	return strings.TrimRight(ls[n-1], "\r")
}

// Window returns lines [n-before, n+after] joined.
func (f *File) Window(n, before, after int) string {
	ls := f.Lines()
	lo, hi := n-before, n+after
	if lo < 1 {
		lo = 1
	}
	if hi > len(ls) {
		hi = len(ls)
	}
	if lo > hi {
		return ""
	}
	return strings.Join(ls[lo-1:hi], "\n")
}

// Result collects analyzer output.
type Result struct {
	Observations []Observation
	Unsupported  []domain.UnsupportedItem
	Notes        []string
	Analyzers    []string
}

// Analyzer is implemented by each detection backend.
type Analyzer interface {
	Name() string
	Supports(f *File) bool
	Analyze(f *File, pack *rules.Pack, res *Result)
}

// Language identifiers.
const (
	LangGo         = "go"
	LangJava       = "java"
	LangPython     = "python"
	LangJavaScript = "javascript"
	LangTypeScript = "typescript"
	LangYAML       = "yaml"
	LangJSON       = "json"
	LangXML        = "xml"
	LangProperties = "properties"
	LangTerraform  = "terraform"
	LangNginx      = "nginx"
	LangHAProxy    = "haproxy"
	LangOpenSSL    = "openssl"
	LangConfig     = "config"
	LangPEM        = "pem"
	LangKeystore   = "keystore"
	LangDocs       = "docs"
	LangDotnet     = "dotnet"
	LangC          = "c" // C and C++
	LangRust       = "rust"
	LangPHP        = "php"
	LangRuby       = "ruby"
	LangShell      = "shell"     // shell/PowerShell scripts, Dockerfiles, Makefiles, CI scripts
	LangSSHConfig  = "sshconfig" // sshd_config / ssh_config
	LangSwift      = "swift"     // Swift / Objective-C (CryptoKit, CommonCrypto, Security framework)
	LangFallback   = "fallback"  // Perl, Lua, Dart, ...: low-confidence regex only
	LangUnknown    = ""
)

var extLang = map[string]string{
	".go": LangGo, ".java": LangJava, ".kt": LangJava, ".kts": LangJava, ".scala": LangJava, ".groovy": LangJava,
	".py": LangPython, ".pyw": LangPython,
	".js": LangJavaScript, ".mjs": LangJavaScript, ".cjs": LangJavaScript, ".jsx": LangJavaScript,
	".ts": LangTypeScript, ".tsx": LangTypeScript, ".mts": LangTypeScript, ".cts": LangTypeScript,
	".yaml": LangYAML, ".yml": LangYAML, ".json": LangJSON, ".xml": LangXML, ".plist": LangXML, ".entitlements": LangXML,
	".properties": LangProperties, ".tf": LangTerraform, ".tfvars": LangTerraform, ".hcl": LangTerraform,
	".cnf": LangOpenSSL, ".cf": LangConfig,
	".pem": LangPEM, ".crt": LangPEM, ".cer": LangPEM, ".der": LangPEM, ".key": LangPEM, ".pub": LangPEM, ".csr": LangPEM, ".asc": LangPEM,
	".p12": LangKeystore, ".pfx": LangKeystore, ".jks": LangKeystore, ".keystore": LangKeystore, ".bks": LangKeystore, ".truststore": LangKeystore,
	".md": LangDocs, ".rst": LangDocs, ".adoc": LangDocs, ".txt": LangDocs,
	".c": LangC, ".h": LangC, ".cc": LangC, ".cpp": LangC, ".cxx": LangC, ".hpp": LangC, ".hh": LangC, ".hxx": LangC, ".m": LangC, ".mm": LangC,
	".cs": LangDotnet, ".vb": LangDotnet, ".fs": LangDotnet,
	".rs": LangRust, ".php": LangPHP, ".rb": LangRuby, ".rake": LangRuby,
	".sh": LangShell, ".bash": LangShell, ".zsh": LangShell, ".ps1": LangShell, ".psm1": LangShell, ".mk": LangShell,
	".security": LangProperties, ".ovpn": LangConfig,
	".swift": LangSwift, ".pl": LangFallback, ".lua": LangFallback, ".dart": LangFallback, ".ex": LangFallback, ".exs": LangFallback, ".erl": LangFallback, ".clj": LangFallback,
}

// DetectLanguage infers the analysis language from the path and leading content.
func DetectLanguage(p string, head []byte) string {
	base := strings.ToLower(path.Base(p))
	ext := strings.ToLower(path.Ext(base))
	switch {
	case base == "sshd_config" || base == "ssh_config" || strings.HasSuffix(base, ".sshd_config") || strings.HasSuffix(base, ".ssh_config") || (base == "config" && strings.Contains(p, ".ssh/")) || strings.HasPrefix(p, "etc/ssh/") && strings.HasSuffix(base, ".conf"):
		return LangSSHConfig
	case base == "authorized_keys" || base == "authorized_keys2" || base == "known_hosts" || base == "ssh_known_hosts":
		return LangPEM // OpenSSH public keys: parsed by the key analyzer
	case base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile") || base == "makefile" || base == "gnumakefile" || base == "jenkinsfile" || base == "containerfile":
		return LangShell
	case base == "java.security":
		return LangProperties
	case base == "nginx.conf" || strings.HasSuffix(base, ".nginx") || (ext == ".conf" && (strings.Contains(strings.ToLower(p), "nginx") || bytes.Contains(head, []byte("server {")) || bytes.Contains(head, []byte("ssl_protocols")))):
		return LangNginx
	case base == "haproxy.cfg" || (ext == ".cfg" && bytes.Contains(head, []byte("frontend "))):
		return LangHAProxy
	case base == "openssl.cnf" || base == "openssl.cfg":
		return LangOpenSSL
	case ext == ".conf" || ext == ".cfg" || ext == ".ini" || ext == ".toml" || ext == ".env":
		return LangConfig
	}
	if l, ok := extLang[ext]; ok {
		return l
	}
	return LangUnknown
}

// IsBinary reports whether data looks binary (NUL byte in the first 8 KiB).
func IsBinary(data []byte) bool {
	n := len(data)
	if n > 8192 {
		n = 8192
	}
	return bytes.IndexByte(data[:n], 0) >= 0
}
