package analyzers

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"

	"github.com/kaanbozbek/ciphersight/internal/catalog"
	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/rules"
)

// GoAST parses Go source with go/parser (no type checking, no build, no imports executed) and resolves
// import aliases so that calls like `h := xmd5.New()` are attributed to crypto/md5.
type GoAST struct{}

// Name implements Analyzer.
func (GoAST) Name() string { return "go-ast" }

// Supports implements Analyzer.
func (GoAST) Supports(f *File) bool { return f.Lang == LangGo }

var hashCtor = map[string]string{
	"crypto/md5.New": "MD5", "crypto/md5.Sum": "MD5",
	"crypto/sha1.New": "SHA-1", "crypto/sha1.Sum": "SHA-1",
	"crypto/sha256.New": "SHA-256", "crypto/sha256.Sum256": "SHA-256", "crypto/sha256.New224": "SHA-224", "crypto/sha256.Sum224": "SHA-224",
	"crypto/sha512.New": "SHA-512", "crypto/sha512.Sum512": "SHA-512", "crypto/sha512.New384": "SHA-384", "crypto/sha512.Sum384": "SHA-384",
	"crypto/sha3.New256": "SHA3-256", "crypto/sha3.New384": "SHA3-384", "crypto/sha3.New512": "SHA3-512", "crypto/sha3.Sum256": "SHA3-256",
	"golang.org/x/crypto/sha3.New256": "SHA3-256", "golang.org/x/crypto/sha3.New512": "SHA3-512",
}

// goAlg maps fully-qualified calls/refs to algorithm identifiers understood by the catalog.
var goAlg = map[string]string{
	"crypto/des.NewCipher": "DES", "crypto/des.NewTripleDESCipher": "3DES", "crypto/rc4.NewCipher": "RC4",
	"crypto/rsa.EncryptPKCS1v15": "RSA/ECB/PKCS1Padding", "crypto/rsa.DecryptPKCS1v15": "RSA/ECB/PKCS1Padding",
	"crypto/rsa.EncryptOAEP": "RSA/ECB/OAEPPadding", "crypto/rsa.DecryptOAEP": "RSA/ECB/OAEPPadding",
	"crypto/rsa.SignPKCS1v15": "RSASSA-PKCS1-v1_5", "crypto/rsa.SignPSS": "RSA-PSS",
	"crypto/ecdsa.GenerateKey": "ECDSA", "crypto/ecdsa.Sign": "ECDSA", "crypto/ecdsa.SignASN1": "ECDSA",
	"crypto/ecdh.P256": "ECDH", "crypto/ecdh.P384": "ECDH", "crypto/ecdh.P521": "ECDH", "crypto/ecdh.X25519": "X25519",
	"github.com/decred/dcrd/dcrec/secp256k1/v4.GeneratePrivateKey": "ECDSA", "github.com/ethereum/go-ethereum/crypto.GenerateKey": "ECDSA",
	"golang.org/x/crypto/argon2.IDKey": "Argon2id", "golang.org/x/crypto/argon2.Key": "Argon2i",
	"crypto/mlkem.GenerateKey768": "ML-KEM-768", "crypto/mlkem.NewDecapsulationKey768": "ML-KEM-768", "crypto/mlkem.NewEncapsulationKey768": "ML-KEM-768",
	"crypto/mlkem.GenerateKey1024": "ML-KEM-1024", "crypto/mlkem.NewDecapsulationKey1024": "ML-KEM-1024", "crypto/mlkem.NewEncapsulationKey1024": "ML-KEM-1024",
	"github.com/cloudflare/circl/kem/kyber/kyber768.Scheme": "Kyber768", "github.com/cloudflare/circl/kem/kyber/kyber1024.Scheme": "Kyber1024",
	"github.com/cloudflare/circl/kem/mlkem/mlkem768.Scheme": "ML-KEM-768",
	"golang.org/x/crypto/curve25519.X25519":                 "X25519", "golang.org/x/crypto/curve25519.ScalarMult": "X25519", "golang.org/x/crypto/curve25519.ScalarBaseMult": "X25519",
	"golang.org/x/crypto/nacl/box.GenerateKey": "X25519", "golang.org/x/crypto/nacl/box.Seal": "X25519", "golang.org/x/crypto/nacl/box.Open": "X25519",
	"golang.org/x/crypto/nacl/box.Precompute": "X25519", "golang.org/x/crypto/nacl/box.SealAnonymous": "X25519",
	"golang.org/x/crypto/nacl/sign.GenerateKey": "Ed25519", "golang.org/x/crypto/nacl/sign.Sign": "Ed25519",
	"golang.org/x/crypto/ed25519.GenerateKey": "Ed25519", "golang.org/x/crypto/ed25519.Sign": "Ed25519",
	"golang.org/x/crypto/nacl/secretbox.Seal": "XSalsa20-Poly1305", "golang.org/x/crypto/nacl/secretbox.Open": "XSalsa20-Poly1305",
	"golang.org/x/crypto/chacha20poly1305.New": "ChaCha20-Poly1305", "golang.org/x/crypto/chacha20poly1305.NewX": "ChaCha20-Poly1305",
	"golang.org/x/crypto/ssh.InsecureIgnoreHostKey": "SSH",
}

var goCurve = map[string]string{
	"github.com/decred/dcrd/dcrec/secp256k1/v4.GeneratePrivateKey": "secp256k1", "github.com/ethereum/go-ethereum/crypto.GenerateKey": "secp256k1",
}

func baseCaps(full string) map[string]string {
	pkgPath := full[:strings.LastIndex(full, ".")]
	caps := map[string]string{"fn": full[strings.LastIndex(full, ".")+1:], "pkg": pkgPath[strings.LastIndex(pkgPath, "/")+1:]}
	if a, ok := goAlg[full]; ok {
		caps["alg"] = a
	}
	if c, ok := goCurve[full]; ok {
		caps["curve"] = c
	}
	if c := curveFromName(full); c != "" {
		caps["curve"] = c
	}
	u := strings.ToUpper(caps["fn"])
	switch {
	case strings.Contains(u, "RC4"):
		caps["alg"] = "RC4"
	case strings.Contains(u, "3DES"):
		caps["alg"] = "3DES"
	}
	return caps
}

type goFile struct {
	f       *File
	fset    *token.FileSet
	imports map[string]string // local name -> import path
	consts  map[string]string // identifier -> literal value
}

func (g *goFile) resolveSel(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.SelectorExpr:
		if id, ok := x.X.(*ast.Ident); ok {
			if p, ok := g.imports[id.Name]; ok {
				return p + "." + x.Sel.Name
			}
		}
	case *ast.StarExpr:
		return g.resolveSel(x.X)
	case *ast.UnaryExpr:
		return g.resolveSel(x.X)
	case *ast.CallExpr:
		return g.resolveSel(x.Fun)
	}
	return ""
}

func (g *goFile) literal(e ast.Expr) (string, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		v := x.Value
		if x.Kind == token.STRING {
			if u, err := strconv.Unquote(v); err == nil {
				v = u
			}
		}
		return v, true
	case *ast.Ident:
		if x.Name == "true" || x.Name == "false" || x.Name == "nil" {
			return x.Name, true
		}
		if v, ok := g.consts[x.Name]; ok {
			return v, true
		}
	case *ast.ParenExpr:
		return g.literal(x.X)
	case *ast.BinaryExpr:
		// simple constant folding for a * b (e.g. 4 * 1024)
		l, ok1 := g.literal(x.X)
		r, ok2 := g.literal(x.Y)
		li, e1 := strconv.Atoi(l)
		ri, e2 := strconv.Atoi(r)
		if ok1 && ok2 && e1 == nil && e2 == nil {
			switch x.Op {
			case token.MUL:
				return strconv.Itoa(li * ri), true
			case token.ADD:
				return strconv.Itoa(li + ri), true
			case token.SHL:
				return strconv.Itoa(li << ri), true
			}
		}
	}
	if s := g.resolveSel(e); s != "" {
		return s, true
	}
	return "", false
}

func curveFromName(full string) string {
	if full == "" {
		return ""
	}
	name := full[strings.LastIndex(full, ".")+1:]
	switch name {
	case "P224", "P256", "P384", "P521", "X25519", "CurveP256", "CurveP384", "CurveP521":
		return catalog.NormalizeCurve(strings.TrimPrefix(name, "Curve"))
	}
	return ""
}

// Analyze implements Analyzer.
func (GoAST) Analyze(f *File, pack *rules.Pack, res *Result) {
	fset := token.NewFileSet()
	af, err := parser.ParseFile(fset, f.Path, f.Content, parser.SkipObjectResolution)
	if err != nil {
		res.Unsupported = append(res.Unsupported, domain.UnsupportedItem{Path: f.Path, Reason: "go parse error; falling back to lexical rules"})
		return
	}
	res.Analyzers = append(res.Analyzers, "go-ast")
	g := &goFile{f: f, fset: fset, imports: map[string]string{}, consts: map[string]string{}}
	for _, im := range af.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		name := p[strings.LastIndex(p, "/")+1:]
		if im.Name != nil {
			if im.Name.Name == "_" || im.Name.Name == "." {
				continue
			}
			name = im.Name.Name
		}
		g.imports[name] = p
	}
	// collect simple constants (package and function level)
	ast.Inspect(af, func(n ast.Node) bool {
		if vs, ok := n.(*ast.ValueSpec); ok {
			for i, nm := range vs.Names {
				if i < len(vs.Values) {
					if v, ok := g.literal(vs.Values[i]); ok {
						g.consts[nm.Name] = v
					}
				}
			}
		}
		if as, ok := n.(*ast.AssignStmt); ok && as.Tok == token.DEFINE && len(as.Lhs) == len(as.Rhs) {
			for i, l := range as.Lhs {
				if id, ok := l.(*ast.Ident); ok {
					if lit, ok := as.Rhs[i].(*ast.BasicLit); ok {
						if v, ok := g.literal(lit); ok {
							g.consts[id.Name] = v
						}
					}
				}
			}
		}
		return true
	})

	var goRules []*rules.Rule
	for _, r := range pack.Rules {
		if r.Matcher.Type == rules.MatcherGoAST && r.AppliesTo(LangGo) {
			goRules = append(goRules, r)
		}
	}
	type key struct {
		rule string
		line int
	}
	seen := map[key]bool{}
	emit := func(r *rules.Rule, pos token.Pos, caps map[string]string, conf domain.Confidence, rat []string, dyn bool) {
		line := fset.Position(pos).Line
		k := key{r.ID, line}
		if seen[k] {
			return
		}
		seen[k] = true
		res.Observations = append(res.Observations, Observation{RuleID: r.ID, Line: line, Evidence: f.Line(line), Captures: caps, Method: "go-ast", Confidence: conf, Rationale: rat, BitsDynamic: dyn})
	}
	callFuncs := map[*ast.SelectorExpr]bool{}
	for _, im := range af.Imports {
		ip, _ := strconv.Unquote(im.Path.Value)
		for _, r := range goRules {
			for _, want := range r.Matcher.Imports {
				if ip == want || strings.HasSuffix(want, "/...") && (ip == strings.TrimSuffix(want, "/...") || strings.HasPrefix(ip, strings.TrimSuffix(want, "..."))) {
					emit(r, im.Pos(), map[string]string{"import": ip, "pkg": ip[strings.LastIndex(ip, "/")+1:], "alg": importAlg(ip)}, "", nil, false)
				}
			}
		}
	}

	ast.Inspect(af, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			full := g.resolveSel(x.Fun)
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
				callFuncs[sel] = true
			}
			if full == "" {
				return true
			}
			for _, r := range goRules {
				if !contains(r.Matcher.Calls, full) {
					continue
				}
				caps := baseCaps(full)
				var rat []string
				dyn := false
				if h, ok := hashCtor[full]; ok {
					caps["hash"] = h
				}
				if d := digitsSuffix(caps["fn"]); d != "" {
					caps["param"] = d
				}
				for _, mode := range []string{"CBC", "CTR", "CFB", "OFB", "GCM"} {
					if strings.Contains(caps["fn"], mode) {
						caps["mode"] = mode
					}
				}
				for _, a := range x.Args {
					s := g.resolveSel(a)
					if h, ok := hashCtor[s]; ok && caps["hash"] == "" {
						caps["hash"] = h
					}
					if c := curveFromName(s); c != "" && caps["curve"] == "" {
						caps["curve"] = c
					}
				}
				if r.Matcher.BitsArg != nil {
					i := *r.Matcher.BitsArg
					if i < len(x.Args) {
						if v, ok := g.literal(x.Args[i]); ok {
							if _, err := strconv.Atoi(v); err == nil {
								caps["bits"] = v
							} else {
								dyn = true
							}
						} else {
							dyn = true
							rat = append(rat, "Key size argument is computed at runtime and could not be resolved statically.")
						}
					}
				}
				if r.Matcher.IterArg != nil {
					i := *r.Matcher.IterArg
					if i < len(x.Args) {
						if v, ok := g.literal(x.Args[i]); ok {
							if _, err := strconv.Atoi(v); err == nil {
								caps["iter"] = v
							}
						}
					}
				}
				emit(r, x.Pos(), caps, "", rat, dyn)
			}
		case *ast.SelectorExpr:
			if callFuncs[x] {
				return true
			}
			full := g.resolveSel(x)
			if full == "" {
				return true
			}
			for _, r := range goRules {
				if !contains(r.Matcher.Refs, full) {
					continue
				}
				caps := baseCaps(full)
				caps["ref"], caps["version"] = caps["fn"], caps["fn"]
				emit(r, x.Pos(), caps, "", nil, false)
			}
		case *ast.CompositeLit:
			typ := g.resolveSel(x.Type)
			if typ == "" {
				return true
			}
			for _, el := range x.Elts {
				kv, ok := el.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				id, ok := kv.Key.(*ast.Ident)
				if !ok {
					continue
				}
				fieldName := typ + "." + id.Name
				val, _ := g.literal(kv.Value)
				for _, r := range goRules {
					for _, fm := range r.Matcher.Fields {
						if fm.Name == fieldName && (len(fm.Equals) == 0 || contains(fm.Equals, val)) {
							emit(r, kv.Pos(), map[string]string{"field": id.Name, "value": val}, "", nil, false)
						}
					}
				}
				// mark selector values inside MinVersion/MaxVersion so refs carry the field context
				if sel, ok := kv.Value.(*ast.SelectorExpr); ok && (id.Name == "MinVersion" || id.Name == "MaxVersion") {
					full := g.resolveSel(sel)
					for _, r := range goRules {
						if contains(r.Matcher.Refs, full) {
							caps := baseCaps(full)
							caps["ref"], caps["version"], caps["field"] = caps["fn"], caps["fn"], id.Name
							emit(r, sel.Pos(), caps, "", nil, false)
						}
					}
				}
			}
		case *ast.AssignStmt:
			// cfg.InsecureSkipVerify = true (type unknown without type-checking -> medium confidence)
			for i, l := range x.Lhs {
				sel, ok := l.(*ast.SelectorExpr)
				if !ok || i >= len(x.Rhs) {
					continue
				}
				val, _ := g.literal(x.Rhs[i])
				for _, r := range goRules {
					for _, fm := range r.Matcher.Fields {
						if strings.HasSuffix(fm.Name, "."+sel.Sel.Name) && (len(fm.Equals) == 0 || contains(fm.Equals, val)) {
							emit(r, sel.Pos(), map[string]string{"field": sel.Sel.Name, "value": val}, domain.ConfidenceMedium,
								[]string{"Field assignment matched by name; receiver type not verified (no type checking)."}, false)
						}
					}
				}
			}
		}
		return true
	})
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func digitsSuffix(s string) string {
	i := len(s)
	for i > 0 && s[i-1] >= '0' && s[i-1] <= '9' {
		i--
	}
	return s[i:]
}

// importAlg infers the algorithm family from well-known Go crypto library import paths.
func importAlg(ip string) string {
	l := strings.ToLower(ip)
	switch {
	case strings.Contains(l, "sm2"):
		return "SM2"
	case strings.Contains(l, "gost"):
		return "GOST3410-2012"
	case strings.Contains(l, "bls12-381") || strings.Contains(l, "bls12381") || strings.Contains(l, "blst") || strings.HasSuffix(l, "/bls"):
		return "BLS12-381"
	case strings.Contains(l, "bn254") || strings.Contains(l, "bn256"):
		return "BN254"
	case strings.Contains(l, "mldsa"):
		return "ML-DSA"
	case strings.Contains(l, "mlkem"):
		return "ML-KEM"
	case strings.Contains(l, "slhdsa") || strings.Contains(l, "sphincs"):
		return "SLH-DSA"
	case strings.Contains(l, "ed448"):
		return "Ed448"
	case strings.Contains(l, "hqc"):
		return "HQC"
	}
	return "unknown"
}
