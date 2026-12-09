package analyzers

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strconv"
	"strings"
	"time"

	"github.com/kaanbozbek/ciphersight/internal/catalog"
	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/rules"
)

// X509 parses PEM/DER certificates and detects committed key material. Private keys are parsed in memory
// only to obtain algorithm and size; key bytes are never stored or emitted. Encrypted keys and keystores are
// not opened (no password is requested) and are reported in coverage.
type X509 struct {
	Now func() time.Time
}

// Name implements Analyzer.
func (X509) Name() string { return "x509" }

// Supports implements Analyzer.
func (X509) Supports(f *File) bool {
	if f.Lang == LangPEM || f.Lang == LangKeystore {
		return true
	}
	return bytes.Contains(f.Content, []byte("-----BEGIN ")) || (bytes.Contains(f.Content, []byte(" AAAA")) && (bytes.Contains(f.Content, []byte("ssh-")) || bytes.Contains(f.Content, []byte("ecdsa-sha2-"))))
}

func domain_unsupported(p, reason string) domain.UnsupportedItem {
	return domain.UnsupportedItem{Path: p, Reason: reason}
}

func lineOfOffset(b []byte, off int) int {
	if off < 0 {
		return 1
	}
	if off > len(b) {
		off = len(b)
	}
	return bytes.Count(b[:off], []byte("\n")) + 1
}

// describePrivateKey returns algorithm and bit size for a PEM private key without retaining it.
func describePrivateKey(b []byte) (alg, bits string) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return "unknown", ""
	}
	defer func() {
		for i := range blk.Bytes {
			blk.Bytes[i] = 0
		}
	}()
	switch {
	case strings.Contains(blk.Type, "ENCRYPTED") || blk.Headers["Proc-Type"] != "":
		return "unknown", ""
	case blk.Type == "RSA PRIVATE KEY":
		if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
			return "RSA", strconv.Itoa(k.N.BitLen())
		}
		return "RSA", ""
	case blk.Type == "EC PRIVATE KEY":
		if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
			return "EC", k.Curve.Params().Name
		}
		return "EC", ""
	case blk.Type == "DSA PRIVATE KEY":
		return "DSA", ""
	case blk.Type == "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return "unknown", ""
		}
		switch kk := k.(type) {
		case *rsa.PrivateKey:
			return "RSA", strconv.Itoa(kk.N.BitLen())
		case *ecdsa.PrivateKey:
			return "EC", kk.Curve.Params().Name
		case ed25519.PrivateKey:
			return "Ed25519", ""
		}
		return "unknown", ""
	case blk.Type == "OPENSSH PRIVATE KEY":
		alg, bits, curve, _ := openSSHPrivateKeyInfo(blk.Bytes)
		if curve != "" {
			return "EC", curve
		}
		return alg, bits
	}
	return "unknown", ""
}

func pubKeyCaps(pub any) map[string]string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return map[string]string{"alg": "RSA", "bits": strconv.Itoa(k.N.BitLen())}
	case *ecdsa.PublicKey:
		return map[string]string{"alg": "EC", "curve": catalog.NormalizeCurve(k.Curve.Params().Name)}
	case ed25519.PublicKey:
		return map[string]string{"alg": "Ed25519"}
	}
	return map[string]string{"alg": "unknown"}
}

// Analyze implements Analyzer.
func (a X509) Analyze(f *File, pack *rules.Pack, res *Result) {
	now := time.Now()
	if a.Now != nil {
		now = a.Now()
	}
	res.Analyzers = append(res.Analyzers, "x509")
	if f.Lang == LangKeystore || isJKS(f.Content) {
		res.Observations = append(res.Observations, Observation{RuleID: "CL-KEY-003", Line: 1, Synthetic: true,
			Evidence: "Keystore file (" + strings.ToLower(f.Path[strings.LastIndex(f.Path, ".")+1:]) + ") — contents not opened", Captures: map[string]string{}, Method: "x509"})
		res.Unsupported = append(res.Unsupported, domain_unsupported(f.Path, "PKCS#12/JKS keystore: password-protected contents not opened"))
		return
	}
	data := f.Content
	if bytes.Contains(data, []byte(" AAAA")) {
		sshPublicKeys(f, res)
	}
	if bytes.Contains(data, []byte("-----BEGIN PGP ")) {
		pgpKeys(f, res) // armored OpenPGP blocks are not PEM; pem.Decode skips them below
	}
	if !bytes.Contains(data, []byte("-----BEGIN ")) {
		// DER?
		if cert, err := x509.ParseCertificate(data); err == nil {
			a.cert(f, cert, 1, now, res)
		} else if caps, sig, cn, iss, na, ok := rawCertInfo(data); ok {
			a.certObs(f, 1, caps, sig, cn, iss, na, now, res, structuralNote)
		} else if f.Lang == LangPEM && !bytes.Contains(data, []byte(" AAAA")) {
			res.Unsupported = append(res.Unsupported, domain_unsupported(f.Path, "binary key/certificate format not recognised"))
		}
		return
	}
	rest := data
	consumed := 0
	for len(rest) > 0 {
		idx := bytes.Index(rest, []byte("-----BEGIN "))
		if idx < 0 {
			break
		}
		startOff := consumed + idx
		blk, r2 := pem.Decode(rest[idx:])
		line := lineOfOffset(data, startOff)
		if blk == nil {
			// malformed / truncated block: inspect header only
			hdrEnd := bytes.IndexByte(rest[idx:], '\n')
			hdr := string(rest[idx:])
			if hdrEnd > 0 {
				hdr = string(rest[idx : idx+hdrEnd])
			}
			if strings.Contains(hdr, "PRIVATE KEY-----") {
				alg := "unknown"
				switch {
				case strings.Contains(hdr, "RSA"):
					alg = "RSA"
				case strings.Contains(hdr, "EC "):
					alg = "EC"
				case strings.Contains(hdr, "DSA"):
					alg = "DSA"
				}
				res.Observations = append(res.Observations, Observation{RuleID: "CL-KEY-001", Line: line, Synthetic: true,
					Evidence: strings.TrimSpace(hdr) + " [REDACTED]", Captures: map[string]string{"alg": alg, "keyformat": "unparsed"}, Method: "x509",
					Rationale: []string{"Private key header found but the block could not be decoded; algorithm inferred from header only."}})
			}
			step := idx + len("-----BEGIN ")
			consumed += step
			rest = rest[step:]
			continue
		}
		consumed += len(rest) - len(r2)
		rest = r2
		switch {
		case blk.Type == "CERTIFICATE":
			cert, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				if caps, sig, cn, iss, na, ok := rawCertInfo(blk.Bytes); ok {
					a.certObs(f, line, caps, sig, cn, iss, na, now, res, structuralNote)
					continue
				}
				res.Unsupported = append(res.Unsupported, domain_unsupported(f.Path, "certificate at line "+strconv.Itoa(line)+" could not be parsed"))
				continue
			}
			a.cert(f, cert, line, now, res)
		case strings.HasSuffix(blk.Type, "PRIVATE KEY"):
			enc := strings.Contains(blk.Type, "ENCRYPTED") || blk.Headers["Proc-Type"] != ""
			pemBytes := pem.EncodeToMemory(blk)
			alg, bits := describePrivateKey(pemBytes)
			for i := range pemBytes {
				pemBytes[i] = 0
			}
			for i := range blk.Bytes {
				blk.Bytes[i] = 0
			}
			caps := map[string]string{"alg": alg}
			if alg == "EC" {
				caps["curve"] = catalog.NormalizeCurve(bits)
			} else {
				caps["bits"] = bits
			}
			var rat []string
			if enc {
				caps["keyformat"] = "encrypted"
				rat = append(rat, "Encrypted private key: not opened (no password requested); algorithm unknown.")
				res.Unsupported = append(res.Unsupported, domain_unsupported(f.Path, "encrypted private key not opened"))
			}
			res.Observations = append(res.Observations, Observation{RuleID: "CL-KEY-001", Line: line, Synthetic: true,
				Evidence: "-----BEGIN " + blk.Type + "----- [REDACTED]", Captures: caps, Method: "x509", Rationale: rat})
		case blk.Type == "PUBLIC KEY":
			pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
			if caps := pubKeyCaps(pub); err == nil && caps["alg"] == "unknown" || err != nil {
				if caps, ok := rawSPKICaps(blk.Bytes); ok {
					res.Observations = append(res.Observations, Observation{RuleID: "CL-KEY-002", Line: line, Synthetic: true,
						Evidence: "-----BEGIN PUBLIC KEY----- (" + caps["alg"] + ")", Captures: caps, Method: "x509", Rationale: []string{structuralNote}})
					continue
				}
			}
			if err != nil {
				res.Unsupported = append(res.Unsupported, domain_unsupported(f.Path, "public key at line "+strconv.Itoa(line)+" could not be parsed"))
				continue
			}
			res.Observations = append(res.Observations, Observation{RuleID: "CL-KEY-002", Line: line, Synthetic: true,
				Evidence: "-----BEGIN PUBLIC KEY----- (" + pubKeyCaps(pub)["alg"] + ")", Captures: pubKeyCaps(pub), Method: "x509"})
		case blk.Type == "RSA PUBLIC KEY":
			if pub, err := x509.ParsePKCS1PublicKey(blk.Bytes); err == nil {
				res.Observations = append(res.Observations, Observation{RuleID: "CL-KEY-002", Line: line, Synthetic: true,
					Evidence: "-----BEGIN RSA PUBLIC KEY-----", Captures: pubKeyCaps(pub), Method: "x509"})
			}
		case blk.Type == "CERTIFICATE REQUEST", blk.Type == "NEW CERTIFICATE REQUEST":
			if csr, err := x509.ParseCertificateRequest(blk.Bytes); err == nil {
				res.Observations = append(res.Observations, Observation{RuleID: "CL-KEY-002", Line: line, Synthetic: true,
					Evidence: "-----BEGIN CERTIFICATE REQUEST----- (CN=" + csr.Subject.CommonName + ")", Captures: pubKeyCaps(csr.PublicKey), Method: "x509"})
			}
		}
	}
}

func isJKS(b []byte) bool {
	return len(b) >= 4 && b[0] == 0xFE && b[1] == 0xED && b[2] == 0xFE && b[3] == 0xED
}

const structuralNote = "The Go X.509 parser does not support this algorithm/curve; algorithm and curve were read from the SubjectPublicKeyInfo OIDs (no signature verification)."

func (a X509) cert(f *File, cert *x509.Certificate, line int, now time.Time, res *Result) {
	caps := pubKeyCaps(cert.PublicKey)
	if caps["alg"] == "unknown" { // e.g. X25519 keys parse but are not mapped above
		if c, ok := rawSPKICaps(cert.RawSubjectPublicKeyInfo); ok {
			caps = c
		}
	}
	issuer := cert.Issuer.CommonName
	if issuer == "" {
		issuer = cert.Issuer.String()
	}
	a.certObs(f, line, caps, cert.SignatureAlgorithm.String(), cert.Subject.CommonName, issuer, cert.NotAfter, now, res, "")
}

func (a X509) certObs(f *File, line int, caps map[string]string, sig, cn, issuer string, notAfter, now time.Time, res *Result, note string) {
	var baseRat []string
	if note != "" {
		baseRat = []string{note}
	}
	caps["sigalg"] = sig
	caps["expires"] = notAfter.UTC().Format("2006-01-02")
	ev := "Certificate CN=" + cn + " issuer=" + issuer + " sig=" + sig + " notAfter=" + caps["expires"]
	res.Observations = append(res.Observations, Observation{RuleID: "CL-CERT-001", Line: line, Synthetic: true, Evidence: ev, Captures: caps, Method: "x509", Rationale: baseRat})
	s := strings.ToUpper(sig)
	if strings.Contains(s, "MD5") || strings.Contains(s, "SHA1") || strings.Contains(s, "MD2") {
		h := "SHA1"
		if strings.Contains(s, "MD5") {
			h = "MD5"
		}
		alg := "RSA"
		if strings.Contains(s, "ECDSA") {
			alg = "ECDSA"
		}
		res.Observations = append(res.Observations, Observation{RuleID: "CL-CERT-002", Line: line, Synthetic: true, Evidence: ev,
			Captures: map[string]string{"alg": h + "with" + alg}, Method: "x509"})
	}
	if now.After(notAfter) {
		res.Observations = append(res.Observations, Observation{RuleID: "CL-CERT-003", Line: line, Synthetic: true, Evidence: ev,
			Captures: map[string]string{"state": "expired", "expires": caps["expires"]}, Method: "x509",
			Rationale: []string{"Certificate expired on " + caps["expires"] + "."}})
	} else if notAfter.Sub(now) < 30*24*time.Hour {
		res.Observations = append(res.Observations, Observation{RuleID: "CL-CERT-003", Line: line, Synthetic: true, Evidence: ev,
			Captures: map[string]string{"state": "expiring", "expires": caps["expires"]}, Method: "x509",
			Rationale: []string{"Certificate expires within 30 days (" + caps["expires"] + ")."}})
	}
}
