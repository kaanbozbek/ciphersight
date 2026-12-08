// Package catalog normalises algorithm identifiers and provides baseline classical/PQC assessments.
//
// The catalog deliberately keeps the classical-security and post-quantum axes independent:
// RSA-2048 is classically acceptable (low) but PQC-vulnerable; P-384 is classically strong (info)
// but PQC-vulnerable; ML-KEM is a resistant *candidate* for the specific primitive only.
package catalog

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/kaanbozbek/ciphersight/internal/domain"
)

// Primitive names follow CycloneDX cryptoProperties.algorithmProperties.primitive vocabulary.
const (
	PrimBlockCipher  = "block-cipher"
	PrimStreamCipher = "stream-cipher"
	PrimAE           = "ae"
	PrimHash         = "hash"
	PrimMAC          = "mac"
	PrimSignature    = "signature"
	PrimPKE          = "pke"
	PrimKEM          = "kem"
	PrimKeyAgree     = "key-agree"
	PrimKDF          = "kdf"
	PrimProtocol     = "protocol"
	PrimCertificate  = "certificate"
	PrimKeyMaterial  = "key-material"
	PrimOther        = "other"
	PrimUnknown      = "unknown"
)

// Canonical is a normalised algorithm identity.
type Canonical struct {
	Family     string // rsa, aes, des, 3des, rc4, md5, sha1, sha2, sha3, hmac, ec, ecdsa, ecdh, dsa, dh, x25519, ed25519, mlkem, mldsa, slhdsa, fndsa, hybrid-kem, tls, ssl, bcrypt, argon2, scrypt, pbkdf2, chacha20, blowfish, blake2, unknown
	Name       string // display base name: "AES", "RSA", "ECDSA", "ML-KEM", "TLS"
	Primitive  string
	Mode       string // ECB, CBC, GCM, ...
	Curve      string // P-256, P-384, P-521, P-224, P-192, secp256k1, X25519, Ed25519, X448, Ed448, brainpoolP256r1
	Bits       int    // key size implied by identifier
	ParamSet   string // ML-KEM-768 -> "768"
	Version    string // protocol version: "1.0", "1.2", "3.0"(SSL)
	Hash       string // hash used inside a signature/HMAC/KDF identifier
	LegacyName string // original pre-standard name (Kyber768, Dilithium3, SPHINCS+)
	Raw        string
}

// Known reports whether normalisation recognised the identifier.
func (c Canonical) Known() bool { return c.Family != "" && c.Family != "unknown" }

// Display renders a human-friendly algorithm label.
func (c Canonical) Display() string {
	switch {
	case c.Family == "tls" || c.Family == "ssl":
		if c.Version != "" {
			return c.Name + " " + c.Version
		}
		return c.Name
	case c.ParamSet != "":
		return c.Name + "-" + c.ParamSet
	case c.Curve != "" && c.Name != c.Curve:
		return c.Name + " " + c.Curve
	case c.Bits > 0 && c.Mode != "":
		return fmt.Sprintf("%s-%d-%s", c.Name, c.Bits, c.Mode)
	case c.Mode != "":
		return c.Name + "-" + c.Mode
	case c.Bits > 0 && (c.Family == "aes" || c.Family == "rsa" || c.Family == "dh" || c.Family == "dsa"):
		return fmt.Sprintf("%s-%d", c.Name, c.Bits)
	}
	return c.Name
}

var (
	reNonAlnum = regexp.MustCompile(`[^a-z0-9]+`)
	reDigits   = regexp.MustCompile(`\d+`)
)

func squash(s string) string { return reNonAlnum.ReplaceAllString(strings.ToLower(s), "") }

// NormalizeCurve maps curve aliases to canonical names. P-256 and secp256k1 are distinct curves.
func NormalizeCurve(s string) string {
	q := squash(s)
	q = strings.TrimPrefix(strings.TrimPrefix(q, "nid"), "x962")
	switch q {
	case "p256", "nist256p", "secp256r1", "prime256v1", "nistp256", "ecp256", "es256", "curvep256":
		return "P-256"
	case "p384", "nist384p", "secp384r1", "nistp384", "ecp384", "es384", "curvep384":
		return "P-384"
	case "p521", "nist521p", "secp521r1", "nistp521", "ecp521", "es512", "curvep521":
		return "P-521"
	case "p224", "nist224p", "secp224r1", "nistp224":
		return "P-224"
	case "p192", "nist192p", "secp192r1", "prime192v1", "nistp192":
		return "P-192"
	case "secp256k1", "k256", "es256k", "p256k", "p256k1", "secp256k1curve":
		return "secp256k1"
	case "x25519", "curve25519":
		return "X25519"
	case "ed25519", "eddsa25519":
		return "Ed25519"
	case "x448", "curve448":
		return "X448"
	case "ed448":
		return "Ed448"
	case "brainpoolp224r1", "bp224r1":
		return "brainpoolP224r1"
	case "brainpoolp256r1", "bp256r1":
		return "brainpoolP256r1"
	case "brainpoolp320r1", "bp320r1":
		return "brainpoolP320r1"
	case "brainpoolp384r1", "bp384r1":
		return "brainpoolP384r1"
	case "brainpoolp512r1", "bp512r1":
		return "brainpoolP512r1"
	case "bls12381":
		return "BLS12-381"
	case "bn254", "altbn128", "bn128":
		return "BN254"
	}
	return ""
}

// CurveBits returns the approximate field size for a canonical curve.
func CurveBits(curve string) int {
	switch curve {
	case "P-256", "secp256k1", "X25519", "Ed25519", "brainpoolP256r1":
		return 256
	case "P-384", "brainpoolP384r1":
		return 384
	case "P-521":
		return 521
	case "P-224", "brainpoolP224r1":
		return 224
	case "brainpoolP320r1":
		return 320
	case "P-192":
		return 192
	case "X448", "Ed448":
		return 448
	case "brainpoolP512r1":
		return 512
	}
	return 0
}

// NormalizeTLSVersion maps protocol identifiers to (family, version).
func NormalizeTLSVersion(s string) (family, version string) {
	q := squash(s)
	q = strings.TrimPrefix(q, "protocol")
	q = strings.TrimPrefix(q, "version")
	q = strings.TrimSuffix(q, "method")
	q = strings.TrimSuffix(q, "version")
	q = strings.TrimSuffix(q, "clientmethod")
	q = strings.TrimSuffix(q, "servermethod")
	switch q {
	case "sslv2", "ssl2", "ssl20":
		return "ssl", "2.0"
	case "sslv3", "ssl3", "ssl30":
		return "ssl", "3.0"
	case "tlsv1", "tls1", "tls10", "tlsv10", "tls1_0", "tlsv1method", "10":
		return "tls", "1.0"
	case "tlsv11", "tls11", "11":
		return "tls", "1.1"
	case "tlsv12", "tls12", "12":
		return "tls", "1.2"
	case "tlsv13", "tls13", "13":
		return "tls", "1.3"
	}
	return "", ""
}

// TLSRank gives an ordering for protocol versions (SSL2 < SSL3 < TLS1.0 < ... < TLS1.3).
func TLSRank(family, version string) int {
	switch family + version {
	case "ssl2.0":
		return 1
	case "ssl3.0":
		return 2
	case "tls1.0":
		return 3
	case "tls1.1":
		return 4
	case "tls1.2":
		return 5
	case "tls1.3":
		return 6
	}
	return 0
}

var blockModes = map[string]string{"ecb": "ECB", "cbc": "CBC", "gcm": "GCM", "ccm": "CCM", "ctr": "CTR", "cfb": "CFB", "ofb": "OFB", "ocb": "OCB", "siv": "SIV", "xts": "XTS", "cfb8": "CFB", "gcmsiv": "GCM-SIV"}

// Normalize maps a raw identifier (Java transformation, OpenSSL cipher name, curve, hash, PQC name,
// protocol) to a Canonical algorithm. Unknown inputs return Family "unknown".
func Normalize(raw string) Canonical {
	c := Canonical{Raw: raw}
	s := strings.Trim(strings.TrimSpace(raw), `"'`+"`")
	if s == "" {
		c.Family = "unknown"
		c.Name = "unknown"
		c.Primitive = PrimUnknown
		return c
	}
	if v, alias, ok := preAlias(s); ok {
		if alias != nil {
			alias.Raw = raw
			return *alias
		}
		if v != "" && v != s {
			n := Normalize(v)
			n.Raw = raw
			return n
		}
	}
	if i := strings.Index(s, "@"); i > 0 {
		s = s[:i]
	}
	low := strings.ToLower(s)

	// Java-style "ALG/MODE/PADDING"
	if strings.Contains(low, "/") {
		parts := strings.Split(low, "/")
		base := Normalize(parts[0])
		if len(parts) > 1 {
			if m, ok := blockModes[squash(parts[1])]; ok {
				base.Mode = m
			}
		}
		base.Raw = raw
		if base.Family == "aes" || base.Family == "des" || base.Family == "3des" || base.Family == "blowfish" {
			if base.Mode == "GCM" || base.Mode == "CCM" || base.Mode == "OCB" || base.Mode == "SIV" || base.Mode == "GCM-SIV" {
				base.Primitive = PrimAE
			}
		}
		if base.Family == "rsa" {
			base.Mode = ""
			base.Primitive = PrimPKE
			if len(parts) > 2 {
				if strings.Contains(parts[2], "oaep") {
					base.Mode = "OAEP"
				} else if strings.Contains(parts[2], "pkcs1") {
					base.Mode = "PKCS1v1.5"
				}
			}
		}
		return base
	}

	q := squash(s)

	// Protocols
	if fam, ver := NormalizeTLSVersion(s); fam != "" {
		c.Family, c.Version, c.Primitive = fam, ver, PrimProtocol
		c.Name = map[string]string{"tls": "TLS", "ssl": "SSL"}[fam]
		return c
	}

	switch q {
	case "tls":
		return Canonical{Family: "tls", Name: "TLS", Primitive: PrimProtocol, Raw: raw}
	case "ssl":
		return Canonical{Family: "ssl", Name: "SSL", Primitive: PrimProtocol, Raw: raw}
	}
	if strings.HasPrefix(q, "pbewith") {
		c = Canonical{Name: s, Primitive: PrimBlockCipher, Raw: raw}
		switch {
		case strings.Contains(q, "tripledes") || strings.Contains(q, "desede"):
			c.Family, c.Name = "3des", "3DES"
		case strings.Contains(q, "des"):
			c.Family, c.Name = "des", "DES"
		case strings.Contains(q, "rc4"):
			c.Family, c.Name = "rc4", "RC4"
		case strings.Contains(q, "rc2"):
			c.Family, c.Name = "rc2", "RC2"
		case strings.Contains(q, "aes"):
			c.Family, c.Name = "aes", "AES"
		default:
			c.Family = "unknown"
		}
		for _, h := range []string{"md5", "sha1", "sha256", "sha512"} {
			if strings.Contains(q, h) {
				c.Hash = hashDisplay(h)
			}
		}
		return c
	}

	// Hybrid KEM groups (check before plain PQC names)
	switch q {
	case "x25519mlkem768":
		return Canonical{Family: "hybrid-kem", Name: "X25519MLKEM768", Primitive: PrimKEM, Raw: raw}
	case "secp256r1mlkem768", "p256mlkem768":
		return Canonical{Family: "hybrid-kem", Name: "SecP256r1MLKEM768", Primitive: PrimKEM, Raw: raw}
	case "secp384r1mlkem1024", "p384mlkem1024":
		return Canonical{Family: "hybrid-kem", Name: "SecP384r1MLKEM1024", Primitive: PrimKEM, Raw: raw}
	case "xwing", "xwingmlkem768x25519", "xwingkem":
		return Canonical{Family: "hybrid-kem", Name: "X-Wing (ML-KEM-768 + X25519)", Primitive: PrimKEM, Raw: raw}
	case "x25519kyber768draft00", "x25519kyber768":
		return Canonical{Family: "hybrid-kem", Name: "X25519MLKEM768", Primitive: PrimKEM, LegacyName: "X25519Kyber768Draft00", Raw: raw}
	}

	// PQC
	if strings.HasPrefix(q, "mlkem") || strings.HasPrefix(q, "kyber") {
		c.Family, c.Name, c.Primitive = "mlkem", "ML-KEM", PrimKEM
		d := reDigits.FindString(q)
		if strings.HasPrefix(q, "kyber") {
			c.LegacyName = s
		}
		switch d {
		case "512", "768", "1024":
			c.ParamSet = d
		}
		return c
	}
	if strings.HasPrefix(q, "mldsa") || strings.HasPrefix(q, "dilithium") {
		c.Family, c.Name, c.Primitive = "mldsa", "ML-DSA", PrimSignature
		d := reDigits.FindString(q)
		if strings.HasPrefix(q, "dilithium") {
			c.LegacyName = s
			d = map[string]string{"2": "44", "3": "65", "5": "87"}[d]
		}
		switch d {
		case "44", "65", "87":
			c.ParamSet = d
		}
		return c
	}
	if strings.HasPrefix(q, "slhdsa") || strings.HasPrefix(q, "sphincs") {
		c.Family, c.Name, c.Primitive = "slhdsa", "SLH-DSA", PrimSignature
		if strings.HasPrefix(q, "sphincs") {
			c.LegacyName = s
		}
		return c
	}
	if strings.HasPrefix(q, "falcon") || strings.HasPrefix(q, "fndsa") {
		c.Family, c.Name, c.Primitive = "fndsa", "FN-DSA", PrimSignature
		if strings.HasPrefix(q, "falcon") {
			c.LegacyName = s
		}
		return c
	}
	if q == "lms" || q == "hsslms" || q == "xmss" || q == "xmssmt" {
		return Canonical{Family: "stateful-hbs", Name: strings.ToUpper(q), Primitive: PrimSignature, Raw: raw}
	}

	if c, ok := extraFamilies(q, raw); ok {
		return c
	}

	// Curves used standalone
	if cv := NormalizeCurve(s); cv != "" {
		switch cv {
		case "X25519", "X448":
			return Canonical{Family: "x25519", Name: cv, Curve: cv, Primitive: PrimKeyAgree, Bits: CurveBits(cv), Raw: raw}
		case "Ed25519", "Ed448":
			return Canonical{Family: "ed25519", Name: cv, Curve: cv, Primitive: PrimSignature, Bits: CurveBits(cv), Raw: raw}
		}
		return Canonical{Family: "ec", Name: "EC", Curve: cv, Primitive: PrimUnknown, Bits: CurveBits(cv), Raw: raw}
	}

	// Signature algorithm names: SHA256withRSA, sha1WithRSAEncryption, SHA256withECDSA, ecdsa-with-SHA256
	if strings.Contains(q, "with") {
		var h string
		for _, cand := range []string{"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3256", "sha3384", "sha3512"} {
			if strings.Contains(q, cand) {
				h = cand
			}
		}
		switch {
		case strings.Contains(q, "rsa"):
			c = Canonical{Family: "rsa", Name: "RSA", Primitive: PrimSignature, Hash: hashDisplay(h), Raw: raw}
			return c
		case strings.Contains(q, "ecdsa"):
			return Canonical{Family: "ecdsa", Name: "ECDSA", Primitive: PrimSignature, Hash: hashDisplay(h), Raw: raw}
		case strings.Contains(q, "dsa"):
			return Canonical{Family: "dsa", Name: "DSA", Primitive: PrimSignature, Hash: hashDisplay(h), Raw: raw}
		}
	}

	// HMAC
	if strings.HasPrefix(q, "hmac") {
		h := strings.TrimSuffix(strings.TrimPrefix(q, "hmac"), "etm")
		return Canonical{Family: "hmac", Name: "HMAC", Primitive: PrimMAC, Hash: hashDisplay(h), Raw: raw}
	}
	// PBKDF2
	if strings.HasPrefix(q, "pbkdf2") {
		h := strings.TrimPrefix(strings.TrimPrefix(q, "pbkdf2"), "with")
		h = strings.TrimPrefix(h, "hmac")
		return Canonical{Family: "pbkdf2", Name: "PBKDF2", Primitive: PrimKDF, Hash: hashDisplay(h), Raw: raw}
	}

	// Hashes
	switch q {
	case "md5":
		return Canonical{Family: "md5", Name: "MD5", Primitive: PrimHash, Raw: raw}
	case "md4":
		return Canonical{Family: "md5", Name: "MD4", Primitive: PrimHash, Raw: raw}
	case "sha1", "sha", "sha160":
		return Canonical{Family: "sha1", Name: "SHA-1", Primitive: PrimHash, Raw: raw}
	case "sha224", "sha256", "sha384", "sha512", "sha512224", "sha512256", "sha2":
		return Canonical{Family: "sha2", Name: hashDisplay(q), Primitive: PrimHash, Raw: raw}
	case "sha3224", "sha3256", "sha3384", "sha3512", "shake128", "shake256":
		return Canonical{Family: "sha3", Name: hashDisplay(q), Primitive: PrimHash, Raw: raw}
	case "blake2b", "blake2s", "blake2b512", "blake2s256", "blake3":
		return Canonical{Family: "blake2", Name: strings.ToUpper(q[:1]) + q[1:], Primitive: PrimHash, Raw: raw}
	case "ripemd160":
		return Canonical{Family: "ripemd", Name: "RIPEMD-160", Primitive: PrimHash, Raw: raw}
	}

	// Password hashing / KDF
	switch {
	case strings.HasPrefix(q, "argon2"):
		return Canonical{Family: "argon2", Name: "Argon2" + strings.TrimPrefix(q, "argon2"), Primitive: PrimKDF, Raw: raw}
	case q == "bcrypt":
		return Canonical{Family: "bcrypt", Name: "bcrypt", Primitive: PrimKDF, Raw: raw}
	case q == "scrypt":
		return Canonical{Family: "scrypt", Name: "scrypt", Primitive: PrimKDF, Raw: raw}
	case q == "hkdf":
		return Canonical{Family: "hkdf", Name: "HKDF", Primitive: PrimKDF, Raw: raw}
	}

	// Asymmetric
	switch {
	case q == "rsa" || q == "rsaencryption" || strings.HasPrefix(q, "rsassa") || strings.HasPrefix(q, "rsaoaep") || strings.HasPrefix(q, "rsapss") || q == "rsapkcs1v15":
		c = Canonical{Family: "rsa", Name: "RSA", Primitive: PrimPKE, Raw: raw}
		if strings.Contains(q, "pss") || strings.Contains(q, "rsassa") {
			c.Primitive = PrimSignature
		}
		if strings.Contains(q, "oaep") {
			c.Mode = "OAEP"
		}
		return c
	case strings.HasPrefix(q, "rsa") && reDigits.MatchString(q):
		bits, _ := strconv.Atoi(reDigits.FindString(q))
		return Canonical{Family: "rsa", Name: "RSA", Primitive: PrimPKE, Bits: bits, Raw: raw}
	case strings.HasPrefix(q, "ecdsa"):
		c = Canonical{Family: "ecdsa", Name: "ECDSA", Primitive: PrimSignature, Raw: raw}
		if cv := NormalizeCurve(strings.TrimPrefix(strings.TrimPrefix(q, "ecdsa"), "sha2")); cv != "" {
			c.Curve, c.Bits = cv, CurveBits(cv)
		}
		return c
	case strings.HasPrefix(q, "ecdh"):
		c = Canonical{Family: "ecdh", Name: "ECDH", Primitive: PrimKeyAgree, Raw: raw}
		if cv := NormalizeCurve(strings.TrimPrefix(strings.TrimPrefix(q, "ecdhe"), "ecdh")); cv != "" {
			c.Curve, c.Bits = cv, CurveBits(cv)
		}
		return c
	case q == "ec" || q == "eckey" || q == "idecpublickey":
		return Canonical{Family: "ec", Name: "EC", Primitive: PrimUnknown, Raw: raw}
	case q == "dsa":
		return Canonical{Family: "dsa", Name: "DSA", Primitive: PrimSignature, Raw: raw}
	case q == "dh" || q == "diffiehellman" || q == "dhe" || q == "ffdhe":
		return Canonical{Family: "dh", Name: "DH", Primitive: PrimKeyAgree, Raw: raw}
	case strings.HasPrefix(q, "ffdhe") && reDigits.MatchString(q):
		bits, _ := strconv.Atoi(reDigits.FindString(q))
		return Canonical{Family: "dh", Name: "DH", Primitive: PrimKeyAgree, Bits: bits, Raw: raw}
	case q == "eddsa":
		return Canonical{Family: "ed25519", Name: "EdDSA", Primitive: PrimSignature, Raw: raw}
	}

	// Symmetric: OpenSSL/Node style names
	return normalizeSymmetric(low, raw)
}

func normalizeSymmetric(low, raw string) Canonical {
	c := Canonical{Raw: raw}
	parts := strings.FieldsFunc(low, func(r rune) bool { return r == '-' || r == '_' || r == ' ' || r == '.' })
	if len(parts) == 0 {
		c.Family, c.Name, c.Primitive = "unknown", "unknown", PrimUnknown
		return c
	}
	j := strings.Join(parts, "")
	modeFrom := func(ps []string) string {
		for _, p := range ps {
			if m, ok := blockModes[p]; ok {
				return m
			}
		}
		return ""
	}
	switch {
	case strings.HasPrefix(j, "chacha20poly1305") || j == "chacha20poly1305" || strings.HasPrefix(j, "xchacha20poly1305"):
		return Canonical{Family: "chacha20", Name: "ChaCha20-Poly1305", Primitive: PrimAE, Bits: 256, Raw: raw}
	case strings.HasPrefix(j, "xsalsa20poly1305") || j == "naclsecretbox" || j == "secretbox":
		return Canonical{Family: "chacha20", Name: "XSalsa20-Poly1305", Primitive: PrimAE, Bits: 256, Raw: raw}
	case j == "chacha20":
		return Canonical{Family: "chacha20", Name: "ChaCha20", Primitive: PrimStreamCipher, Bits: 256, Raw: raw}
	case strings.HasPrefix(j, "desede3") || strings.HasPrefix(j, "desede") || strings.HasPrefix(j, "tripledes") || strings.HasPrefix(j, "3des") || strings.HasPrefix(j, "des3") || j == "tdea" || strings.HasPrefix(j, "tdes"):
		c = Canonical{Family: "3des", Name: "3DES", Primitive: PrimBlockCipher, Bits: 168, Raw: raw}
		c.Mode = modeFrom(parts)
		if c.Mode == "" && (j == "desede3" || j == "desede") {
			c.Mode = "ECB"
		}
		return c
	case parts[0] == "des" || j == "des" || strings.HasPrefix(j, "descbc") || strings.HasPrefix(j, "desecb") || strings.HasPrefix(j, "descfb") || strings.HasPrefix(j, "desofb"):
		c = Canonical{Family: "des", Name: "DES", Primitive: PrimBlockCipher, Bits: 56, Raw: raw}
		c.Mode = modeFrom(parts)
		if c.Mode == "" {
			for k, m := range blockModes {
				if strings.HasSuffix(j, k) && j != "des" {
					c.Mode = m
				}
			}
		}
		return c
	case strings.HasPrefix(j, "rc4") || j == "arc4" || j == "arcfour":
		return Canonical{Family: "rc4", Name: "RC4", Primitive: PrimStreamCipher, Raw: raw}
	case strings.HasPrefix(j, "rc2"):
		return Canonical{Family: "rc2", Name: "RC2", Primitive: PrimBlockCipher, Raw: raw}
	case strings.HasPrefix(j, "bf") && (len(parts) > 1 || j == "bf") || strings.HasPrefix(j, "blowfish"):
		c = Canonical{Family: "blowfish", Name: "Blowfish", Primitive: PrimBlockCipher, Raw: raw}
		c.Mode = modeFrom(parts)
		return c
	case strings.HasPrefix(j, "rijndael"):
		return Canonical{Family: "aes", Name: "AES", Primitive: PrimBlockCipher, Raw: raw}
	case strings.HasPrefix(j, "idaes") || strings.HasPrefix(j, "aes"):
		c = Canonical{Family: "aes", Name: "AES", Primitive: PrimBlockCipher, Raw: raw}
		if d := reDigits.FindString(j); d == "128" || d == "192" || d == "256" {
			c.Bits, _ = strconv.Atoi(d)
		}
		c.Mode = modeFrom(parts)
		if c.Mode == "" {
			for k, m := range blockModes {
				if strings.HasSuffix(j, k) {
					c.Mode = m
				}
			}
		}
		if c.Mode == "GCM" || c.Mode == "CCM" || c.Mode == "OCB" || c.Mode == "SIV" || c.Mode == "GCM-SIV" {
			c.Primitive = PrimAE
		}
		if strings.Contains(j, "keywrap") || strings.HasSuffix(j, "wrap") {
			c.Mode = "KW"
		}
		return c
	case strings.HasPrefix(j, "camellia"):
		return Canonical{Family: "camellia", Name: "Camellia", Primitive: PrimBlockCipher, Raw: raw}
	case strings.HasPrefix(j, "sm4"):
		return Canonical{Family: "sm4", Name: "SM4", Primitive: PrimBlockCipher, Raw: raw}
	}
	c.Family, c.Name, c.Primitive = "unknown", strings.TrimSpace(raw), PrimUnknown
	return c
}

func hashDisplay(q string) string {
	q = squash(q)
	switch q {
	case "md5":
		return "MD5"
	case "sha1", "sha":
		return "SHA-1"
	case "sha224":
		return "SHA-224"
	case "sha256", "sha2", "sha2256":
		return "SHA-256"
	case "sha384":
		return "SHA-384"
	case "sha512", "sha2512":
		return "SHA-512"
	case "sha512224":
		return "SHA-512/224"
	case "sha512256":
		return "SHA-512/256"
	case "sha3224":
		return "SHA3-224"
	case "sha3256":
		return "SHA3-256"
	case "sha3384":
		return "SHA3-384"
	case "sha3512":
		return "SHA3-512"
	case "shake128":
		return "SHAKE128"
	case "shake256":
		return "SHAKE256"
	}
	return strings.ToUpper(q)
}

// HashFamily maps a hash display name (from HMAC/PBKDF2/signature) to a catalog family.
func HashFamily(display string) string {
	switch {
	case display == "MD5" || display == "MD4":
		return "md5"
	case display == "SHA-1":
		return "sha1"
	case strings.HasPrefix(display, "SHA3") || strings.HasPrefix(display, "SHAKE"):
		return "sha3"
	case strings.HasPrefix(display, "SHA-"):
		return "sha2"
	}
	return ""
}

// Assessment is the baseline classical/PQC evaluation for an algorithm before context and policy.
type Assessment struct {
	Severity  domain.Severity
	PQC       domain.PQCStatus
	Operation domain.Operation
	Rationale []string
}

// AssessInput carries parameters relevant to the baseline assessment.
type AssessInput struct {
	Alg       Canonical
	KeyBits   int
	BitsKnown bool
	Usage     string // security | checksum | password | signature | unknown
	Iter      int    // KDF iterations if known
}

// Assess returns the baseline classical severity and PQC status. Context (scope, policy) is applied later.
func Assess(in AssessInput) Assessment {
	a := in.Alg
	bits := in.KeyBits
	if bits == 0 && a.Bits > 0 {
		bits = a.Bits
	}
	known := in.BitsKnown || (a.Bits > 0)
	r := Assessment{Severity: domain.SeverityUnknown, PQC: domain.PQCUnknown, Operation: domain.OpUnknown}
	add := func(s string, args ...any) { r.Rationale = append(r.Rationale, fmt.Sprintf(s, args...)) }

	switch a.Family {
	case "des":
		r.Severity, r.PQC, r.Operation = domain.SeverityHigh, domain.PQCNotApplicable, domain.OpEncrypt
		add("DES uses a 56-bit key and is exhaustively searchable; the standard (FIPS 46-3) was withdrawn in 2005.")
	case "3des":
		r.Severity, r.PQC, r.Operation = domain.SeverityHigh, domain.PQCNotApplicable, domain.OpEncrypt
		add("Triple-DES (TDEA) has a 64-bit block (Sweet32) and is disallowed for encryption after 2023 under NIST SP 800-131A Rev. 2.")
	case "rc4":
		r.Severity, r.PQC, r.Operation = domain.SeverityHigh, domain.PQCNotApplicable, domain.OpEncrypt
		add("RC4 keystream biases enable plaintext recovery; RFC 7465 prohibits RC4 in TLS.")
	case "rc2":
		r.Severity, r.PQC, r.Operation = domain.SeverityHigh, domain.PQCNotApplicable, domain.OpEncrypt
		add("RC2 is a legacy cipher with weak key schedule and 64-bit block.")
	case "blowfish":
		r.Severity, r.PQC, r.Operation = domain.SeverityMedium, domain.PQCNotApplicable, domain.OpEncrypt
		add("Blowfish has a 64-bit block size, exposing birthday-bound attacks (Sweet32) on large data volumes.")
	case "aes", "camellia", "sm4":
		r.Operation = domain.OpEncrypt
		r.PQC = domain.PQCResistantCandidate
		add("%s is a symmetric cipher; Grover's algorithm does not break it at standard key sizes (resistant candidate, assuming adequate key size).", a.Name)
		switch a.Mode {
		case "ECB":
			r.Severity = domain.SeverityHigh
			add("ECB mode is deterministic per block and leaks plaintext structure; it must not be used for confidentiality of multi-block data.")
		case "CBC", "CTR", "CFB", "OFB":
			r.Severity = domain.SeverityUnknown
			add("%s mode provides confidentiality only. Integrity/authentication context could not be determined; without a MAC (encrypt-then-MAC) it is malleable and may enable padding-oracle attacks. Not asserted as a vulnerability.", a.Mode)
		case "GCM", "CCM", "OCB", "SIV", "GCM-SIV":
			r.Severity = domain.SeverityInfo
			add("%s is an AEAD mode (inventory). Ensure nonces are unique per key.", a.Mode)
		case "KW":
			r.Severity = domain.SeverityInfo
			add("AES key wrap (inventory).")
		default:
			r.Severity = domain.SeverityInfo
			add("Mode not determined from the call site; review mode and integrity protection.")
		}
	case "chacha20":
		r.Operation, r.PQC = domain.OpEncrypt, domain.PQCResistantCandidate
		if a.Primitive == PrimAE {
			r.Severity = domain.SeverityInfo
			add("ChaCha20-Poly1305 is an AEAD construction (inventory).")
		} else {
			r.Severity = domain.SeverityUnknown
			add("ChaCha20 without Poly1305 provides no integrity; authentication context unknown.")
		}
	case "md5":
		r.PQC, r.Operation = domain.PQCNotApplicable, domain.OpHash
		add("%s is cryptographically broken (practical collisions).", a.Name)
		switch in.Usage {
		case "password":
			r.Severity, r.Operation = domain.SeverityHigh, domain.OpPasswordHash
			add("Used for password storage: fast unsalted hash, trivially brute-forced.")
		case "security", "signature":
			r.Severity = domain.SeverityHigh
			add("Used in a security-relevant context (integrity/authentication/signature).")
		case "checksum":
			r.Severity = domain.SeverityLow
			add("Context indicates a non-security checksum/cache key; collision resistance may not be required. Verify no adversary controls inputs.")
		default:
			r.Severity = domain.SeverityMedium
			add("Purpose could not be determined (checksum vs. security); review usage.")
		}
	case "sha1":
		r.PQC, r.Operation = domain.PQCNotApplicable, domain.OpHash
		add("SHA-1 has practical chosen-prefix collisions (SHAttered/Shambles).")
		switch in.Usage {
		case "password":
			r.Severity, r.Operation = domain.SeverityHigh, domain.OpPasswordHash
			add("Used for password storage: fast hash, not a password KDF.")
		case "security", "signature":
			r.Severity = domain.SeverityHigh
			add("Disallowed for digital signature generation (NIST SP 800-131A Rev. 2).")
		case "checksum":
			r.Severity = domain.SeverityLow
			add("Context indicates a non-security checksum/identifier.")
		default:
			r.Severity = domain.SeverityMedium
			add("Purpose could not be determined (checksum vs. security); review usage.")
		}
	case "sha2", "sha3", "blake2":
		r.Operation, r.PQC = domain.OpHash, domain.PQCResistantCandidate
		if in.Usage == "password" {
			r.Severity, r.Operation = domain.SeverityHigh, domain.OpPasswordHash
			add("%s is a fast general-purpose hash; used directly for password storage it is brute-forceable. Use a password KDF.", a.Name)
		} else {
			r.Severity = domain.SeverityInfo
			add("%s is an approved hash function (inventory).", a.Name)
			if a.Name == "SHA-224" {
				add("SHA-224 provides 112-bit collision resistance; check organisational minimums.")
			}
		}
	case "ripemd":
		r.Operation, r.PQC, r.Severity = domain.OpHash, domain.PQCNotApplicable, domain.SeverityLow
		add("RIPEMD-160 is not NIST-approved; acceptable only where an ecosystem mandates it.")
	case "hmac":
		r.Operation, r.PQC = domain.OpMAC, domain.PQCResistantCandidate
		switch HashFamily(a.Hash) {
		case "md5":
			r.Severity = domain.SeverityMedium
			add("HMAC-MD5 is not a NIST-approved MAC; migrate to HMAC-SHA-256.")
		case "sha1":
			r.Severity = domain.SeverityLow
			add("HMAC-SHA-1 remains acceptable for HMAC (SP 800-131A Rev. 2) but is a legacy choice.")
		case "":
			r.Severity = domain.SeverityInfo
			add("HMAC with undetermined hash (inventory).")
		default:
			r.Severity = domain.SeverityInfo
			add("HMAC-%s (inventory).", a.Hash)
		}
	case "pbkdf2":
		r.Operation, r.PQC = domain.OpPasswordHash, domain.PQCResistantCandidate
		min := 600000
		switch HashFamily(a.Hash) {
		case "sha1":
			min = 1300000
		case "sha2":
			if a.Hash == "SHA-512" {
				min = 210000
			}
		}
		switch {
		case in.Iter <= 0:
			r.Severity = domain.SeverityUnknown
			add("PBKDF2 iteration count could not be determined statically.")
		case in.Iter < min:
			r.Severity = domain.SeverityMedium
			add("PBKDF2 with %d iterations is below the OWASP Password Storage Cheat Sheet recommendation (%d for this hash).", in.Iter, min)
		default:
			r.Severity = domain.SeverityInfo
			add("PBKDF2 with %d iterations meets the OWASP recommendation.", in.Iter)
		}
	case "argon2", "bcrypt", "scrypt":
		r.Operation, r.PQC, r.Severity = domain.OpPasswordHash, domain.PQCResistantCandidate, domain.SeverityInfo
		add("%s is a recommended password hashing function (inventory). Verify cost parameters against OWASP guidance.", a.Name)
	case "hkdf":
		r.Operation, r.PQC, r.Severity = domain.OpKeyGen, domain.PQCResistantCandidate, domain.SeverityInfo
		add("HKDF key derivation (inventory).")
	case "rsa":
		r.PQC = domain.PQCVulnerable
		r.Operation = domain.OpKeyGen
		if a.Primitive == PrimSignature {
			r.Operation = domain.OpSignature
		} else if a.Primitive == PrimPKE && a.Mode != "" {
			r.Operation = domain.OpEncrypt
		}
		add("RSA is breakable by Shor's algorithm on a cryptographically relevant quantum computer (PQC-vulnerable), independent of key size.")
		switch {
		case !known || bits == 0:
			r.Severity = domain.SeverityUnknown
			add("Key size could not be determined statically (dynamic parameter).")
		case bits < 1024:
			r.Severity = domain.SeverityCritical
			add("RSA-%d is classically factorable today.", bits)
		case bits < 2048:
			r.Severity = domain.SeverityHigh
			add("RSA-%d provides < 112-bit security and is disallowed (NIST SP 800-131A Rev. 2).", bits)
		case bits < 3072:
			r.Severity = domain.SeverityLow
			add("RSA-%d provides ~112-bit classical security: acceptable today, but subject to NIST's PQC transition timeline (NIST IR 8547).", bits)
		default:
			r.Severity = domain.SeverityInfo
			add("RSA-%d provides >= 128-bit classical security.", bits)
		}
		if a.Mode == "PKCS1v1.5" && r.Operation == domain.OpEncrypt {
			if domain.SeverityRank(r.Severity) < domain.SeverityRank(domain.SeverityMedium) {
				r.Severity = domain.SeverityMedium
			}
			add("RSA PKCS#1 v1.5 encryption padding is exposed to Bleichenbacher-style padding oracles; prefer OAEP.")
		}
		if h := HashFamily(a.Hash); h == "md5" || h == "sha1" {
			r.Severity = domain.SeverityHigh
			add("Signature uses %s, which is disallowed for signature generation.", a.Hash)
		}
	case "dsa":
		r.PQC, r.Operation = domain.PQCVulnerable, domain.OpSignature
		add("DSA is PQC-vulnerable and no longer approved for signature generation (FIPS 186-5).")
		if known && bits > 0 && bits < 2048 {
			r.Severity = domain.SeverityHigh
			add("DSA-%d provides < 112-bit security.", bits)
		} else {
			r.Severity = domain.SeverityMedium
		}
	case "dh":
		r.PQC, r.Operation = domain.PQCVulnerable, domain.OpKeyExchange
		add("Finite-field Diffie-Hellman is PQC-vulnerable (Shor).")
		switch {
		case !known || bits == 0:
			r.Severity = domain.SeverityUnknown
			add("Group size could not be determined statically.")
		case bits < 2048:
			r.Severity = domain.SeverityHigh
			add("DH-%d is below 112-bit security (Logjam-class risk).", bits)
		case bits < 3072:
			r.Severity = domain.SeverityLow
			add("DH-%d provides ~112-bit classical security.", bits)
		default:
			r.Severity = domain.SeverityInfo
		}
		if HashFamily(a.Hash) == "sha1" && domain.SeverityRank(r.Severity) < domain.SeverityRank(domain.SeverityMedium) {
			r.Severity = domain.SeverityMedium
			add("The exchange hash uses SHA-1 (deprecated in SSH and TLS).")
		}
	case "ec", "ecdsa", "ecdh":
		r.PQC = domain.PQCVulnerable
		switch a.Family {
		case "ecdsa":
			r.Operation = domain.OpSignature
		case "ecdh":
			r.Operation = domain.OpKeyExchange
		default:
			r.Operation = domain.OpKeyGen
		}
		add("Elliptic-curve cryptography is breakable by Shor's algorithm (PQC-vulnerable) regardless of curve size; larger curves such as P-384 are not quantum-resistant.")
		switch a.Curve {
		case "P-256", "P-384", "P-521", "brainpoolP256r1", "brainpoolP320r1", "brainpoolP384r1", "brainpoolP512r1":
			r.Severity = domain.SeverityInfo
			add("Curve %s offers adequate classical security.", a.Curve)
		case "secp256k1":
			r.Severity = domain.SeverityInfo
			add("secp256k1 (Koblitz curve) is distinct from P-256/secp256r1; ~128-bit classical security but not a NIST-recommended curve for general use (SP 800-186). Check organisational policy.")
		case "P-224", "brainpoolP224r1":
			r.Severity = domain.SeverityLow
			add("%s provides 112-bit classical security.", a.Curve)
		case "P-192":
			r.Severity = domain.SeverityHigh
			add("P-192 provides < 112-bit classical security.")
		default:
			r.Severity = domain.SeverityUnknown
			add("Curve could not be determined statically.")
		}
		if h := HashFamily(a.Hash); h == "md5" || h == "sha1" {
			r.Severity = domain.SeverityHigh
			add("Signature uses %s, which is disallowed for signature generation.", a.Hash)
		}
	case "x25519":
		r.PQC, r.Operation, r.Severity = domain.PQCVulnerable, domain.OpKeyExchange, domain.SeverityInfo
		add("%s key agreement is classically strong but PQC-vulnerable; consider hybrid X25519MLKEM768 where supported.", a.Name)
	case "ed25519":
		r.PQC, r.Operation, r.Severity = domain.PQCVulnerable, domain.OpSignature, domain.SeverityInfo
		add("%s signatures are classically strong but PQC-vulnerable.", a.Name)
	case "mlkem":
		r.PQC, r.Operation, r.Severity = domain.PQCResistantCandidate, domain.OpKEM, domain.SeverityInfo
		add("ML-KEM (FIPS 203) is a quantum-resistant key-encapsulation mechanism. This applies to this primitive only, not to the whole application.")
		if a.LegacyName != "" {
			r.Severity = domain.SeverityLow
			add("Pre-standard name %q: round-3 Kyber is not wire-compatible with FIPS 203 ML-KEM; verify the library implements the final standard.", a.LegacyName)
		}
		if a.ParamSet == "512" {
			add("ML-KEM-512 targets NIST security category 1; check whether policy requires ML-KEM-768 or higher.")
		}
	case "mldsa", "slhdsa", "fndsa", "stateful-hbs":
		r.PQC, r.Operation, r.Severity = domain.PQCResistantCandidate, domain.OpSignature, domain.SeverityInfo
		switch a.Family {
		case "mldsa":
			add("ML-DSA (FIPS 204) is a quantum-resistant signature scheme (applies to this primitive only).")
		case "slhdsa":
			add("SLH-DSA (FIPS 205) is a stateless hash-based quantum-resistant signature scheme (applies to this primitive only).")
		case "fndsa":
			add("FN-DSA (Falcon) is being standardised as FIPS 206; verify the standard's status and library conformance.")
		default:
			add("Stateful hash-based signatures (SP 800-208) are quantum-resistant but require strict state management.")
		}
		if a.LegacyName != "" {
			r.Severity = domain.SeverityLow
			add("Pre-standard name %q: verify the implementation matches the final standard, not a draft round.", a.LegacyName)
		}
	case "hybrid-kem":
		r.PQC, r.Operation, r.Severity = domain.PQCResistantCandidate, domain.OpKeyExchange, domain.SeverityInfo
		if a.Name == "sntrup761x25519" {
			add("sntrup761x25519 combines X25519 with Streamlined NTRU Prime (not a NIST standard); PQC resistant candidate for key establishment only. Prefer mlkem768x25519-sha256 where supported.")
		} else {
			add("Hybrid key exchange %s combines a classical and an ML-KEM share (PQC resistant candidate for key establishment only; signatures/certificates remain classical).", a.Name)
		}
		if a.LegacyName != "" {
			r.Severity = domain.SeverityLow
			add("%s is a pre-standard draft codepoint being phased out in favour of X25519MLKEM768.", a.LegacyName)
		}
	case "ecies":
		r.Severity, r.PQC, r.Operation = domain.SeverityInfo, domain.PQCVulnerable, domain.OpEncrypt
		add("ECIES (elliptic-curve integrated encryption) relies on ECDH key agreement: classically sound with a strong curve, PQC-vulnerable.")
	case "ecmqv":
		r.Severity, r.PQC, r.Operation = domain.SeverityInfo, domain.PQCVulnerable, domain.OpKeyExchange
		add("ECMQV authenticated key agreement (SP 800-56A) is PQC-vulnerable; it is rarely supported by modern libraries — check interoperability before migration.")
	case "sm2":
		r.Severity, r.PQC, r.Operation = domain.SeverityInfo, domain.PQCVulnerable, domain.OpSignature
		add("SM2 (Chinese national standard GB/T 32918) is an elliptic-curve scheme over a 256-bit curve: PQC-vulnerable. Check jurisdiction-specific requirements before migration.")
	case "sm3":
		r.Severity, r.PQC, r.Operation = domain.SeverityInfo, domain.PQCResistantCandidate, domain.OpHash
		add("SM3 is a 256-bit hash (GB/T 32905), not NIST-approved; inventory.")
	case "gost":
		r.PQC, r.Operation = domain.PQCVulnerable, domain.OpSignature
		if a.Version == "2001" {
			r.Severity = domain.SeverityMedium
			add("GOST R 34.10-2001 is superseded by GOST R 34.10-2012; elliptic-curve signatures are PQC-vulnerable.")
		} else {
			r.Severity = domain.SeverityInfo
			add("GOST R 34.10-2012 elliptic-curve signatures are PQC-vulnerable.")
		}
	case "gost-hash":
		r.Severity, r.PQC, r.Operation = domain.SeverityInfo, domain.PQCResistantCandidate, domain.OpHash
		add("GOST R 34.11-2012 (Streebog) hash; inventory.")
	case "gost-cipher":
		r.Severity, r.PQC, r.Operation = domain.SeverityMedium, domain.PQCResistantCandidate, domain.OpEncrypt
		add("GOST 28147-89 has a 64-bit block size (birthday-bound limits on data volume).")
	case "bls":
		r.Severity, r.PQC, r.Operation = domain.SeverityInfo, domain.PQCVulnerable, domain.OpSignature
		add("BLS signatures over the pairing-friendly BLS12-381 curve are PQC-vulnerable; classical security is estimated slightly below 128 bits after recent tower-NFS improvements.")
	case "bn254":
		r.Severity, r.PQC, r.Operation = domain.SeverityMedium, domain.PQCVulnerable, domain.OpSignature
		add("BN254 (alt_bn128) security has been re-estimated to roughly 100-110 bits after extended tower-NFS attacks, below the 112-bit minimum; it is also PQC-vulnerable.")
	case "pqc-other":
		r.Severity, r.PQC, r.Operation = domain.SeverityInfo, domain.PQCResistantCandidate, domain.OpKEM
		add("%s is a post-quantum KEM candidate that is not (yet) a NIST FIPS standard (HQC was selected for standardisation in 2025; a final standard is pending). Verify interoperability and policy acceptance.", a.Name)
	case "umac":
		r.Operation, r.PQC = domain.OpMAC, domain.PQCResistantCandidate
		if a.Bits == 64 {
			r.Severity = domain.SeverityLow
			add("UMAC-64 produces a 64-bit tag; prefer umac-128 or HMAC-SHA-256.")
		} else {
			r.Severity = domain.SeverityInfo
			add("UMAC message authentication (inventory).")
		}
	case "prng":
		r.Severity, r.PQC, r.Operation = domain.SeverityMedium, domain.PQCNotApplicable, domain.OpRandom
		add("A non-cryptographic pseudo-random generator is predictable; values used as tokens, keys, salts, nonces or passwords can be guessed. Use the platform CSPRNG.")
	case "hardcoded-key":
		r.Severity, r.PQC, r.Operation = domain.SeverityHigh, domain.PQCNotApplicable, domain.OpKeyMaterial
		add("A symmetric key embedded in source code is disclosed to everyone with repository access, cannot be rotated without a release, and is shared by every deployment.")
	case "static-iv":
		r.Severity, r.PQC, r.Operation = domain.SeverityMedium, domain.PQCNotApplicable, domain.OpEncrypt
		add("A constant IV/nonce makes CBC encryption deterministic and is catastrophic for GCM/CTR (nonce reuse reveals plaintext XOR and, for GCM, the authentication key).")
	case "k8s-aescbc":
		r.Severity, r.PQC, r.Operation = domain.SeverityMedium, domain.PQCResistantCandidate, domain.OpEncrypt
		add("The Kubernetes aescbc provider is not recommended by the Kubernetes documentation (CBC without authentication, padding-oracle exposure); prefer a KMS v2 provider or secretbox/aesgcm with key rotation.")
	case "kms":
		r.Severity, r.PQC, r.Operation = domain.SeverityInfo, domain.PQCUnknown, domain.OpEncrypt
		add("Envelope encryption through an external KMS (inventory). Algorithms and PQC readiness depend on the KMS configuration, which is outside the repository.")
	case "openpgp":
		r.Severity, r.PQC, r.Operation = domain.SeverityHigh, domain.PQCNotApplicable, domain.OpKeyMaterial
		add("OpenPGP secret key material committed to the repository.")
	case "plaintext":
		r.Severity, r.PQC, r.Operation = domain.SeverityHigh, domain.PQCNotApplicable, domain.OpEncrypt
		add("Data is stored without encryption at rest.")
	case "ssl":
		r.Severity, r.PQC, r.Operation = domain.SeverityCritical, domain.PQCVulnerable, domain.OpProtocol
		add("SSL %s is broken (POODLE/DROWN) and prohibited (RFC 6176, RFC 7568).", a.Version)
	case "tls":
		r.Operation = domain.OpProtocol
		switch a.Version {
		case "1.0", "1.1":
			r.Severity, r.PQC = domain.SeverityHigh, domain.PQCVulnerable
			add("TLS %s is deprecated (RFC 8996). Hybrid PQC key exchange is not available for this version.", a.Version)
		case "1.2":
			r.Severity, r.PQC = domain.SeverityInfo, domain.PQCVulnerable
			add("TLS 1.2 is acceptable classically with strong cipher suites; standardised hybrid ML-KEM key exchange targets TLS 1.3, so TLS 1.2 sessions remain PQC-vulnerable.")
		case "1.3":
			r.Severity, r.PQC = domain.SeverityInfo, domain.PQCUnknown
			add("TLS 1.3 alone is not PQC-ready: PQC readiness depends on negotiated key-exchange groups (e.g. X25519MLKEM768) and certificate signatures.")
		default:
			r.Severity, r.PQC = domain.SeverityUnknown, domain.PQCUnknown
		}
	default:
		r.Severity, r.PQC = domain.SeverityUnknown, domain.PQCUnknown
		add("Algorithm not recognised by the catalog.")
	}
	return r
}

// PrimitiveForOperation provides a CBOM primitive when the catalog could not derive one.
func PrimitiveForOperation(op domain.Operation) string {
	switch op {
	case domain.OpHash:
		return PrimHash
	case domain.OpMAC:
		return PrimMAC
	case domain.OpSignature:
		return PrimSignature
	case domain.OpKeyExchange:
		return PrimKeyAgree
	case domain.OpKEM:
		return PrimKEM
	case domain.OpPasswordHash:
		return PrimKDF
	case domain.OpProtocol, domain.OpCertValidation:
		return PrimProtocol
	case domain.OpCertificate:
		return PrimCertificate
	case domain.OpKeyMaterial:
		return PrimKeyMaterial
	case domain.OpEncrypt:
		return PrimBlockCipher
	}
	return PrimUnknown
}
