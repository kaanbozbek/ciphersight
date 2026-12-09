package catalog

import (
	"regexp"
	"strings"
)

// oidTable maps well-known algorithm/curve OIDs to identifiers understood by Normalize.
var oidTable = map[string]string{
	"1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.4": "MD5withRSA", "1.2.840.113549.1.1.5": "SHA1withRSA",
	"1.2.840.113549.1.1.11": "SHA256withRSA", "1.2.840.113549.1.1.12": "SHA384withRSA", "1.2.840.113549.1.1.13": "SHA512withRSA",
	"1.2.840.113549.1.1.7": "RSA-OAEP", "1.2.840.113549.1.1.10": "RSA-PSS", "1.2.840.113549.1.3.1": "DH",
	"1.2.840.113549.2.5": "MD5", "1.3.14.3.2.26": "SHA-1", "2.16.840.1.101.3.4.2.1": "SHA-256", "2.16.840.1.101.3.4.2.2": "SHA-384", "2.16.840.1.101.3.4.2.3": "SHA-512",
	"1.2.840.10040.4.1": "DSA", "1.2.840.10040.4.3": "DSAwithSHA1",
	"1.2.840.10045.2.1": "EC", "1.2.840.10045.4.1": "SHA1withECDSA", "1.2.840.10045.4.3.2": "SHA256withECDSA", "1.2.840.10045.4.3.3": "SHA384withECDSA", "1.2.840.10045.4.3.4": "SHA512withECDSA",
	"1.2.840.10045.3.1.1": "P-192", "1.3.132.0.33": "P-224", "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521", "1.3.132.0.10": "secp256k1",
	"1.3.101.110": "X25519", "1.3.101.111": "X448", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
	"1.3.36.3.3.2.8.1.1.5": "brainpoolP224r1", "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1", "1.3.36.3.3.2.8.1.1.9": "brainpoolP320r1", "1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1", "1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
	"1.2.156.10197.1.301": "SM2", "1.2.156.10197.1.401": "SM3", "1.2.156.10197.1.104": "SM4", "1.2.156.10197.1.501": "SM2",
	"1.2.643.2.2.19": "GOST3410-2001", "1.2.643.7.1.1.1.1": "GOST3410-2012-256", "1.2.643.7.1.1.1.2": "GOST3410-2012-512",
	"1.2.643.7.1.1.3.2": "GOST3410-2012-256", "1.2.643.7.1.1.3.3": "GOST3410-2012-512",
	"2.16.840.1.101.3.4.4.1": "ML-KEM-512", "2.16.840.1.101.3.4.4.2": "ML-KEM-768", "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65", "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.1.1": "AES-128-ECB", "2.16.840.1.101.3.4.1.2": "AES-128-CBC", "2.16.840.1.101.3.4.1.6": "AES-128-GCM", "2.16.840.1.101.3.4.1.42": "AES-256-CBC", "2.16.840.1.101.3.4.1.46": "AES-256-GCM",
	"1.2.840.113549.3.7": "DES-EDE3-CBC", "1.3.14.3.2.7": "DES-CBC",
}

// LookupOID returns the identifier for a known OID.
func LookupOID(oid string) (string, bool) {
	v, ok := oidTable[strings.TrimSpace(oid)]
	return v, ok
}

var reOID = regexp.MustCompile(`^[0-2](\.\d+){3,}$`)

// jose maps JOSE/JWA/COSE algorithm names.
var jose = map[string]string{
	"rs256": "SHA256withRSA", "rs384": "SHA384withRSA", "rs512": "SHA512withRSA",
	"ps256": "RSA-PSS", "ps384": "RSA-PSS", "ps512": "RSA-PSS",
	"es256": "ECDSA-P-256", "es384": "ECDSA-P-384", "es512": "ECDSA-P-521", "es256k": "ECDSA-secp256k1",
	"hs256": "HMAC-SHA256", "hs384": "HMAC-SHA384", "hs512": "HMAC-SHA512",
	"rsa1_5": "RSA/ECB/PKCS1Padding", "rsaoaep": "RSA/ECB/OAEPPadding", "rsaoaep256": "RSA/ECB/OAEPPadding",
	"ecdhes": "ECDH",
	// .NET SecurityAlgorithms names
	"rsasha256": "SHA256withRSA", "rsasha384": "SHA384withRSA", "rsasha512": "SHA512withRSA",
	"rsassapsssha256": "RSA-PSS", "rsassapsssha512": "RSA-PSS",
	"ecdsasha256": "ECDSA-P-256", "ecdsasha384": "ECDSA-P-384", "ecdsasha512": "ECDSA-P-521",
	"ecdiffiehellman": "ECDH", "ecdiffiehellmancng": "ECDH", "ecdsacng": "ECDSA",
}

// pkcs11 maps PKCS#11 mechanism names (without CKM_).
func pkcs11(q string) (string, bool) {
	switch {
	case strings.HasPrefix(q, "ckmecdsa"):
		if strings.Contains(q, "sha1") {
			return "SHA1withECDSA", true
		}
		return "ECDSA", true
	case q == "ckmeckeypairgen" || q == "ckmecdsakeypairgen":
		return "EC", true
	case q == "ckmecedwardskeypairgen" || q == "ckmeddsa":
		return "EdDSA", true
	case q == "ckmecmontgomerykeypairgen":
		return "XDH", true
	case strings.HasPrefix(q, "ckmecmqv"):
		return "ECMQV", true
	case strings.HasPrefix(q, "ckmecdh"):
		return "ECDH", true
	case strings.HasPrefix(q, "ckmrsapkcsoaep"):
		return "RSA/ECB/OAEPPadding", true
	case strings.HasPrefix(q, "ckmrsapkcspss") || strings.HasPrefix(q, "ckmsha256rsapkcspss"):
		return "RSA-PSS", true
	case q == "ckmrsapkcs":
		return "RSA/ECB/PKCS1Padding", true
	case strings.HasPrefix(q, "ckmrsa") || strings.Contains(q, "rsapkcs"):
		if strings.HasPrefix(q, "ckmsha1rsa") {
			return "SHA1withRSA", true
		}
		if strings.HasPrefix(q, "ckmmd5rsa") {
			return "MD5withRSA", true
		}
		return "RSA", true
	case strings.HasPrefix(q, "ckmdes3") || strings.HasPrefix(q, "ckmdes2"):
		return "3DES", true
	case strings.HasPrefix(q, "ckmdes"):
		return "DES", true
	case strings.HasPrefix(q, "ckmaes"):
		m := strings.TrimPrefix(q, "ckmaes")
		for k, v := range blockModes {
			if strings.HasPrefix(m, k) {
				return "AES/" + v, true
			}
		}
		return "AES", true
	case q == "ckmmd5":
		return "MD5", true
	case q == "ckmsha1" || q == "ckmsha1hmac":
		if strings.HasSuffix(q, "hmac") {
			return "HMAC-SHA1", true
		}
		return "SHA-1", true
	case strings.HasPrefix(q, "ckmsha256"), strings.HasPrefix(q, "ckmsha384"), strings.HasPrefix(q, "ckmsha512"):
		return strings.TrimPrefix(q, "ckm")[:6], true
	case strings.HasPrefix(q, "ckmmlkem"):
		return "ML-KEM", true
	case strings.HasPrefix(q, "ckmmldsa"):
		return "ML-DSA", true
	case strings.HasPrefix(q, "ckmslhdsa"):
		return "SLH-DSA", true
	case strings.HasPrefix(q, "ckmdh"):
		return "DH", true
	case strings.HasPrefix(q, "ckmdsa"):
		return "DSA", true
	}
	return "", false
}

var reKMSBits = regexp.MustCompile(`(\d{4})`)

// cloudKMS maps AWS/GCP/Azure key spec strings.
func cloudKMS(up string) (string, bool) {
	switch {
	case strings.HasPrefix(up, "ECC_NIST_P"):
		return "EC-" + strings.TrimPrefix(up, "ECC_NIST_"), true
	case up == "ECC_SECG_P256K1":
		return "secp256k1", true
	case strings.HasPrefix(up, "EC_SIGN_P") || strings.HasPrefix(up, "EC_SIGN_SECP256K1"):
		c := strings.SplitN(strings.TrimPrefix(up, "EC_SIGN_"), "_", 2)[0]
		if c == "SECP256K1" {
			return "ECDSA-secp256k1", true
		}
		return "ECDSA-" + c, true
	case strings.HasPrefix(up, "RSA_SIGN_") || strings.HasPrefix(up, "RSA_DECRYPT_"):
		if m := reKMSBits.FindString(up); m != "" {
			return "RSA-" + m, true
		}
		return "RSA", true
	case strings.HasPrefix(up, "PQ_SIGN_ML_DSA_"):
		return "ML-DSA-" + strings.TrimPrefix(up, "PQ_SIGN_ML_DSA_"), true
	case strings.HasPrefix(up, "PQ_SIGN_SLH_DSA"):
		return "SLH-DSA", true
	case strings.HasPrefix(up, "ML_DSA_"):
		return "ML-DSA-" + strings.TrimPrefix(up, "ML_DSA_"), true
	case up == "SYMMETRIC_DEFAULT" || up == "GOOGLE_SYMMETRIC_ENCRYPTION":
		return "AES-256-GCM", true
	case strings.HasPrefix(up, "HMAC_"):
		return "HMAC-SHA" + strings.TrimPrefix(up, "HMAC_"), true
	case up == "SM2":
		return "SM2", true
	}
	return "", false
}

// sshName maps SSH algorithm names (KEX, host key, cipher, MAC). Returns ok=false if not an SSH name.
func sshName(q string) (Canonical, bool) {
	q = strings.ToLower(q)
	q = strings.TrimSuffix(q, "-cert-v01")
	switch {
	case q == "ssh-rsa":
		return Canonical{Family: "rsa", Name: "RSA", Primitive: PrimSignature, Hash: "SHA-1", Raw: "ssh-rsa"}, true
	case q == "rsa-sha2-256" || q == "rsa-sha2-512":
		return Canonical{Family: "rsa", Name: "RSA", Primitive: PrimSignature, Hash: "SHA-" + q[len(q)-3:], Raw: q}, true
	case q == "ssh-dss":
		return Canonical{Family: "dsa", Name: "DSA", Primitive: PrimSignature, Bits: 1024, Raw: q}, true
	case strings.HasPrefix(q, "ecdsa-sha2-nistp") || strings.HasPrefix(q, "sk-ecdsa-sha2-nistp"):
		cv := NormalizeCurve("p" + q[strings.LastIndex(q, "nistp")+5:])
		return Canonical{Family: "ecdsa", Name: "ECDSA", Primitive: PrimSignature, Curve: cv, Bits: CurveBits(cv), Raw: q}, true
	case q == "ssh-ed25519" || q == "sk-ssh-ed25519":
		return Canonical{Family: "ed25519", Name: "Ed25519", Curve: "Ed25519", Primitive: PrimSignature, Bits: 256, Raw: q}, true
	case q == "ssh-ed448":
		return Canonical{Family: "ed25519", Name: "Ed448", Curve: "Ed448", Primitive: PrimSignature, Bits: 448, Raw: q}, true
	case strings.HasPrefix(q, "diffie-hellman-group-exchange"):
		c := Canonical{Family: "dh", Name: "DH", Primitive: PrimKeyAgree, Raw: q}
		if strings.HasSuffix(q, "sha1") {
			c.Hash = "SHA-1"
		}
		return c, true
	case strings.HasPrefix(q, "diffie-hellman-group"):
		n := strings.TrimPrefix(q, "diffie-hellman-group")
		g := n[:strings.Index(n+"-", "-")]
		bits := map[string]int{"1": 1024, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192}[g]
		c := Canonical{Family: "dh", Name: "DH", Primitive: PrimKeyAgree, Bits: bits, Raw: q}
		if strings.HasSuffix(q, "sha1") {
			c.Hash = "SHA-1"
		}
		return c, true
	case strings.HasPrefix(q, "ecdh-sha2-nistp"):
		cv := NormalizeCurve("p" + strings.TrimPrefix(q, "ecdh-sha2-nistp"))
		return Canonical{Family: "ecdh", Name: "ECDH", Primitive: PrimKeyAgree, Curve: cv, Bits: CurveBits(cv), Raw: q}, true
	case q == "curve25519-sha256":
		return Canonical{Family: "x25519", Name: "X25519", Curve: "X25519", Primitive: PrimKeyAgree, Bits: 256, Raw: q}, true
	case q == "curve448-sha512":
		return Canonical{Family: "x25519", Name: "X448", Curve: "X448", Primitive: PrimKeyAgree, Bits: 448, Raw: q}, true
	case q == "sntrup761x25519-sha512":
		return Canonical{Family: "hybrid-kem", Name: "sntrup761x25519", Primitive: PrimKEM, Raw: q}, true
	case q == "mlkem768x25519-sha256":
		return Canonical{Family: "hybrid-kem", Name: "X25519MLKEM768", Primitive: PrimKEM, Raw: q}, true
	case q == "mlkem768nistp256-sha256":
		return Canonical{Family: "hybrid-kem", Name: "SecP256r1MLKEM768", Primitive: PrimKEM, Raw: q}, true
	case strings.HasPrefix(q, "umac-"):
		c := Canonical{Family: "umac", Name: "UMAC", Primitive: PrimMAC, Raw: q}
		if strings.HasPrefix(q, "umac-64") {
			c.Bits = 64
		}
		return c, true
	}
	return Canonical{}, false
}

// preAlias handles identifier spaces that are not plain algorithm names: OIDs, JOSE/COSE, PKCS#11,
// cloud KMS specs, OpenSSL NIDs, SSH names and library class names. ok=false means "not an alias".
func preAlias(s string) (string, *Canonical, bool) {
	t := strings.TrimSpace(s)
	if reOID.MatchString(t) {
		if v, ok := LookupOID(t); ok {
			return v, nil, true
		}
		return "", nil, false
	}
	if i := strings.Index(t, "@"); i > 0 {
		t = t[:i] // SSH vendor suffixes: chacha20-poly1305@openssh.com
	}
	if c, ok := sshName(t); ok {
		return "", &c, true
	}
	up := strings.ToUpper(t)
	if v, ok := cloudKMS(up); ok {
		return v, nil, true
	}
	q := squash(t)
	if strings.HasPrefix(up, "CKM_") {
		if v, ok := pkcs11(q); ok {
			return v, nil, true
		}
	}
	if v, ok := jose[q]; ok {
		return v, nil, true
	}
	if v, ok := cryptoKit(strings.ToLower(t)); ok {
		return v, nil, true
	}
	if v, ok := sodium(strings.ToLower(t)); ok {
		return v, nil, true
	}
	if v, ok := bcClass(t); ok {
		return v, nil, true
	}
	if strings.HasPrefix(up, "NID_") || strings.HasPrefix(up, "EVP_PKEY_") {
		r := strings.TrimPrefix(strings.TrimPrefix(t, "NID_"), "EVP_PKEY_")
		r = strings.TrimPrefix(r, "X9_62_")
		switch strings.ToUpper(r) {
		case "RSA", "RSA_PSS":
			return "RSA", nil, true
		case "EC":
			return "EC", nil, true
		case "ED25519", "ED448", "X25519", "X448", "DSA", "DH", "SM2":
			return r, nil, true
		}
		return r, nil, true
	}
	switch q {
	case "rsakey":
		return "RSA", nil, true
	case "dsskey", "dss":
		return "DSA", nil, true
	case "ecdsakey":
		return "ECDSA", nil, true
	case "ed25519key":
		return "Ed25519", nil, true
	}
	return "", nil, false
}

// extraFamilies normalises algorithms added in the scope expansion (ADR-0009).
func extraFamilies(q, raw string) (Canonical, bool) {
	q = strings.TrimPrefix(strings.TrimPrefix(q, "mcl"), "optimized")
	switch {
	case q == "insecureprng" || q == "mathrandom" || q == "javautilrandom":
		return Canonical{Family: "prng", Name: "Non-cryptographic PRNG", Primitive: PrimOther, Raw: raw}, true
	case q == "elgamal":
		return Canonical{Family: "dh", Name: "ElGamal", Primitive: PrimPKE, Raw: raw}, true
	case q == "openpgp":
		return Canonical{Family: "openpgp", Name: "OpenPGP", Primitive: PrimKeyMaterial, Raw: raw}, true
	case q == "hardcodedkey":
		return Canonical{Family: "hardcoded-key", Name: "Hardcoded symmetric key", Primitive: PrimKeyMaterial, Raw: raw}, true
	case q == "staticiv" || q == "staticnonce":
		return Canonical{Family: "static-iv", Name: "Static IV / nonce", Primitive: PrimOther, Raw: raw}, true
	case q == "k8sidentity" || q == "plaintext":
		return Canonical{Family: "plaintext", Name: "No encryption (identity)", Primitive: PrimOther, Raw: raw}, true
	case q == "k8saescbc":
		return Canonical{Family: "k8s-aescbc", Name: "AES-CBC", Mode: "CBC", Bits: 256, Primitive: PrimBlockCipher, Raw: raw}, true
	case q == "k8skms" || q == "k8skmsv2" || q == "kmsenvelope":
		return Canonical{Family: "kms", Name: "KMS envelope encryption", Primitive: PrimOther, Raw: raw}, true
	case q == "ecsecprimerandom" || q == "ecsecprimerandomkey":
		return Canonical{Family: "ec", Name: "EC", Primitive: PrimSignature, Raw: raw}, true
	case q == "jwt" || q == "jws" || q == "jose":
		return Canonical{Family: "jose", Name: "JWT", Primitive: PrimSignature, Raw: raw}, true
	case q == "ssh" || q == "sshv1" || q == "ssh1":
		return Canonical{Family: "ssh", Name: "SSH", Primitive: PrimProtocol, Raw: raw}, true
	case q == "xdh":
		return Canonical{Family: "x25519", Name: "XDH", Primitive: PrimKeyAgree, Raw: raw}, true
	case strings.HasPrefix(q, "ecies") || q == "ies" || q == "iesengine" || q == "eciesjs" || q == "eccrypto":
		return Canonical{Family: "ecies", Name: "ECIES", Primitive: PrimPKE, Raw: raw}, true
	case strings.HasPrefix(q, "ecmqv") || q == "mqv":
		return Canonical{Family: "ecmqv", Name: "ECMQV", Primitive: PrimKeyAgree, Raw: raw}, true
	case q == "gmssl" || q == "smcrypto" || q == "gmsm":
		return Canonical{Family: "sm2", Name: "SM2", Curve: "SM2", Primitive: PrimSignature, Bits: 256, Raw: raw}, true
	case q == "mikuli":
		return Canonical{Family: "bls", Name: "BLS12-381", Curve: "BLS12-381", Primitive: PrimSignature, Raw: raw}, true
	case q == "pygost" || q == "gostcrypto" || q == "gogost":
		return Canonical{Family: "gost", Name: "GOST R 34.10", Version: "2012", Primitive: PrimSignature, Raw: raw}, true
	case strings.HasPrefix(q, "sm2"):
		return Canonical{Family: "sm2", Name: "SM2", Curve: "SM2", Primitive: PrimSignature, Bits: 256, Raw: raw}, true
	case q == "sm3":
		return Canonical{Family: "sm3", Name: "SM3", Primitive: PrimHash, Raw: raw}, true
	case strings.Contains(q, "gost") && (strings.Contains(q, "3410") || strings.Contains(q, "2012") || strings.Contains(q, "2001") || q == "gost"):
		c := Canonical{Family: "gost", Name: "GOST R 34.10", Primitive: PrimSignature, Raw: raw}
		if strings.Contains(q, "2001") || q == "ecgost3410" || q == "gost3410" {
			c.Version = "2001"
		} else {
			c.Version = "2012"
		}
		if strings.Contains(q, "512") {
			c.Bits = 512
		} else if strings.Contains(q, "256") {
			c.Bits = 256
		}
		return c, true
	case strings.Contains(q, "gost3411") || q == "streebog":
		return Canonical{Family: "gost-hash", Name: "GOST R 34.11 (Streebog)", Primitive: PrimHash, Raw: raw}, true
	case strings.Contains(q, "gost28147"):
		return Canonical{Family: "gost-cipher", Name: "GOST 28147-89", Primitive: PrimBlockCipher, Raw: raw}, true
	case strings.HasPrefix(q, "bls"):
		return Canonical{Family: "bls", Name: "BLS12-381", Curve: "BLS12-381", Primitive: PrimSignature, Raw: raw}, true
	case q == "bn254" || q == "altbn128" || q == "bn128" || q == "bnsnark1" || q == "bn256":
		return Canonical{Family: "bn254", Name: "BN254", Curve: "BN254", Primitive: PrimSignature, Raw: raw}, true
	case strings.HasPrefix(q, "hqc"):
		c := Canonical{Family: "pqc-other", Name: "HQC", Primitive: PrimKEM, Raw: raw}
		if d := reDigits.FindString(q); d != "" {
			c.ParamSet = d
		}
		return c, true
	case strings.HasPrefix(q, "frodokem") || strings.HasPrefix(q, "classicmceliece") || strings.HasPrefix(q, "mceliece") || strings.HasPrefix(q, "bike") || strings.HasPrefix(q, "ntruprime") || strings.HasPrefix(q, "sntrup"):
		return Canonical{Family: "pqc-other", Name: raw, Primitive: PrimKEM, Raw: raw}, true
	}
	return Canonical{}, false
}

// sodium maps libsodium / NaCl function names (crypto_sign_*, crypto_box_*, ...) to algorithms.
func sodium(t string) (string, bool) {
	t = strings.TrimPrefix(t, "_")
	switch t { // PyNaCl modules and tweetnacl namespaces
	case "nacl.signing", "nacl.sign":
		return "Ed25519", true
	case "nacl.public", "nacl.box":
		return "X25519", true
	case "nacl.secret", "nacl.secretbox":
		return "XSalsa20-Poly1305", true
	case "nacl.pwhash":
		return "Argon2id", true
	}
	if !strings.HasPrefix(t, "crypto_") {
		return "", false
	}
	n := strings.TrimPrefix(t, "crypto_")
	switch {
	case strings.HasPrefix(n, "sign"):
		return "Ed25519", true
	case strings.HasPrefix(n, "box"), strings.HasPrefix(n, "kx"), strings.HasPrefix(n, "scalarmult"):
		return "X25519", true
	case strings.HasPrefix(n, "aead_aes256gcm"):
		return "AES-256-GCM", true
	case strings.HasPrefix(n, "aead_"), strings.HasPrefix(n, "secretstream"):
		return "ChaCha20-Poly1305", true
	case strings.HasPrefix(n, "secretbox"):
		return "XSalsa20-Poly1305", true
	case strings.HasPrefix(n, "pwhash_scryptsalsa208sha256"):
		return "scrypt", true
	case strings.HasPrefix(n, "pwhash"):
		return "Argon2id", true
	case strings.HasPrefix(n, "generichash"):
		return "BLAKE2b", true
	case strings.HasPrefix(n, "hash_sha256"):
		return "SHA-256", true
	case strings.HasPrefix(n, "hash"):
		return "SHA-512", true
	case strings.HasPrefix(n, "auth_hmacsha256"):
		return "HMAC-SHA256", true
	case strings.HasPrefix(n, "auth"):
		return "HMAC-SHA512", true
	}
	return "", false
}

var bcSuffixes = []string{"KeyPairGenerator", "KEMGenerator", "KEMExtractor", "KeyGenerator", "BasicAgreement", "Agreement", "Generator", "Signer", "Digest", "Engine"}

// bcClass strips BouncyCastle lightweight-API class suffixes (Ed25519Signer → Ed25519, SM3Digest → SM3).
func bcClass(t string) (string, bool) {
	if strings.ContainsAny(t, " -_/.") {
		return "", false
	}
	for _, suf := range bcSuffixes {
		if strings.HasSuffix(t, suf) && len(t) > len(suf) {
			return strings.TrimSuffix(t, suf), true
		}
	}
	return "", false
}

// cryptoKit maps Apple CryptoKit type paths (P256.Signing, Curve25519.KeyAgreement, ...) and Kubernetes
// EncryptionConfiguration provider names (k8s-aescbc, ...) to algorithm names the catalog understands.
func cryptoKit(t string) (string, bool) {
	switch t {
	case "p256.signing":
		return "ecdsa-sha2-nistp256", true
	case "p384.signing":
		return "ecdsa-sha2-nistp384", true
	case "p521.signing":
		return "ecdsa-sha2-nistp521", true
	case "p256.keyagreement":
		return "ecdh-sha2-nistp256", true
	case "p384.keyagreement":
		return "ecdh-sha2-nistp384", true
	case "p521.keyagreement":
		return "ecdh-sha2-nistp521", true
	case "curve25519.signing":
		return "Ed25519", true
	case "curve25519.keyagreement":
		return "X25519", true
	case "chachapoly":
		return "ChaCha20-Poly1305", true
	case "k8s-aesgcm":
		return "AES-256-GCM", true
	case "k8s-secretbox":
		return "XSalsa20-Poly1305", true
	}
	return "", false
}
