package analyzers

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"time"

	"github.com/kaanbozbek/ciphersight/internal/catalog"
)

// Go's crypto/x509 rejects certificates and keys on curves/algorithms it does not implement (Brainpool, SM2,
// GOST R 34.10, Ed448, X448, ML-DSA before Go support...). For inventory purposes the algorithm is still
// readable from the SubjectPublicKeyInfo OIDs, so these helpers decode just enough ASN.1 structure to report
// algorithm, curve and validity. No signature is verified and no key material is interpreted.

type spkiLite struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

type tbsLite struct {
	Raw        asn1.RawContent
	Version    int `asn1:"optional,explicit,default:0,tag:0"`
	Serial     asn1.RawValue
	SigAlg     pkix.AlgorithmIdentifier
	Issuer     asn1.RawValue
	Validity   struct{ NotBefore, NotAfter time.Time }
	Subject    asn1.RawValue
	SPKI       spkiLite
	IssuerUID  asn1.BitString `asn1:"optional,tag:1"`
	SubjectUID asn1.BitString `asn1:"optional,tag:2"`
	Extensions asn1.RawValue  `asn1:"optional,explicit,tag:3"`
}

type certLite struct {
	TBS    tbsLite
	SigAlg pkix.AlgorithmIdentifier
	Sig    asn1.BitString
}

// rawCertInfo extracts algorithm captures, signature algorithm, subject/issuer CN and expiry from a certificate
// that crypto/x509 could not parse. ok is false when the DER is not a certificate at all.
func rawCertInfo(der []byte) (caps map[string]string, sigAlg, subjectCN, issuerCN string, notAfter time.Time, ok bool) {
	var c certLite
	if rest, err := asn1.Unmarshal(der, &c); err != nil || len(rest) > 0 {
		return nil, "", "", "", time.Time{}, false
	}
	caps = spkiCaps(c.TBS.SPKI.Algorithm)
	sigAlg = oidName(c.SigAlg.Algorithm)
	subjectCN, issuerCN = rdnCN(c.TBS.Subject.FullBytes), rdnCN(c.TBS.Issuer.FullBytes)
	return caps, sigAlg, subjectCN, issuerCN, c.TBS.Validity.NotAfter, true
}

// rawSPKICaps reads the algorithm of a PKIX public key that crypto/x509 could not parse.
func rawSPKICaps(der []byte) (map[string]string, bool) {
	var s spkiLite
	if rest, err := asn1.Unmarshal(der, &s); err != nil || len(rest) > 0 {
		return nil, false
	}
	return spkiCaps(s.Algorithm), true
}

func spkiCaps(alg pkix.AlgorithmIdentifier) map[string]string {
	name := oidName(alg.Algorithm)
	caps := map[string]string{"alg": name}
	var curve asn1.ObjectIdentifier
	if len(alg.Parameters.FullBytes) > 0 {
		if _, err := asn1.Unmarshal(alg.Parameters.FullBytes, &curve); err != nil {
			// GOST keys carry a SEQUENCE of parameter-set OIDs; the first element is the curve.
			var seq []asn1.ObjectIdentifier
			if _, err := asn1.Unmarshal(alg.Parameters.FullBytes, &seq); err == nil && len(seq) > 0 {
				curve = seq[0]
			}
		}
	}
	if name == "EC" && len(curve) > 0 {
		cv := oidName(curve)
		if cv == "SM2" {
			caps["alg"] = "SM2"
		} else {
			caps["curve"] = catalog.NormalizeCurve(cv)
		}
	}
	return caps
}

func oidName(oid asn1.ObjectIdentifier) string {
	if v, ok := catalog.LookupOID(oid.String()); ok {
		return v
	}
	return "OID " + oid.String()
}

func rdnCN(raw []byte) string {
	var rdn pkix.RDNSequence
	if _, err := asn1.Unmarshal(raw, &rdn); err != nil {
		return ""
	}
	var n pkix.Name
	n.FillFromRDNSequence(&rdn)
	return n.CommonName
}
