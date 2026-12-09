package analyzers

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"strings"
)

// OpenPGP (RFC 9580) ASCII-armored keys. Public keys: the primary key packet is decoded to read algorithm,
// size and curve. Secret key blocks are reported from the armor header only and never decoded.

var pgpCurveOIDs = map[string]string{
	"2a8648ce3d030107":     "P-256",
	"2b81040022":           "P-384",
	"2b81040023":           "P-521",
	"2b8104000a":           "secp256k1",
	"2b2403030208010107":   "brainpoolP256r1",
	"2b240303020801010b":   "brainpoolP384r1",
	"2b240303020801010d":   "brainpoolP512r1",
	"2b06010401da470f01":   "Ed25519",
	"2b060104019755010501": "X25519",
}

func pgpKeys(f *File, res *Result) {
	data := f.Content
	for off := 0; ; {
		i := bytes.Index(data[off:], []byte("-----BEGIN PGP "))
		if i < 0 {
			return
		}
		start := off + i
		hdrEnd := bytes.IndexByte(data[start:], '\n')
		if hdrEnd < 0 {
			return
		}
		hdr := strings.TrimSpace(string(data[start : start+hdrEnd]))
		line := lineOfOffset(data, start)
		end := bytes.Index(data[start:], []byte("-----END PGP "))
		if end < 0 {
			end = len(data) - start
		}
		block := data[start+hdrEnd+1 : start+end]
		off = start + end + 1
		switch {
		case strings.Contains(hdr, "PRIVATE KEY BLOCK"):
			res.Observations = append(res.Observations, Observation{RuleID: "CL-PGP-002", Line: line, Synthetic: true,
				Evidence: hdr + " [REDACTED]", Captures: map[string]string{}, Method: "x509"})
		case strings.Contains(hdr, "PUBLIC KEY BLOCK"):
			caps, ok := pgpPublicCaps(block)
			if !ok {
				res.Unsupported = append(res.Unsupported, domain_unsupported(f.Path, "OpenPGP public key at line "+strconv.Itoa(line)+" could not be decoded"))
				continue
			}
			res.Observations = append(res.Observations, Observation{RuleID: "CL-PGP-001", Line: line, Synthetic: true,
				Evidence: hdr + " (" + caps["alg"] + ")", Captures: caps, Method: "x509"})
		}
	}
}

// pgpPublicCaps decodes the armor body and the first (primary public key) packet.
func pgpPublicCaps(armor []byte) (map[string]string, bool) {
	var b64 strings.Builder
	inBody := false
	for _, ln := range strings.Split(string(armor), "\n") {
		ln = strings.TrimSpace(ln)
		switch {
		case !inBody && (ln == "" || strings.Contains(ln, ": ")):
			if ln == "" {
				inBody = true
			}
			continue
		case strings.HasPrefix(ln, "="):
			continue // CRC-24 checksum line
		}
		inBody = true
		b64.WriteString(ln)
	}
	raw, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil || len(raw) < 8 {
		return nil, false
	}
	tag, body, ok := pgpFirstPacket(raw)
	if !ok || (tag != 6 && tag != 14) || len(body) < 6 {
		return nil, false
	}
	ver := body[0]
	algo := body[5]
	p := body[6:]
	if ver == 5 || ver == 6 {
		if len(p) < 4 {
			return nil, false
		}
		p = p[4:] // key material length
	} else if ver != 4 && ver != 3 {
		return nil, false
	}
	mpiBits := func() string {
		if len(p) < 2 {
			return ""
		}
		return strconv.Itoa(int(binary.BigEndian.Uint16(p[:2])))
	}
	curve := func() string {
		if len(p) < 1 || int(p[0])+1 > len(p) {
			return ""
		}
		return pgpCurveOIDs[hex.EncodeToString(p[1:1+int(p[0])])]
	}
	switch algo {
	case 1, 2, 3:
		return map[string]string{"alg": "RSA", "bits": mpiBits()}, true
	case 16, 20:
		return map[string]string{"alg": "ElGamal", "bits": mpiBits()}, true
	case 17:
		return map[string]string{"alg": "DSA", "bits": mpiBits()}, true
	case 18:
		if c := curve(); c == "X25519" {
			return map[string]string{"alg": "X25519"}, true
		} else {
			return map[string]string{"alg": "ECDH", "curve": c}, true
		}
	case 19:
		return map[string]string{"alg": "ECDSA", "curve": curve()}, true
	case 22, 27:
		return map[string]string{"alg": "Ed25519"}, true
	case 25:
		return map[string]string{"alg": "X25519"}, true
	case 26:
		return map[string]string{"alg": "X448"}, true
	case 28:
		return map[string]string{"alg": "Ed448"}, true
	}
	return map[string]string{"alg": "OpenPGP algorithm " + strconv.Itoa(int(algo))}, true
}

// pgpFirstPacket parses one OpenPGP packet header (old or new format).
func pgpFirstPacket(b []byte) (tag int, body []byte, ok bool) {
	h := b[0]
	if h&0x80 == 0 {
		return 0, nil, false
	}
	var n, hl int
	if h&0x40 != 0 { // new format
		tag = int(h & 0x3f)
		switch l := b[1]; {
		case l < 192:
			n, hl = int(l), 2
		case l < 224:
			if len(b) < 3 {
				return 0, nil, false
			}
			n, hl = (int(l)-192)<<8+int(b[2])+192, 3
		case l == 255:
			if len(b) < 6 {
				return 0, nil, false
			}
			n, hl = int(binary.BigEndian.Uint32(b[2:6])), 6
		default:
			return 0, nil, false
		}
	} else {
		tag = int(h>>2) & 0x0f
		switch h & 3 {
		case 0:
			n, hl = int(b[1]), 2
		case 1:
			if len(b) < 3 {
				return 0, nil, false
			}
			n, hl = int(binary.BigEndian.Uint16(b[1:3])), 3
		case 2:
			if len(b) < 5 {
				return 0, nil, false
			}
			n, hl = int(binary.BigEndian.Uint32(b[1:5])), 5
		default:
			return 0, nil, false
		}
	}
	if hl+n > len(b) || n < 0 {
		return 0, nil, false
	}
	return tag, b[hl : hl+n], true
}
