package analyzers

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"
	"regexp"
	"strconv"
	"strings"

	"github.com/kaanbozbek/ciphersight/internal/rules"
)

// SSHConfig inspects sshd_config / ssh_config algorithm directives token by token.
type SSHConfig struct{}

// Name implements Analyzer.
func (SSHConfig) Name() string { return "sshconfig" }

// Supports implements Analyzer.
func (SSHConfig) Supports(f *File) bool { return f.Lang == LangSSHConfig }

var reSSHDirective = regexp.MustCompile(`(?i)^\s*(KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|HostbasedAcceptedAlgorithms|CASignatureAlgorithms|Ciphers|MACs|Protocol|StrictHostKeyChecking)\s*[= ]\s*(.+?)\s*$`)

var sshRule = map[string]string{
	"kexalgorithms": "CL-SSH-KEX-001", "hostkeyalgorithms": "CL-SSH-HOSTKEY-001", "pubkeyacceptedalgorithms": "CL-SSH-HOSTKEY-001",
	"pubkeyacceptedkeytypes": "CL-SSH-HOSTKEY-001", "hostbasedacceptedalgorithms": "CL-SSH-HOSTKEY-001", "casignaturealgorithms": "CL-SSH-HOSTKEY-001",
	"ciphers": "CL-SSH-CIPHER-001", "macs": "CL-SSH-MAC-001",
}

// Analyze implements Analyzer.
func (SSHConfig) Analyze(f *File, pack *rules.Pack, res *Result) {
	res.Analyzers = append(res.Analyzers, "sshconfig")
	stripped := strings.Split(string(StripComments(LangSSHConfig, f.Content)), "\n")
	for i, line := range stripped {
		m := reSSHDirective.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key, val := strings.ToLower(m[1]), strings.Trim(m[2], `"`)
		ln := i + 1
		switch key {
		case "protocol":
			if strings.Contains(val, "1") {
				res.Observations = append(res.Observations, Observation{RuleID: "CL-SSH-PROTO-001", Line: ln, Evidence: f.Line(ln), Captures: map[string]string{"value": val}, Method: "sshconfig"})
			}
			continue
		case "stricthostkeychecking":
			if strings.EqualFold(val, "no") || strings.EqualFold(val, "off") {
				res.Observations = append(res.Observations, Observation{RuleID: "CL-SSH-VERIFY-001", Line: ln, Evidence: f.Line(ln), Captures: map[string]string{}, Method: "sshconfig"})
			}
			continue
		}
		id := sshRule[key]
		mode := ""
		if strings.HasPrefix(val, "+") || strings.HasPrefix(val, "-") || strings.HasPrefix(val, "^") {
			mode, val = val[:1], val[1:]
		}
		if mode == "-" {
			continue // removals never enable anything
		}
		for _, tok := range strings.Split(val, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" || strings.HasPrefix(tok, "ext-info") || strings.HasPrefix(tok, "kex-strict") || strings.Contains(tok, "*") {
				continue
			}
			caps := map[string]string{"alg": tok}
			var rat []string
			if mode == "+" {
				rat = append(rat, "Appended to the OpenSSH defaults ('+' prefix): explicitly re-enables this algorithm.")
			}
			res.Observations = append(res.Observations, Observation{RuleID: id, Line: ln, Evidence: f.Line(ln), Captures: caps, Method: "sshconfig", Rationale: rat})
		}
	}
}

var reSSHPub = regexp.MustCompile(`(?m)(?:^|\s)((?:sk-)?(?:ssh-(?:rsa|dss|ed25519|ed448)|ecdsa-sha2-nistp\d+)(?:@openssh\.com)?)\s+(AAAA[A-Za-z0-9+/]{8,}={0,2})`)

type sshReader struct{ b []byte }

func (r *sshReader) str() ([]byte, error) {
	if len(r.b) < 4 {
		return nil, errors.New("short")
	}
	n := binary.BigEndian.Uint32(r.b)
	if uint32(len(r.b)-4) < n {
		return nil, errors.New("short")
	}
	v := r.b[4 : 4+n]
	r.b = r.b[4+n:]
	return v, nil
}

// sshPubInfo extracts key type, algorithm and size/curve from an SSH public key blob (wire format).
func sshPubInfo(blob []byte) (alg, bits, curve string) {
	r := &sshReader{b: blob}
	t, err := r.str()
	if err != nil {
		return "unknown", "", ""
	}
	typ := string(t)
	switch {
	case strings.HasSuffix(typ, "ssh-rsa") || strings.HasPrefix(typ, "ssh-rsa"):
		if _, err := r.str(); err == nil { // e
			if n, err := r.str(); err == nil {
				return "RSA", strconv.Itoa(new(big.Int).SetBytes(n).BitLen()), ""
			}
		}
		return "RSA", "", ""
	case strings.HasPrefix(typ, "ssh-dss"):
		if p, err := r.str(); err == nil {
			return "DSA", strconv.Itoa(new(big.Int).SetBytes(p).BitLen()), ""
		}
		return "DSA", "", ""
	case strings.Contains(typ, "ecdsa-sha2-nistp"):
		return "ECDSA", "", "P-" + typ[strings.LastIndex(typ, "nistp")+5:strings.LastIndex(typ+"@", "@")]
	case strings.Contains(typ, "ed25519"):
		return "Ed25519", "", ""
	case strings.Contains(typ, "ed448"):
		return "Ed448", "", ""
	}
	return "unknown", "", ""
}

// sshPublicKeys finds OpenSSH public keys (authorized_keys, *.pub, known_hosts) and reports type and size.
// Comments (often e-mail addresses) and host names are never recorded.
func sshPublicKeys(f *File, res *Result) {
	for _, m := range reSSHPub.FindAllSubmatchIndex(f.Content, 200) {
		typ := string(f.Content[m[2]:m[3]])
		blob, err := base64.StdEncoding.DecodeString(string(f.Content[m[4]:m[5]]))
		if err != nil {
			continue
		}
		alg, bits, curve := sshPubInfo(blob)
		ev := typ + " public key"
		if bits != "" {
			ev += " (" + bits + " bits)"
		}
		res.Observations = append(res.Observations, Observation{RuleID: "CL-SSH-KEY-001", Line: lineOfOffset(f.Content, m[2]), Synthetic: true, Evidence: ev,
			Captures: map[string]string{"alg": alg, "bits": bits, "curve": curve}, Method: "x509"})
	}
}

// openSSHPrivateKeyInfo reads only the public-key section of an openssh-key-v1 container (also present when
// the private part is encrypted). Private key bytes are not parsed.
func openSSHPrivateKeyInfo(der []byte) (alg, bits, curve string, encrypted bool) {
	magic := []byte("openssh-key-v1\x00")
	if !bytes.HasPrefix(der, magic) {
		return "unknown", "", "", false
	}
	r := &sshReader{b: der[len(magic):]}
	cipher, err := r.str()
	if err != nil {
		return "unknown", "", "", false
	}
	encrypted = string(cipher) != "none"
	if _, err := r.str(); err != nil { // kdfname
		return "unknown", "", "", encrypted
	}
	if _, err := r.str(); err != nil { // kdfoptions
		return "unknown", "", "", encrypted
	}
	if len(r.b) < 4 {
		return "unknown", "", "", encrypted
	}
	r.b = r.b[4:] // number of keys
	pub, err := r.str()
	if err != nil {
		return "unknown", "", "", encrypted
	}
	alg, bits, curve = sshPubInfo(pub)
	return alg, bits, curve, encrypted
}
