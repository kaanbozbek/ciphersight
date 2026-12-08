package testutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// GitServer serves bare repositories under root with git-http-backend over TLS for the host name
// git.test.invalid (resolved only through the pinned address — no real DNS involved).
type GitServer struct {
	Srv      *httptest.Server
	CAFile   string
	Port     string
	Requests atomic.Int32
	Auth     atomic.Value // string: required Authorization header, if non-empty
	Redirect atomic.Bool  // when set, /moved/... is redirected to /team/... on the same (pinned, trusted) host
}

func NewGitServer(t testing.TB, root string) *GitServer {
	t.Helper()
	backend, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Skip("git not available")
	}
	bin := filepath.Join(strings.TrimSpace(string(backend)), "git-http-backend")
	if _, err := os.Stat(bin); err != nil {
		t.Skip("git-http-backend not available")
	}
	gs := &GitServer{}
	h := &cgi.Handler{Path: bin, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}}
	gs.Srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gs.Requests.Add(1)
		if gs.Redirect.Load() && strings.HasPrefix(r.URL.Path, "/moved/") {
			http.Redirect(w, r, "/team/"+strings.TrimPrefix(r.URL.Path, "/moved/")+"?"+r.URL.RawQuery, http.StatusFound)
			return
		}
		if want, _ := gs.Auth.Load().(string); want != "" && r.Header.Get("Authorization") != want {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			http.Error(w, "auth required", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	}))
	certPEM, keyPEM := SelfSigned(t, "git.test.invalid")
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	gs.Srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	gs.Srv.StartTLS()
	t.Cleanup(gs.Srv.Close)
	gs.CAFile = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(gs.CAFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	_, gs.Port, _ = net.SplitHostPort(gs.Srv.Listener.Addr().String())
	return gs
}

func SelfSigned(t testing.TB, host string) ([]byte, []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
}

// BareFixture creates <root>/team/svc.git with two commits and a feature branch.
func BareFixture(t testing.TB, root string) {
	t.Helper()
	r := NewRepo(t)
	r.Write("crypto.py", "import hashlib\nh = hashlib.md5(data).hexdigest()\n")
	r.Commit("one")
	r.Git("branch", "feature")
	r.Write("tls.conf", "ssl_protocols TLSv1 TLSv1.2;\n")
	r.Commit("two")
	dst := filepath.Join(root, "team", "svc.git")
	if out, err := exec.Command("git", "clone", "-q", "--bare", r.Dir, dst).CombinedOutput(); err != nil {
		t.Fatalf("bare clone: %v %s", err, out)
	}
}
