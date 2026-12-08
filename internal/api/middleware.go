package api

import (
	"crypto/subtle"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Security holds request-guard settings.
type Security struct {
	Token        string   // optional bearer token; required for non-loopback binds
	AllowedHosts []string // extra Host header values (DNS-rebinding protection)
	MaxBodyBytes int64
	RatePerSec   float64
	Burst        int
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		next.ServeHTTP(w, r)
	})
}

func logging(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(sw, r)
		if strings.HasPrefix(r.URL.Path, "/api/") || sw.status >= 400 {
			log.Info("http", "method", r.Method, "path", r.URL.Path, "status", sw.status, "ms", time.Since(start).Milliseconds())
		}
	})
}

func recoverer(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				log.Error("panic", "path", r.URL.Path, "panic", v)
				writeError(w, http.StatusInternalServerError, "internal", "internal server error", nil)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(h, "[]")
}

func isLoopbackHost(h string) bool {
	h = strings.ToLower(h)
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// guard enforces Host allow-listing (DNS rebinding), same-origin mutations (CSRF), JSON-only bodies,
// body size limits, bearer-token auth and rate limiting.
func guard(sec Security, next http.Handler) http.Handler {
	lim := newLimiter(sec.RatePerSec, sec.Burst)
	allowed := map[string]bool{}
	for _, h := range sec.AllowedHosts {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			allowed[hostOnly(h)] = true
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(hostOnly(r.Host))
		if !isLoopbackHost(host) && !allowed[host] {
			writeError(w, http.StatusMisdirectedRequest, "host_not_allowed", "Host header not allowed (DNS-rebinding protection); configure CIPHERSIGHT_ALLOWED_HOSTS", nil)
			return
		}
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			next.ServeHTTP(w, r)
			return
		}
		if !lim.allow(clientIP(r)) {
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests", nil)
			return
		}
		mutating := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if r.Method == http.MethodOptions {
				writeError(w, http.StatusMethodNotAllowed, "cors_disabled", "cross-origin requests are not supported", nil)
				return
			}
			if sec.Token != "" {
				got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				if subtle.ConstantTimeCompare([]byte(got), []byte(sec.Token)) != 1 {
					w.Header().Set("WWW-Authenticate", `Bearer realm="ciphersight"`)
					writeError(w, http.StatusUnauthorized, "unauthorized", "missing or invalid API token", nil)
					return
				}
			}
			if mutating {
				if o := r.Header.Get("Origin"); o != "" {
					u, err := url.Parse(o)
					if err != nil || !strings.EqualFold(u.Host, r.Host) {
						writeError(w, http.StatusForbidden, "cross_origin", "cross-origin request rejected", nil)
						return
					}
				}
				if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
					writeError(w, http.StatusForbidden, "cross_origin", "cross-site request rejected", nil)
					return
				}
				// JSON-only: any declared non-JSON body type (HTML forms always declare one) is rejected,
				// and bodies without a declared type are rejected too. Body-less POSTs (e.g. cancel) are allowed.
				ct := strings.ToLower(r.Header.Get("Content-Type"))
				hasBody := r.ContentLength > 0 || r.ContentLength == -1
				if (ct != "" && !strings.HasPrefix(ct, "application/json")) || (hasBody && ct == "") {
					writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json", nil)
					return
				}
				r.Body = http.MaxBytesReader(w, r.Body, sec.MaxBodyBytes)
			}
		}
		next.ServeHTTP(w, r)
	})
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

type bucket struct {
	tokens float64
	last   time.Time
}

type limiter struct {
	mu    sync.Mutex
	rate  float64
	burst float64
	m     map[string]*bucket
}

func newLimiter(rate float64, burst int) *limiter {
	if rate <= 0 {
		rate = 50
	}
	if burst <= 0 {
		burst = 100
	}
	return &limiter{rate: rate, burst: float64(burst), m: map[string]*bucket{}}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	b, ok := l.m[key]
	if !ok {
		if len(l.m) > 10000 {
			l.m = map[string]*bucket{}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.m[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
