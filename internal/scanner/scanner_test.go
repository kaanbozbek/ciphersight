package scanner

import "testing"

func TestSafeRelPath(t *testing.T) {
	for _, bad := range []string{"", "/etc/passwd", "../x", "a/../../b", "a/./b", "a//b", "a\\b", "x\x00y"} {
		if SafeRelPath(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, ok := range []string{"a", "a/b.py", ".github/workflows/ci.yml", "a..b/c"} {
		if err := SafeRelPath(ok); err != nil {
			t.Errorf("rejected %q: %v", ok, err)
		}
	}
}

func TestGlobs(t *testing.T) {
	m := NewMatcher([]string{"src/**"}, []string{"**/*_gen.go", "src/legacy/"}, true)
	cases := map[string]bool{"src/a.go": true, "src/x/y_gen.go": false, "src/legacy/old.py": false, "lib/a.go": false, "src/node_modules/x.js": false}
	for p, want := range cases {
		if got := m.Match(p); got != want {
			t.Errorf("Match(%q)=%v want %v", p, got, want)
		}
	}
	d := NewMatcher(nil, nil, true)
	if d.Match("web/app.min.js") || !d.Match("web/app.js") {
		t.Error("default excludes wrong")
	}
}
