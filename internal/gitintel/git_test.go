package gitintel

import "testing"

func TestValidateRef(t *testing.T) {
	for _, bad := range []string{"", "-x", "--upload-pack=touch", "a b", "a;b", "$(id)", "@{-1}", "a\nb", "main..HEAD", "a...b"} {
		if ValidateRef(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, ok := range []string{"HEAD", "main", "release/1.2", "v1.0.0", "HEAD~3", "origin/main", "a1b2c3d"} {
		if err := ValidateRef(ok); err != nil {
			t.Errorf("rejected %q", ok)
		}
	}
}
