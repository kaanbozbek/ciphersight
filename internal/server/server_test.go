package server

import "testing"

func TestCheckBind(t *testing.T) {
	cases := []struct {
		addr, token string
		insecure    bool
		ok          bool
	}{
		{"127.0.0.1:8080", "", false, true},
		{"localhost:8080", "", false, true},
		{"[::1]:8080", "", false, true},
		{"0.0.0.0:8080", "", false, false},
		{":8080", "", false, false},
		{"192.168.1.10:8080", "", false, false},
		{"0.0.0.0:8080", "tok", false, true},
		{"0.0.0.0:8080", "", true, true},
	}
	for _, c := range cases {
		err := CheckBind(c.addr, c.token, c.insecure)
		if (err == nil) != c.ok {
			t.Errorf("CheckBind(%q, token=%v, insecure=%v) err=%v", c.addr, c.token != "", c.insecure, err)
		}
	}
}
