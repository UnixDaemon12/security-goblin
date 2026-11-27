package notify

import "testing"

func TestValidateURLRefusesLoopback(t *testing.T) {
	for _, raw := range []string{
		"https://127.0.0.1/hook",
		"https://127.1.2.3:8443/hook",
		"https://[::1]/hook",
		"https://[::ffff:127.0.0.1]/hook",
		"https://localhost/hook",
		"https://localhost./hook",
		"https://api.localhost/hook",
		"http://127.0.0.1/hook",
	} {
		if _, err := ValidateURL(raw, true); err == nil {
			t.Errorf("ValidateURL(%q) was accepted", raw)
		}
	}
	if _, err := ValidateURL("https://hooks.example.com/x", false); err != nil {
		t.Errorf("a public https URL was refused: %v", err)
	}
	if _, err := ValidateURL("http://10.0.0.5/x", true); err != nil {
		t.Errorf("a private http URL with the opt-in was refused: %v", err)
	}
}

func TestDialControlRefusesLoopback(t *testing.T) {
	for _, requirePrivate := range []bool{false, true} {
		ctl := dialControl(requirePrivate)
		for _, addr := range []string{"127.0.0.1:443", "127.9.9.9:80", "[::1]:443"} {
			if err := ctl("tcp", addr, nil); err == nil {
				t.Errorf("dialControl(%v) allowed %s", requirePrivate, addr)
			}
		}
		if err := ctl("tcp", "10.0.0.5:443", nil); err != nil {
			t.Errorf("dialControl(%v) refused a private address: %v", requirePrivate, err)
		}
	}
}

// allowLoopbackForTest lets a test in this package post to an httptest
// server on 127.0.0.1. Existing tests that do so need to call it.
func allowLoopbackForTest(t *testing.T) {
	t.Helper()
	allowLoopback = true
	t.Cleanup(func() { allowLoopback = false })
}
