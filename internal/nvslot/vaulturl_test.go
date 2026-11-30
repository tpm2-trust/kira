package nvslot

import (
	"strings"
	"testing"
)

func TestCheckVaultURL(t *testing.T) {
	for _, u := range []string{"https://vault:8443", "https://vault.example.org", "https://[fd00::1]:8443/", "https://v"} {
		if _, err := CheckVaultURL(u); err != nil {
			t.Errorf("%q refused: %v", u, err)
		}
	}
	for _, u := range []string{"", "http://vault:8443", "https://", "https://vault/path", "https://u:p@vault",
		"https://vault?q=1", "https://vault#f", "https://x\x1b[2J", "https://vault\n", "https://va ult", "vault:8443"} {
		if _, err := CheckVaultURL(u); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
}

// A record with a URL or label that is not what kira writes is neither
// written nor read: nothing in it reaches a terminal raw.
func TestVaultTextChecked(t *testing.T) {
	good := VaultAttestation{URL: "https://vault:8443", Pin: "sha256:" + strings.Repeat("ab", 32), Label: "luks"}
	if err := good.checkText(); err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"lu\x1b[2Jks", "luks\n", "lu\x00ks", "\xff"} {
		v := good
		v.Label = label
		if _, err := v.marshal(); err == nil {
			t.Errorf("label %q written", label)
		}
	}
	v := good
	v.URL = "https://x\x1b[2J\x1b[H"
	if _, err := v.marshal(); err == nil {
		t.Error("a URL with escape sequences written")
	}
	// Planted: a written record whose URL is replaced by bytes of the same length.
	raw, err := good.marshal()
	if err != nil {
		t.Fatal(err)
	}
	planted := strings.Replace(string(raw), good.URL, "https://x\x1b[2J\x1b[Hab", 1)
	if len(planted) != len(raw) || planted == string(raw) {
		t.Fatal("the test's planted record")
	}
	var back VaultAttestation
	if err := back.unmarshal(raw); err != nil {
		t.Fatalf("the written record: %v", err)
	}
	if err := back.unmarshal([]byte(planted)); err == nil {
		t.Fatalf("a planted URL read: %q", back.URL)
	}
}
