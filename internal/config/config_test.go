package config

import (
	"crypto/sha256"
	"strings"
	"testing"
)

func TestParseServiceClients(t *testing.T) {
	secret := strings.Repeat("a", 32)

	got, err := ParseServiceClients(" coreapi=" + secret + " , chat-api=" + strings.Repeat("b", 40))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d clients, want 2", len(got))
	}
	want := sha256.Sum256([]byte(secret))
	if string(got["coreapi"]) != string(want[:]) {
		t.Fatal("stored value is not the SHA-256 of the secret")
	}

	if got, err := ParseServiceClients(""); err != nil || len(got) != 0 {
		t.Fatalf("empty input: got %v, %v", got, err)
	}

	for name, in := range map[string]string{
		"short secret":   "coreapi=tooshort",
		"missing equals": "coreapi",
		"bad name":       "Core API=" + secret,
		"duplicate":      "a=" + secret + ",a=" + secret,
	} {
		if _, err := ParseServiceClients(in); err == nil {
			t.Errorf("%s: want error, got nil", name)
		}
	}
}
