package handler

import (
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// TestBcryptSHA256PreHash_LongPasswordNoTruncation verifies the core property
// from issue #297: a password longer than 72 bytes cannot be hashed by plain
// bcrypt at all (modern golang.org/x/crypto returns an error, and older
// versions silently truncate to 72 bytes — both are data-loss bugs). The
// bcrypt_sha256 pre-hash reduces any password to a fixed 44-byte ASCII digest
// so the full password always participates.
func TestBcryptSHA256PreHash_LongPasswordNoTruncation(t *testing.T) {
	prefix := strings.Repeat("a", 72)
	pw1 := prefix + "TAIL-ONE"
	pw2 := prefix + "TAIL-TWO"

	// Plain bcrypt cannot handle >72-byte passwords: it errors (modern) or
	// truncates (legacy). Either way the full password is not represented.
	if _, err := bcrypt.GenerateFromPassword([]byte(pw1), bcrypt.MinCost); err == nil {
		t.Fatal("expected plain bcrypt to reject >72-byte password; test premise invalid")
	}

	// bcrypt_sha256 must accept them and keep them distinct: hash pw1, pw2 fails.
	shaHash, err := bcrypt.GenerateFromPassword(bcryptSHA256PreHash(pw1), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt_sha256 hash: %v", err)
	}
	if err := compareBcryptSHA256(shaHash, pw1); err != nil {
		t.Errorf("correct password rejected: %v", err)
	}
	if err := compareBcryptSHA256(shaHash, pw2); err == nil {
		t.Error("bcrypt_sha256 must reject a different password sharing the 72-byte prefix")
	}
}

// TestBcryptSHA256PreHash_RoundTrip covers ordinary passwords, including a
// non-ASCII (multi-byte UTF-8) password.
func TestBcryptSHA256PreHash_RoundTrip(t *testing.T) {
	for _, pw := range []string{"s3cret", "correct horse battery staple", "pässwörd-密码-🔐"} {
		hash, err := bcrypt.GenerateFromPassword(bcryptSHA256PreHash(pw), bcrypt.MinCost)
		if err != nil {
			t.Fatalf("hash %q: %v", pw, err)
		}
		if err := compareBcryptSHA256(hash, pw); err != nil {
			t.Errorf("round-trip failed for %q: %v", pw, err)
		}
		if err := compareBcryptSHA256(hash, pw+"x"); err == nil {
			t.Errorf("wrong password accepted for %q", pw)
		}
	}
}