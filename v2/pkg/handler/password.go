package handler

import (
	"crypto/sha256"
	"encoding/base64"

	"golang.org/x/crypto/bcrypt"
)

// bcryptSHA256PreHash applies the bcrypt_sha256 pre-hash step used by
// passlib's bcrypt_sha256 scheme (and PHC $bcrypt-sha256$ string format).
//
// Plain bcrypt silently truncates the supplied password to its first 72
// bytes. For UTF-8 input that can be as few as 18 four-byte code points,
// meaning two distinct long passphrases can share the same bcrypt hash and
// authenticate interchangeably (see glauth issue #297). Pre-hashing the
// password with SHA-256 and base64-encoding the digest produces a fixed
// 44-byte ASCII string, so the full password always participates in the
// bcrypt computation regardless of length.
func bcryptSHA256PreHash(password string) []byte {
	sum := sha256.Sum256([]byte(password))
	encoded := base64.StdEncoding.EncodeToString(sum[:])
	return []byte(encoded)
}

// compareBcryptSHA256 reports whether the supplied plaintext password matches
// a stored bcrypt hash that was produced over the bcrypt_sha256 pre-hash of
// the password. It returns nil on a match and a non-nil error otherwise.
func compareBcryptSHA256(hashedPassword []byte, password string) error {
	return bcrypt.CompareHashAndPassword(hashedPassword, bcryptSHA256PreHash(password))
}