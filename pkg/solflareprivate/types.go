package solflareprivate

import "errors"

// ErrNoMatch is returned when no candidate password decrypts the keystore.
var ErrNoMatch = errors.New("solflareprivate: no candidate password matched the keystore")

// ErrMalformed is returned when the keystore envelope cannot be parsed.
var ErrMalformed = errors.New("solflareprivate: malformed keystore envelope")

// KDF identifies the key derivation function used by a keystore envelope.
const (
	KDFPBKDF2 = "pbkdf2"
	KDFScrypt = "scrypt"
)

// Cipher identifies the symmetric cipher used to wrap the vault payload.
const (
	CipherAES128CTR = "aes-128-ctr"
)

