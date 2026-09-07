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

// Keystore is the decoded Solflare vault envelope. The encrypted payload holds
// the raw key material and is only recoverable with the correct password.
//
// Field names mirror the JSON layout of the exported vault file so that a
// document can be decoded directly with encoding/json.
type Keystore struct {
	Version      int          `json:"version"`
	ID           string       `json:"id"`
	KDF          string       `json:"kdf"`
	KDFParams    KDFParams    `json:"kdfparams"`
	Cipher       string       `json:"cipher"`
	CipherParams CipherParams `json:"cipherparams"`
	CipherText   string       `json:"ciphertext"`
	MAC          string       `json:"mac"`
}

// KDFParams carries the derivation cost parameters for PBKDF2 or scrypt.
type KDFParams struct {
	DKLen int    `json:"dklen"`
	N     int    `json:"n,omitempty"`
	R     int    `json:"r,omitempty"`
	P     int    `json:"p,omitempty"`
	C     int    `json:"c,omitempty"`
	Salt  string `json:"salt"`
}

// CipherParams carries the initialization vector for the payload cipher.
type CipherParams struct {
	IV string `json:"iv"`
}

// RecoveryResult describes a successful password recovery.
type RecoveryResult struct {
	Password string
	RawKey   []byte
	Attempts int
}

// RecoveryOptions tunes the dictionary search performed by Recover.
type RecoveryOptions struct {
	// MaxAttempts caps the number of candidate passwords tried. Zero means
	// unlimited.
	MaxAttempts int
	// DeriveKey is an optional override used by tests to keep derivation cheap.
	DeriveKey DeriveFunc
}

// DeriveFunc derives a key of the requested length from a password and salt
// using the supplied KDF parameters.
type DeriveFunc func(password string, params KDFParams) ([]byte, error)
