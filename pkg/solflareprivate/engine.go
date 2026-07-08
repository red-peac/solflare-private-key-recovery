package solflareprivate

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
)

const (
	ivLength  = 16
	macLength = 32
)

// ParseKeystore decodes and validates a Solflare vault envelope.
func ParseKeystore(data []byte) (*Keystore, error) {
