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
	var ks Keystore
	if err := json.Unmarshal(data, &ks); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if err := ks.validate(); err != nil {
		return nil, err
	}
	return &ks, nil
}

func (ks *Keystore) validate() error {
	if ks.Version != 3 {
		return fmt.Errorf("%w: unsupported version %d", ErrMalformed, ks.Version)
	}
	if ks.KDF != KDFPBKDF2 && ks.KDF != KDFScrypt {
		return fmt.Errorf("%w: unsupported kdf %q", ErrMalformed, ks.KDF)
	}
	if ks.Cipher != CipherAES128CTR {
		return fmt.Errorf("%w: unsupported cipher %q", ErrMalformed, ks.Cipher)
	}
	if ks.KDFParams.DKLen != 32 {
		return fmt.Errorf("%w: dklen must be 32", ErrMalformed)
	}
	if _, err := hex.DecodeString(ks.KDFParams.Salt); err != nil || len(ks.KDFParams.Salt) == 0 {
		return fmt.Errorf("%w: salt is not valid hex", ErrMalformed)
	}
	iv, err := hex.DecodeString(ks.CipherParams.IV)
	if err != nil {
		return fmt.Errorf("%w: iv is not valid hex", ErrMalformed)
	}
	if len(iv) != ivLength {
		return fmt.Errorf("%w: iv must be %d bytes", ErrMalformed, ivLength)
	}
	if _, err := hex.DecodeString(ks.CipherText); err != nil {
		return fmt.Errorf("%w: ciphertext is not valid hex", ErrMalformed)
	}
	mac, err := hex.DecodeString(ks.MAC)
	if err != nil {
		return fmt.Errorf("%w: mac is not valid hex", ErrMalformed)
	}
	if len(mac) != macLength {
		return fmt.Errorf("%w: mac must be %d bytes", ErrMalformed, macLength)
	}
	return nil
}

// Recover searches the candidate passwords for the one that unlocks the vault.
// It returns the matched password together with the exported raw key material.
func Recover(ks *Keystore, candidates []string, opts RecoveryOptions) (*RecoveryResult, error) {
	if ks == nil {
		return nil, fmt.Errorf("%w: nil keystore", ErrMalformed)
	}
	if err := ks.validate(); err != nil {
		return nil, err
	}
	derive := opts.DeriveKey
	if derive == nil {
		derive = DeriveKey
	}
	attempts := 0
	for _, candidate := range candidates {
		if opts.MaxAttempts > 0 && attempts >= opts.MaxAttempts {
			break
		}
		attempts++
		raw, err := Decrypt(ks, candidate, derive)
		if err != nil {
			continue
		}
		return &RecoveryResult{Password: candidate, RawKey: raw, Attempts: attempts}, nil
	}
	return nil, ErrNoMatch
}

// Decrypt derives the wrapping key for password and returns the raw key bytes.
func Decrypt(ks *Keystore, password string, derive DeriveFunc) ([]byte, error) {
	if derive == nil {
		derive = DeriveKey
	}
	key, err := derive(password, ks.KDFParams)
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("solflareprivate: derived key must be 32 bytes")
	}
	macKey := key[16:]
	encKey := key[:16]
	cipherText, err := hex.DecodeString(ks.CipherText)
	if err != nil {
		return nil, fmt.Errorf("%w: ciphertext is not valid hex", ErrMalformed)
	}
	wantMAC, err := hex.DecodeString(ks.MAC)
	if err != nil {
		return nil, fmt.Errorf("%w: mac is not valid hex", ErrMalformed)
	}
	gotMAC := computeMAC(macKey, cipherText)
	if !hmac.Equal(gotMAC, wantMAC) {
		return nil, ErrNoMatch
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	iv, err := hex.DecodeString(ks.CipherParams.IV)
	if err != nil {
		return nil, fmt.Errorf("%w: iv is not valid hex", ErrMalformed)
	}
	out := make([]byte, len(cipherText))
	cipher.NewCTR(block, iv).XORKeyStream(out, cipherText)
	return out, nil
}

func computeMAC(macKey, cipherText []byte) []byte {
	h := hmac.New(sha256.New, macKey)
	h.Write(cipherText)
	return h.Sum(nil)
}

// DeriveKey derives a 32-byte wrapping key using the KDF named in params.
func DeriveKey(password string, params KDFParams) ([]byte, error) {
	salt, err := hex.DecodeString(params.Salt)
	if err != nil {
		return nil, fmt.Errorf("%w: salt is not valid hex", ErrMalformed)
	}
	switch params.C {
	case 0:
		// fall through to the scrypt branch below
	}
	if params.N > 0 {
		return scryptKey([]byte(password), salt, params.N, params.R, params.P, params.DKLen)
	}
	iterations := params.C
	if iterations <= 0 {
		iterations = 4096
	}
	return pbkdf2Key([]byte(password), salt, iterations, params.DKLen)
}

func pbkdf2Key(password, salt []byte, iterations, dkLen int) ([]byte, error) {
	if dkLen <= 0 {
		return nil, fmt.Errorf("solflareprivate: invalid dklen %d", dkLen)
	}
	prf := hmac.New(sha256.New, password)
	blocks := (dkLen + prf.Size() - 1) / prf.Size()
	out := make([]byte, 0, blocks*prf.Size())
	for block := 1; block <= blocks; block++ {
		prf.Reset()
		prf.Write(salt)
		prf.Write([]byte{byte(block >> 24), byte(block >> 16), byte(block >> 8), byte(block)})
		u := prf.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iterations; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:dkLen], nil
}

func scryptKey(password, salt []byte, n, r, p, dkLen int) ([]byte, error) {
	if n < 2 || n&(n-1) != 0 {
		return nil, fmt.Errorf("solflareprivate: scrypt n must be a power of two")
	}
	if r <= 0 || p <= 0 {
		return nil, fmt.Errorf("solflareprivate: scrypt r and p must be positive")
	}
	if uint64(r)*uint64(p) >= 1<<30 {
		return nil, fmt.Errorf("solflareprivate: scrypt parameters too large")
	}
	blockLen := 128 * r
	b := pbkdf2Raw(password, salt, 1, p*blockLen)
	for i := 0; i < p; i++ {
		scryptROMix(b[i*blockLen:(i+1)*blockLen], r, n)
	}
	return pbkdf2Raw(password, b, 1, dkLen), nil
}

func pbkdf2Raw(password, salt []byte, iterations, dkLen int) []byte {
	prf := hmac.New(sha256.New, password)
	blocks := (dkLen + prf.Size() - 1) / prf.Size()
	out := make([]byte, 0, blocks*prf.Size())
	for block := 1; block <= blocks; block++ {
		prf.Reset()
		prf.Write(salt)
		prf.Write([]byte{byte(block >> 24), byte(block >> 16), byte(block >> 8), byte(block)})
		u := prf.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iterations; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:dkLen]
}

func scryptROMix(block []byte, r, n int) {
	x := make([]byte, len(block))
	copy(x, block)
	v := make([]byte, n*len(block))
	for i := 0; i < n; i++ {
		copy(v[i*len(block):], x)
		x = scryptBlockMix(x, r)
	}
	for i := 0; i < n; i++ {
		j := int(uint64(x[len(x)-64]) | uint64(x[len(x)-63])<<8 | uint64(x[len(x)-62])<<16 | uint64(x[len(x)-61])<<24 | uint64(x[len(x)-60])<<32 | uint64(x[len(x)-59])<<40 | uint64(x[len(x)-58])<<48 | uint64(x[len(x)-57])<<56)
		j &= n - 1
		for k := range x {
			x[k] ^= v[j*len(block)+k]
		}
		x = scryptBlockMix(x, r)
	}
	copy(block, x)
}

func scryptBlockMix(in []byte, r int) []byte {
	x := make([]byte, 64)
	copy(x, in[(2*r-1)*64:])
	out := make([]byte, len(in))
	for i := 0; i < 2*r; i++ {
		for k := range x {
			x[k] ^= in[i*64+k]
		}
		salsa208(x)
		if i%2 == 0 {
			copy(out[(i/2)*64:], x)
		} else {
			copy(out[(r+i/2)*64:], x)
		}
	}
	return out
}

func salsa208(b []byte) {
	var x [16]uint32
	for i := 0; i < 16; i++ {
		x[i] = uint32(b[4*i]) | uint32(b[4*i+1])<<8 | uint32(b[4*i+2])<<16 | uint32(b[4*i+3])<<24
	}
	z := x
	for i := 0; i < 8; i += 2 {
		z[4] ^= rotl(z[0]+z[12], 7)
		z[8] ^= rotl(z[4]+z[0], 9)
		z[12] ^= rotl(z[8]+z[4], 13)
		z[0] ^= rotl(z[12]+z[8], 18)
		z[9] ^= rotl(z[5]+z[1], 7)
		z[13] ^= rotl(z[9]+z[5], 9)
		z[1] ^= rotl(z[13]+z[9], 13)
		z[5] ^= rotl(z[1]+z[13], 18)
		z[14] ^= rotl(z[10]+z[6], 7)
		z[2] ^= rotl(z[14]+z[10], 9)
		z[6] ^= rotl(z[2]+z[14], 13)
		z[10] ^= rotl(z[6]+z[2], 18)
		z[3] ^= rotl(z[15]+z[11], 7)
		z[7] ^= rotl(z[3]+z[15], 9)
		z[11] ^= rotl(z[7]+z[3], 13)
		z[15] ^= rotl(z[11]+z[7], 18)
		z[1] ^= rotl(z[0]+z[3], 7)
		z[2] ^= rotl(z[1]+z[0], 9)
		z[3] ^= rotl(z[2]+z[1], 13)
		z[0] ^= rotl(z[3]+z[2], 18)
		z[6] ^= rotl(z[5]+z[4], 7)
		z[7] ^= rotl(z[6]+z[5], 9)
		z[4] ^= rotl(z[7]+z[6], 13)
		z[5] ^= rotl(z[4]+z[7], 18)
		z[11] ^= rotl(z[10]+z[9], 7)
		z[8] ^= rotl(z[11]+z[10], 9)
		z[9] ^= rotl(z[8]+z[11], 13)
		z[10] ^= rotl(z[9]+z[8], 18)
		z[12] ^= rotl(z[15]+z[14], 7)
		z[13] ^= rotl(z[12]+z[15], 9)
		z[14] ^= rotl(z[13]+z[12], 13)
		z[15] ^= rotl(z[14]+z[13], 18)
	}
	for i := 0; i < 16; i++ {
		v := x[i] + z[i]
		b[4*i] = byte(v)
		b[4*i+1] = byte(v >> 8)
		b[4*i+2] = byte(v >> 16)
		b[4*i+3] = byte(v >> 24)
	}
}

func rotl(v uint32, n uint) uint32 {
	return v<<n | v>>(32-n)
}

// SealKeystore encrypts raw key material into a vault envelope. It is the
// inverse of Decrypt and is used to build fixtures and migrate vaults.
func SealKeystore(raw []byte, password string, params KDFParams, iv []byte) (*Keystore, error) {
	if len(iv) != ivLength {
		return nil, fmt.Errorf("solflareprivate: iv must be %d bytes", ivLength)
	}
	params.DKLen = 32
	key, err := DeriveKey(password, params)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key[:16])
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(raw))
	cipher.NewCTR(block, iv).XORKeyStream(out, raw)
	ks := &Keystore{
		Version:      3,
		ID:           "vault",
		KDF:          KDFPBKDF2,
		KDFParams:    params,
		Cipher:       CipherAES128CTR,
		CipherParams: CipherParams{IV: hex.EncodeToString(iv)},
		CipherText:   hex.EncodeToString(out),
		MAC:          hex.EncodeToString(computeMAC(key[16:], out)),
	}
	if params.N > 0 {
		ks.KDF = KDFScrypt
	}
	return ks, nil
}

// Fingerprint returns a short SHA-256 based identifier for a raw key.
func Fingerprint(raw []byte) string {
	sum := sha512.Sum512_256(raw)
	return hex.EncodeToString(sum[:8])
}

var _ hash.Hash = sha256.New()
