package solflareprivate

import "errors"

// ErrNoMatch is returned when no candidate password decrypts the keystore.
var ErrNoMatch = errors.New("solflareprivate: no candidate password matched the keystore")

