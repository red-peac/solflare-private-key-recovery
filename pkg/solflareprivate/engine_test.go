package solflareprivate

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
)

func testDerive(password string, params KDFParams) ([]byte, error) {
	return DeriveKey(password, params)
}

