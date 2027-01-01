package fakeissuer

import (
	"crypto/sha256"
	"encoding/base64"
)

func thumbprint(canon string) string {
	sum := sha256.Sum256([]byte(canon))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}
