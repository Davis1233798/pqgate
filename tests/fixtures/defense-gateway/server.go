package gateway

import (
	"crypto/md5"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/rand"
	"fmt"
)

func NewGatewayTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{
			tls.CurveP256,
			tls.X25519,
		},
	}
}

func GenerateIdentityKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
}

func Fingerprint(blob []byte) string {
	legacy := md5.Sum(blob)
	sum := sha256.Sum256(blob)
	return fmt.Sprintf("%x:%x", legacy, sum)
}
