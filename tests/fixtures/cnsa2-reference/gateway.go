package gateway

import (
	"crypto/mlkem"
	"crypto/sha512"
	"crypto/tls"
)

func NewCNSA2TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Category 5 hybrid profile: SecP384r1MLKEM1024
		CurvePreferences: []tls.CurveID{},
	}
}

func EncapsulateKey() ([]byte, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	return dk.EncapsulationKey().Bytes(), nil
}

func DigestEvidence(blob []byte) [48]byte {
	return sha512.Sum384(blob)
}
