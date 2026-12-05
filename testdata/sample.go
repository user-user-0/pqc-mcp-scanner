package testdata

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
)

func legacyPrimitives() error {
	_, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}

	_, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}

	_, err = ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}

	_, err = ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}

	_ = md5.New()
	_ = sha1.New()

	_ = &tls.Config{
		MinVersion:       tls.VersionTLS11,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}

	// Already migrated hybrid group should not trigger classical-only warnings:
	_ = "X25519MLKEM768"
	return nil
}
