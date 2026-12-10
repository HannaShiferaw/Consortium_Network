package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
)

// This file is the signing part. Each node has its own RSA key pair.
// A message is signed with the sender's private key, and anyone can
// check it with the sender's public key. If even one letter of the
// message changes, the check fails.

// GenerateKeyPair makes a new 2048-bit RSA key pair.
func GenerateKeyPair() (*rsa.PrivateKey, *rsa.PublicKey, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	return priv, &priv.PublicKey, nil
}

// Sign signs the message: hash it with SHA-256, then sign the hash.
func Sign(data string, priv *rsa.PrivateKey) (string, error) {
	hash := sha256.Sum256([]byte(data))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, hash[:])
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// Verify checks a signature against the message and a public key.
// It returns nil when the signature is good.
func Verify(data, signature string, pub *rsa.PublicKey) error {
	hash := sha256.Sum256([]byte(data))
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return err
	}
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, hash[:], sig)
}

// EncodePublicKey turns a public key into a PEM text block, so it can
// be saved in a file or sent to another node.
func EncodePublicKey(pub *rsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// DecodePublicKey turns a PEM text block back into a public key.
func DecodePublicKey(pemStr string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("not a PEM public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("not an RSA public key")
	}
	return pub, nil
}

// EncodePrivateKey turns a private key into a PEM text block.
// Private keys are secret: they are saved under keys/ and never pushed.
func EncodePrivateKey(priv *rsa.PrivateKey) string {
	der := x509.MarshalPKCS1PrivateKey(priv)
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}))
}

// DecodePrivateKey turns a PEM text block back into a private key.
func DecodePrivateKey(pemStr string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("not a PEM private key")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

// Fingerprint is a short, readable ID for a public key, so you can
// tell two keys apart without printing the whole key.
func Fingerprint(pub *rsa.PublicKey) string {
	pemStr, err := EncodePublicKey(pub)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256([]byte(pemStr))
	return fmt.Sprintf("%x", sum[:8])
}
