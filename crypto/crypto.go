package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
)

// Generate RSA Key Pair
func GenerateKeyPair() (*rsa.PrivateKey, *rsa.PublicKey, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	return priv, &priv.PublicKey, nil
}

// Sign data
func Sign(data string, privateKey *rsa.PrivateKey) (string, error) {
	hash := sha256.Sum256([]byte(data))

	signature, err := rsa.SignPKCS1v15(rand.Reader, privateKey, 0, hash[:])
	if err != nil {
		return "", err
	}

	return base64.StdEncoding.EncodeToString(signature), nil
}

// Verify signature
func Verify(data string, signature string, publicKey *rsa.PublicKey) error {
	hash := sha256.Sum256([]byte(data))

	sigBytes, _ := base64.StdEncoding.DecodeString(signature)

	return rsa.VerifyPKCS1v15(publicKey, 0, hash[:], sigBytes)
}

// Encode public key (for sharing)
func EncodePublicKey(pub *rsa.PublicKey) string {
	bytes, _ := x509.MarshalPKIXPublicKey(pub)

	block := &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: bytes,
	}

	return string(pem.EncodeToMemory(block))
}

// Decode public key
func DecodePublicKey(pemStr string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))

	pubInterface, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}

	return pubInterface.(*rsa.PublicKey), nil
}