package main

import (
	"bytes"
	"ConsortiumNetwork/crypto"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
)

var privateKey *rsa.PrivateKey
var publicKey *rsa.PublicKey

var knownPublicKeys = map[string]string{
	"ECTA": `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxm0Ybf7Oms/Gu000uomw
QYGBlLShWuq9ZQT+YvEMe7uBZy1oE2sNEMPuH0Cb0/tIBa781KOFjNxp6QqIsw0O
aFfg9x1OsxFsj3faLCE+MUogfyJLm2HtC1r2dBmIhg3NQc2WqfW2usxngTEDIMuG
YWCP2ehyRSpChoCS/XMWUswMZpJaJkD8p52ipIcOEKzUFbfIorZlRi8/SGs8g64Y
AJqJvUq1XKr0PLsqENjzsfyYBSSUkV0WZm2TMhvOdqiZij6TtV1nXolLSAYlQ9rr
I+ki6AVGIuG1cXbKH+PDaIIZQcDQzqrpcpK0IhoMlEo613xo+8WCq+E27SSzs7M3
twIDAQAB
-----END PUBLIC KEY-----`,

	"Exporter": `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu6NJ8HOIHGvp/wOMNxJu
N129jtiAXV3lCyo6mTFxeS52cl0+E7e4kKXKvYft81OwAI2LsL337lH8aICDKshH
0BmfcSVIlQzeQhSiaDxhWp1X4cP5EwfUAwCawUMtf5ns3NvuWWZINtJ/22y051S9
IGybxs6kl5WQM2dtIhAEj/5DlxHQZoZnQ6gpMeOWWI0Xqa14aszeGlJ6YXrDGTrq
ooSb+34yDS0EWSMzRFryxIAVLIwIYEziGqppcIcE3QIb/6hMZ2pCoxtulazap6Dq
iSI9YA7KZSUghD37ZyGhhh1jzPaQTvHPn4txVMMxXh4jtB6NpYcOvYrN8yXr2pNP
LQIDAQAB
-----END PUBLIC KEY-----
`,
}

func main() {
	r := gin.Default()

	// Generate keys
	priv, pub, _ := crypto.GenerateKeyPair()
	privateKey = priv
	publicKey = pub

	fmt.Println("CBE Public Key:")
	fmt.Println(crypto.EncodePublicKey(pub))

	r.POST("/receive", receiveMessage)
	r.POST("/send", sendMessage)

	//  FIXED PORT
	r.Run(":8002")
}

func sendMessage(c *gin.Context) {
	var req struct {
		To   string `json:"to"`
		URL  string `json:"url"`
		Data string `json:"data"`
	}

	c.BindJSON(&req)

	signature, _ := crypto.Sign(req.Data, privateKey)

	msg := crypto.Message{
		Sender:    "CBE",
		Data:      req.Data,
		Signature: signature,
	}

	body, _ := json.Marshal(msg)

	resp, err := http.Post(req.URL+"/receive", "application/json", bytes.NewBuffer(body))
	if err != nil {
		c.JSON(500, gin.H{"error": "failed to send"})
		return
	}
	defer resp.Body.Close()

	c.JSON(200, gin.H{
		"status":          "forwarded",
		"receiver_status": resp.Status,
	})
}

func receiveMessage(c *gin.Context) {
	var msg crypto.Message
	c.BindJSON(&msg)

	fmt.Println("----- INCOMING MESSAGE -----")
	fmt.Println("Sender:", msg.Sender)
	fmt.Println("Data:", msg.Data)

	pubKeyStr, ok := knownPublicKeys[msg.Sender]
	if !ok {
		fmt.Println(" Unknown sender:", msg.Sender)
		c.JSON(400, gin.H{"error": "unknown sender"})
		return
	}

	pubKey, err := crypto.DecodePublicKey(pubKeyStr)
	if err != nil {
		fmt.Println(" Failed to decode public key:", err)
		c.JSON(500, gin.H{"error": "decode failed"})
		return
	}

	err = crypto.Verify(msg.Data, msg.Signature, pubKey)
	if err != nil {
		fmt.Println(" Signature verification failed:", err)
		c.JSON(400, gin.H{"status": "invalid signature"})
		return
	}

	fmt.Println(" VERIFIED message from", msg.Sender)
	fmt.Println("Data:", msg.Data)

	c.JSON(200, gin.H{"status": "verified"})
}