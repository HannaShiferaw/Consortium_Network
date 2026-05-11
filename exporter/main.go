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

var knownPublicKeys = map[string]string{}

//  NEW: node directory
var nodeURLs = map[string]string{
	"CBE":  "http://localhost:8002",
	"ECTA": "http://localhost:8001",
}

func main() {
	r := gin.Default()

	// Generate keys
	priv, pub, _ := crypto.GenerateKeyPair()
	privateKey = priv
	publicKey = pub

	fmt.Println("Exporter Public Key:")
	fmt.Println(crypto.EncodePublicKey(pub))

	// Known public keys
	knownPublicKeys["ECTA"] = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA5Bd/WxMRivQAgz65eiAQ
aF1NdDSVmb5u1yS01lfLm9tdIbtsIUs+075jo6Qr/jxNMvCgg3t8pfJK2t3uvfV2
i+N+rv069+HTc+e0miJXke00rIqZcd0c5LXbOzbQQYOil7TpVio4UPMY+yto7bMc
+zzrKSbvr+T3nBgTrH44rwAS8PaHI0Sr+yGI7yF7OwqYHJlXgoJM+3vI1MtjuAfe
/3rf+YnEzhOBY0qiLg0ZA+hRDr1pagb5oS3A30V8Vgo4AUDymi7m6kIvAZhnsv0g
cK7lSWLpxLMrdFpfP7EK2g/hfIogj7XdeQVmgwIQULrGvQpVGAU6vgMW1WLcZf3w
2wIDAQAB
-----END PUBLIC KEY-----`

	knownPublicKeys["CBE"] = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA15fbTWVQL/HrwwpGOZ2w
9p/0N5Y8lZDObOB5kLFA50CUbYQlQqkCMmyGvDs94AByS5z9i2lcFOWBM/oq8X7W
fFOkE8x15aRPdVxATHGg7fyvlptsslrG3SjSOGWYxMXDYTY4hqSm4BWnX6z834cO
VxZCwHm1JjlwfX2BtCGr2gDzpB92o+HFlBrdWjy3TIR3Z1dhZmSlqA07+h9Ifjx2
+8uCjFbicC/CDuYaJw6dI2gNE1o3XmAOqKm4tk9ueHV465JfyRRK2TXYfkNvtzy6
gJJcNPN1RyKcG+9I7bvnMGML4/gpSe6HY8ADs8UIs51momijt9yP3yN0NkOQTygq
9wIDAQAB
-----END PUBLIC KEY-----`

	r.POST("/receive", receiveMessage)
	r.POST("/send", sendMessage)

	r.Run(":8003")
}

func sendMessage(c *gin.Context) {
	var req struct {
		To   string `json:"to"`
		Data string `json:"data"`
	}

	c.BindJSON(&req)

	signature, _ := crypto.Sign(req.Data, privateKey)

	msg := crypto.Message{
		Sender:    "Exporter",
		Data:      req.Data,
		Signature: signature,
	}

	body, _ := json.Marshal(msg)

	//  NEW: use nodeURLs instead of manual URL
	targetURL, ok := nodeURLs[req.To]
	if !ok {
		c.JSON(400, gin.H{"error": "unknown target"})
		return
	}

	http.Post(targetURL+"/receive", "application/json", bytes.NewBuffer(body))

	c.JSON(200, gin.H{"status": "sent"})
}

func receiveMessage(c *gin.Context) {
	var msg crypto.Message
	c.BindJSON(&msg)

	pubKeyStr, ok := knownPublicKeys[msg.Sender]
	if !ok {
		c.JSON(400, gin.H{"error": "unknown sender"})
		return
	}

	pubKey, _ := crypto.DecodePublicKey(pubKeyStr)

	err := crypto.Verify(msg.Data, msg.Signature, pubKey)

	if err != nil {
		c.JSON(400, gin.H{"status": "invalid signature"})
		return
	}

	fmt.Println("Verified message from", msg.Sender)
	fmt.Println("Data:", msg.Data)

	c.JSON(200, gin.H{"status": "verified"})
}