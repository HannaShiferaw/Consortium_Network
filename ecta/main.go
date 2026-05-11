package main

import (
	"bytes"
	"ConsortiumNetwork/crypto"
	"encoding/json"
	"fmt"
	"net/http"
	"crypto/rsa"
	"github.com/gin-gonic/gin"
)

var privateKey *rsa.PrivateKey
var publicKey *rsa.PublicKey

var knownPublicKeys = map[string]string{}

func main() {
	r := gin.Default()

	// Generate keys
	priv, pub, _ := crypto.GenerateKeyPair()
	privateKey = priv
	publicKey = pub

	fmt.Println("ECTA Public Key:")
	fmt.Println(crypto.EncodePublicKey(pub))

	// TEMP: manually paste other nodes' public keys later
	knownPublicKeys["Exporter"] = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0IMdVDYzmKWVOq0NJ8N+
K0isQN3OuvbRRoOV6ghRdu/FikIjE28iNi4clobLYK852GfhhJc6C4ey7gz20ZoL
Y2hkEXRnL8tBZ5MropLZQY+RdWoToDNsIRUx7lC19wE958aCw3xIwEoWCHG75lOP
pjx44JAuKCysXqwDW8vGGKmdxTGOyoI7YTtdA2Siw/y+u6hbjC8cSK2SrRXoHsYm
fU2zo6IFwMbwt+ZoUTrqk9Jhb1PR6ocXYzppqEwg7H7ZE95Z/5aw04JJlnAx8FbK
KWDwTrZPRKp9gMvcth9xnUiBc25xbGHq4ec+HRnpKN65G9E6O+toc/qjKa+WWzpU
WwIDAQAB
-----END PUBLIC KEY-----`
	knownPublicKeys["CBE"] = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAumZXw4vo4RtQEdo8EZYN
Chd9X/PtQYqTjTyeBceo0LrzgLWkmuJnQuJZyAu36h+/w59NebBp9EqIx7mDLuFV
oV4SQw2CrWaBpr5UPSR3ZRqViL0vKAFIj+cYoN0J+8kb3ih1zxWXsS0EakZLyebv
ZYgyLRxOENkB7PTqrBikssLcjmb9mvIGrMlyI+Ok0tcFZUQz9LPSzDv9qFyU7jHq
WMNhYoTdbia2TbfZuOXUESLX2FTRla6F74tLbM6VY1ks5a1nc3MJGQJ9NSUSlgam
pz8M9aAYhvDaEtggzOgy5N1UKw0MCq8cizMWR0uXxh3LvMzxvKO/jhvY5ryuPDK8
9wIDAQAB
-----END PUBLIC KEY-----`

	r.POST("/receive", receiveMessage)
	r.POST("/send", sendMessage)

	r.Run(":8001")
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
		Sender:    "ECTA",
		Data:      req.Data,
		Signature: signature,
	}

	body, _ := json.Marshal(msg)

	http.Post(req.URL+"/receive", "application/json", bytes.NewBuffer(body))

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