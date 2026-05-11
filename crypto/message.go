package crypto

type Message struct {
	Sender    string `json:"sender"`
	Data      string `json:"data"`
	Signature string `json:"signature"`
}