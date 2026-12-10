package main

import (
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// The three organisations in the consortium. Their ports are the
// same ones the first version used, so nothing about the idea changed.
var nodeNames = []string{"Exporter", "ECTA", "CBE"}

var nodePorts = map[string]int{
	"Exporter": 8003,
	"ECTA":     8001,
	"CBE":      8002,
}

// Node is one organisation: its name, its port, and its key pair.
type Node struct {
	Name       string `json:"name"`
	Port       int    `json:"port"`
	PublicKey  string `json:"public_key"`
	PrivateKey *rsa.PrivateKey
	Public     *rsa.PublicKey
}

// Message is one signed message between two nodes.
type Message struct {
	ID        string `json:"id"`
	From      string `json:"from"`
	To        string `json:"to"`
	Data      string `json:"data"`
	Signature string `json:"signature"`
	Verified  bool   `json:"verified"`
	Status    string `json:"status"`
	Time      string `json:"time"`
}

// Network holds the nodes and every message they sent each other.
// Messages are saved to a file, so they are still there after a restart.
type Network struct {
	mu       sync.Mutex
	nodes    map[string]*Node
	messages []Message
	nextID   int
	dataDir  string
}

func dataFile(dir string) string { return filepath.Join(dir, "consortium.json") }

// NewNetwork loads the saved keys and messages if there are any,
// and makes fresh keys for any node that does not have them yet.
// Keys are saved under keys/, so a node's public key stays the same
// from one run to the next. That was the big bug in the first version:
// it made a new key every time it started, while the other nodes still
// held the old public key, so no signature could ever check out.
func NewNetwork(dataDir string) (*Network, error) {
	n := &Network{nodes: map[string]*Node{}, dataDir: dataDir}
	if err := os.MkdirAll(filepath.Join(dataDir, "keys"), 0o755); err != nil {
		return nil, err
	}
	for _, name := range nodeNames {
		node, err := loadOrMakeNode(dataDir, name)
		if err != nil {
			return nil, fmt.Errorf("node %s: %w", name, err)
		}
		n.nodes[name] = node
	}
	if err := n.loadMessages(); err != nil {
		return nil, err
	}
	return n, nil
}

func loadOrMakeNode(dataDir, name string) (*Node, error) {
	privPath := filepath.Join(dataDir, "keys", strings.ToLower(name)+".pem")
	pubPath := filepath.Join(dataDir, "keys", strings.ToLower(name)+".pub.pem")
	privBytes, err := os.ReadFile(privPath)
	if err == nil {
		priv, err := DecodePrivateKey(string(privBytes))
		if err == nil {
			pubBytes, err := os.ReadFile(pubPath)
			if err == nil {
				pub, err := DecodePublicKey(string(pubBytes))
				if err == nil {
					pemStr, _ := EncodePublicKey(pub)
					return &Node{Name: name, Port: nodePorts[name], PublicKey: pemStr, PrivateKey: priv, Public: pub}, nil
				}
			}
		}
	}
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(privPath, []byte(EncodePrivateKey(priv)), 0o600); err != nil {
		return nil, err
	}
	pemStr, err := EncodePublicKey(pub)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(pubPath, []byte(pemStr), 0o644); err != nil {
		return nil, err
	}
	return &Node{Name: name, Port: nodePorts[name], PublicKey: pemStr, PrivateKey: priv, Public: pub}, nil
}

// Nodes returns the nodes in a fixed order: Exporter, ECTA, CBE.
func (n *Network) Nodes() []*Node {
	out := make([]*Node, 0, len(nodeNames))
	for _, name := range nodeNames {
		out = append(out, n.nodes[name])
	}
	return out
}

func (n *Network) node(name string) (*Node, bool) {
	node, ok := n.nodes[name]
	return node, ok
}

// Send signs a message with the sender's key, delivers it to the
// receiver, and the receiver checks the signature before accepting it.
// A bad signature is recorded too, marked invalid, so you can see it.
func (n *Network) Send(from, to, data string) (Message, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if strings.TrimSpace(data) == "" {
		return Message{}, errors.New("message is empty")
	}
	sender, ok := n.nodes[from]
	if !ok {
		return Message{}, fmt.Errorf("unknown sender: %s", from)
	}
	if _, ok := n.nodes[to]; !ok {
		return Message{}, fmt.Errorf("unknown receiver: %s", to)
	}
	if from == to {
		return Message{}, errors.New("a node cannot send a message to itself")
	}
	sig, err := Sign(data, sender.PrivateKey)
	if err != nil {
		return Message{}, err
	}
	msg := Message{
		ID:        fmt.Sprintf("MSG-%03d", n.nextID+1),
		From:      from,
		To:        to,
		Data:      data,
		Signature: sig,
		Time:      time.Now().Format(time.RFC3339),
	}
	msg.Verified = n.verifyLocked(msg) == nil
	if msg.Verified {
		msg.Status = "verified"
	} else {
		msg.Status = "invalid signature"
	}
	n.nextID++
	n.messages = append(n.messages, msg)
	if err := n.saveLocked(); err != nil {
		return Message{}, err
	}
	return msg, nil
}

// Receive checks a message that arrived from outside, for example
// from another node over HTTP, and records it.
func (n *Network) Receive(msg Message) (Message, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if strings.TrimSpace(msg.Data) == "" || strings.TrimSpace(msg.Signature) == "" {
		return Message{}, errors.New("message and signature are required")
	}
	if _, ok := n.nodes[msg.From]; !ok {
		return Message{}, fmt.Errorf("unknown sender: %s", msg.From)
	}
	if _, ok := n.nodes[msg.To]; !ok {
		return Message{}, fmt.Errorf("unknown receiver: %s", msg.To)
	}
	if msg.ID == "" {
		msg.ID = fmt.Sprintf("MSG-%03d", n.nextID+1)
	}
	msg.Time = time.Now().Format(time.RFC3339)
	msg.Verified = n.verifyLocked(msg) == nil
	if msg.Verified {
		msg.Status = "verified"
	} else {
		msg.Status = "invalid signature"
	}
	n.nextID++
	n.messages = append(n.messages, msg)
	if err := n.saveLocked(); err != nil {
		return Message{}, err
	}
	return msg, nil
}

// Verify checks one message's signature against the sender's key.
func (n *Network) Verify(msg Message) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.verifyLocked(msg)
}

func (n *Network) verifyLocked(msg Message) error {
	sender, ok := n.nodes[msg.From]
	if !ok {
		return fmt.Errorf("unknown sender: %s", msg.From)
	}
	return Verify(msg.Data, msg.Signature, sender.Public)
}

// Messages returns all messages, newest last, optionally filtered.
func (n *Network) Messages(from, to string) []Message {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := []Message{}
	for _, m := range n.messages {
		if from != "" && m.From != from {
			continue
		}
		if to != "" && m.To != to {
			continue
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (n *Network) MessageByID(id string) (Message, bool) {
	for _, m := range n.Messages("", "") {
		if m.ID == id {
			return m, true
		}
	}
	return Message{}, false
}

// Demo runs the real flow once: exporter asks ECTA, ECTA approves
// and forwards to CBE. Each step is signed and checked.
func (n *Network) Demo() []Message {
	steps := []struct{ from, to, data string }{
		{"Exporter", "ECTA", "Coffee export application: 500 kg, Amina Farms to Dubai"},
		{"ECTA", "CBE", "ECTA approval: export application MSG-001 approved, forward to CBE"},
		{"CBE", "Exporter", "CBE confirmed: payment route open for export application MSG-001"},
	}
	out := []Message{}
	for _, s := range steps {
		msg, err := n.Send(s.from, s.to, s.data)
		if err != nil {
			continue
		}
		out = append(out, msg)
	}
	return out
}

// saveLocked writes the messages to disk. It writes to a temporary
// file first, then renames it, so a crash cannot leave a half file.
func (n *Network) saveLocked() error {
	data, err := json.MarshalIndent(n.messages, "", "  ")
	if err != nil {
		return err
	}
	tmp := dataFile(n.dataDir) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, dataFile(n.dataDir))
}

func (n *Network) loadMessages() error {
	data, err := os.ReadFile(dataFile(n.dataDir))
	if err != nil {
		if os.IsNotExist(err) {
			n.messages = []Message{}
			return nil
		}
		return err
	}
	if len(data) == 0 {
		n.messages = []Message{}
		return nil
	}
	if err := json.Unmarshal(data, &n.messages); err != nil {
		return err
	}
	n.nextID = len(n.messages)
	return nil
}
