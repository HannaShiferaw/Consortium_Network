package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestNetwork(t *testing.T) *Network {
	t.Helper()
	dir := t.TempDir()
	net, err := NewNetwork(dir)
	if err != nil {
		t.Fatalf("NewNetwork: %v", err)
	}
	return net
}

func TestSignAndVerify(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	sig, err := Sign("coffee, 500 kg", priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := Verify("coffee, 500 kg", sig, pub); err != nil {
		t.Fatalf("Verify good message: %v", err)
	}
	if err := Verify("coffee, 501 kg", sig, pub); err == nil {
		t.Fatal("changed message verified, it must not")
	}
	if _, err := EncodePublicKey(pub); err != nil {
		t.Fatalf("EncodePublicKey: %v", err)
	}
	pemStr, _ := EncodePublicKey(pub)
	got, err := DecodePublicKey(pemStr)
	if err != nil {
		t.Fatalf("DecodePublicKey: %v", err)
	}
	if err := Verify("coffee, 500 kg", sig, got); err != nil {
		t.Fatalf("Verify with decoded key: %v", err)
	}
	if _, err := DecodePublicKey("not a key"); err == nil {
		t.Fatal("bad PEM decoded without error")
	}
	if Fingerprint(pub) == "" {
		t.Fatal("empty fingerprint")
	}
}

func TestKeysStayTheSameAcrossRestarts(t *testing.T) {
	dir := t.TempDir()
	first, err := NewNetwork(dir)
	if err != nil {
		t.Fatalf("NewNetwork: %v", err)
	}
	want := first.nodes["ECTA"].PublicKey
	second, err := NewNetwork(dir)
	if err != nil {
		t.Fatalf("NewNetwork again: %v", err)
	}
	if second.nodes["ECTA"].PublicKey != want {
		t.Fatal("ECTA public key changed after restart - signatures would break")
	}
	if _, err := os.Stat(filepath.Join(dir, "keys", "ecta.pem")); err != nil {
		t.Fatalf("private key file missing: %v", err)
	}
}

func TestDemoFlow(t *testing.T) {
	net := newTestNetwork(t)
	msgs := net.Demo()
	if len(msgs) != 3 {
		t.Fatalf("demo made %d messages, want 3", len(msgs))
	}
	want := [][2]string{{"Exporter", "ECTA"}, {"ECTA", "CBE"}, {"CBE", "Exporter"}}
	for i, w := range want {
		if msgs[i].From != w[0] || msgs[i].To != w[1] {
			t.Fatalf("step %d: got %s -> %s, want %s -> %s", i, msgs[i].From, msgs[i].To, w[0], w[1])
		}
		if !msgs[i].Verified || msgs[i].Status != "verified" {
			t.Fatalf("step %d not verified: %+v", i, msgs[i])
		}
		if err := net.Verify(msgs[i]); err != nil {
			t.Fatalf("step %d verify: %v", i, err)
		}
	}
}

func TestSendValidation(t *testing.T) {
	net := newTestNetwork(t)
	if _, err := net.Send("Exporter", "ECTA", ""); err == nil {
		t.Fatal("empty message accepted")
	}
	if _, err := net.Send("Exporter", "ECTA", "   "); err == nil {
		t.Fatal("blank message accepted")
	}
	if _, err := net.Send("Nobody", "ECTA", "hi"); err == nil {
		t.Fatal("unknown sender accepted")
	}
	if _, err := net.Send("Exporter", "Nobody", "hi"); err == nil {
		t.Fatal("unknown receiver accepted")
	}
	if _, err := net.Send("ECTA", "ECTA", "hi"); err == nil {
		t.Fatal("self message accepted")
	}
	msg, err := net.Send("Exporter", "ECTA", "application 42")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if msg.ID == "" || !msg.Verified {
		t.Fatalf("bad sent message: %+v", msg)
	}
}

func TestTamperedMessageIsRecordedInvalid(t *testing.T) {
	net := newTestNetwork(t)
	good, err := net.Send("Exporter", "ECTA", "original text")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	bad := good
	bad.Data = "changed text"
	bad.ID = ""
	got, err := net.Receive(bad)
	if err != nil {
		t.Fatalf("Receive: %v", err)
	}
	if got.Verified || got.Status != "invalid signature" {
		t.Fatalf("tampered message marked good: %+v", got)
	}
	if _, err := net.Receive(Message{From: "Exporter", To: "ECTA"}); err == nil {
		t.Fatal("message without data and signature accepted")
	}
}

func TestPersistenceAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	first, err := NewNetwork(dir)
	if err != nil {
		t.Fatalf("NewNetwork: %v", err)
	}
	if _, err := first.Send("Exporter", "ECTA", "saved message"); err != nil {
		t.Fatalf("Send: %v", err)
	}
	second, err := NewNetwork(dir)
	if err != nil {
		t.Fatalf("NewNetwork again: %v", err)
	}
	msgs := second.Messages("Exporter", "ECTA")
	if len(msgs) != 1 || msgs[0].Data != "saved message" || !msgs[0].Verified {
		t.Fatalf("messages after restart: %+v", msgs)
	}
}

func TestHTTPAPI(t *testing.T) {
	net := newTestNetwork(t)
	srv := &server{net: net}

	// Health on the ECTA node.
	req := httptest.NewRequest("GET", "/health", nil)
	rec := httptest.NewRecorder()
	srv.routes("ECTA").ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("health: %d", rec.Code)
	}

	// Send from the exporter node, over HTTP.
	body, _ := json.Marshal(map[string]string{"to": "ECTA", "data": "hello from exporter"})
	req = httptest.NewRequest("POST", "/send", bytes.NewReader(body))
	rec = httptest.NewRecorder()
	srv.routes("Exporter").ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("send: %d %s", rec.Code, rec.Body.String())
	}
	var sent Message
	if err := json.Unmarshal(rec.Body.Bytes(), &sent); err != nil {
		t.Fatalf("send body: %v", err)
	}
	if !sent.Verified {
		t.Fatalf("sent message not verified: %+v", sent)
	}

	// Bad send: empty data.
	body, _ = json.Marshal(map[string]string{"to": "ECTA", "data": ""})
	req = httptest.NewRequest("POST", "/send", bytes.NewReader(body))
	rec = httptest.NewRecorder()
	srv.routes("Exporter").ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty send: %d, want 400", rec.Code)
	}

	// Unknown receiver.
	body, _ = json.Marshal(map[string]string{"to": "Mars", "data": "hi"})
	req = httptest.NewRequest("POST", "/send", bytes.NewReader(body))
	rec = httptest.NewRecorder()
	srv.routes("Exporter").ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown receiver: %d, want 400", rec.Code)
	}

	// The ECTA node lists what it received.
	req = httptest.NewRequest("GET", "/messages", nil)
	rec = httptest.NewRecorder()
	srv.routes("ECTA").ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), sent.ID) {
		t.Fatalf("messages: %d %s", rec.Code, rec.Body.String())
	}

	// One message by id, and a missing one is a 404.
	req = httptest.NewRequest("GET", "/messages/"+sent.ID, nil)
	rec = httptest.NewRecorder()
	srv.routes("ECTA").ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("get message: %d", rec.Code)
	}
	req = httptest.NewRequest("GET", "/messages/MSG-999", nil)
	rec = httptest.NewRecorder()
	srv.routes("ECTA").ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing message: %d, want 404", rec.Code)
	}

	// Nodes list and public key.
	req = httptest.NewRequest("GET", "/nodes", nil)
	rec = httptest.NewRecorder()
	srv.routes("CBE").ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "CBE") {
		t.Fatalf("nodes: %d %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest("GET", "/public-key", nil)
	rec = httptest.NewRecorder()
	srv.routes("CBE").ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "BEGIN PUBLIC KEY") {
		t.Fatalf("public-key: %d %s", rec.Code, rec.Body.String())
	}

	// The front page loads.
	req = httptest.NewRequest("GET", "/", nil)
	rec = httptest.NewRecorder()
	srv.routes("CBE").ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Consortium Network") {
		t.Fatalf("front page: %d", rec.Code)
	}
}
