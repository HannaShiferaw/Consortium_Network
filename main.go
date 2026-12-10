package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
)

//go:embed index.html
var indexHTML []byte

// This is the server part. One program runs all three nodes, each on
// its own port, the same ports the first version used:
// ECTA on 8001, CBE on 8002, Exporter on 8003.
//
// Run it with:
//   go run .            start all three nodes
//   go run . demo       run the exporter -> ECTA -> CBE flow once
//
// Then open http://localhost:8003 in a browser, or send messages with
// curl, for example:
//   curl -X POST localhost:8003/send -d '{"to":"ECTA","data":"hello"}'

type server struct {
	net *Network
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "bad JSON")
		return false
	}
	return true
}

// routes builds one node's pages. Every node answers the same calls,
// with its own name on each one.
func (s *server) routes(nodeName string) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"node": nodeName, "status": "ok"})
	})

	mux.HandleFunc("GET /nodes", func(w http.ResponseWriter, r *http.Request) {
		type nodeInfo struct {
			Name        string `json:"name"`
			Port        int    `json:"port"`
			Fingerprint string `json:"fingerprint"`
		}
		out := []nodeInfo{}
		for _, nd := range s.net.Nodes() {
			out = append(out, nodeInfo{Name: nd.Name, Port: nd.Port, Fingerprint: Fingerprint(nd.Public)})
		}
		writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
	})

	mux.HandleFunc("GET /public-key", func(w http.ResponseWriter, r *http.Request) {
		node, _ := s.net.node(nodeName)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(node.PublicKey))
	})

	// POST /send signs a message from this node and delivers it.
	mux.HandleFunc("POST /send", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			To   string `json:"to"`
			Data string `json:"data"`
		}
		if !decodeBody(w, r, &body) {
			return
		}
		msg, err := s.net.Send(nodeName, body.To, body.Data)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, msg)
	})

	// POST /receive takes a signed message from another node and
	// checks the signature before accepting it.
	mux.HandleFunc("POST /receive", func(w http.ResponseWriter, r *http.Request) {
		var msg Message
		if !decodeBody(w, r, &msg) {
			return
		}
		msg.To = nodeName
		got, err := s.net.Receive(msg)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if !got.Verified {
			writeJSON(w, http.StatusBadRequest, got)
			return
		}
		writeJSON(w, http.StatusOK, got)
	})

	// GET /messages lists the messages this node received.
	mux.HandleFunc("GET /messages", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"messages": s.net.Messages("", nodeName)})
	})

	// GET /messages/{id} shows one message.
	mux.HandleFunc("GET /messages/{id}", func(w http.ResponseWriter, r *http.Request) {
		msg, ok := s.net.MessageByID(r.PathValue("id"))
		if !ok {
			writeError(w, http.StatusNotFound, "no message "+r.PathValue("id"))
			return
		}
		writeJSON(w, http.StatusOK, msg)
	})

	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexHTML)
	})

	return mux
}

func serve(net *Network) {
	srv := &server{net: net}
	var wg sync.WaitGroup
	for _, node := range net.Nodes() {
		wg.Add(1)
		go func(name string, port int) {
			defer wg.Done()
			addr := fmt.Sprintf(":%d", port)
			log.Printf("%s node on http://localhost:%d", name, port)
			if err := http.ListenAndServe(addr, srv.routes(name)); err != nil {
				log.Printf("%s node stopped: %v", name, err)
			}
		}(node.Name, node.Port)
	}
	fmt.Println("Consortium network running. Open http://localhost:8003 to try it.")
	fmt.Println("Press Ctrl+C to stop.")
	wg.Wait()
}

func runDemo(net *Network) {
	fmt.Println("Consortium demo: exporter -> ECTA -> CBE")
	fmt.Println()
	for _, msg := range net.Demo() {
		fmt.Printf("%s: %s -> %s\n", msg.ID, msg.From, msg.To)
		fmt.Printf("  %s\n", msg.Data)
		fmt.Printf("  signature: %s\n", msg.Status)
		fmt.Println()
	}
	fmt.Println("All three messages verified. The full list is saved in consortium.json.")
}

func main() {
	dataDir := os.Getenv("DATA_DIR")
	if dataDir == "" {
		dataDir = "data"
	}
	net, err := NewNetwork(dataDir)
	if err != nil {
		log.Fatal("cannot start network: ", err)
	}
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = strings.ToLower(os.Args[1])
	}
	switch cmd {
	case "demo":
		runDemo(net)
	case "serve", "run":
		serve(net)
	default:
		fmt.Println("Use: go run . serve   (start the three nodes)")
		fmt.Println("     go run . demo    (run the exporter -> ECTA -> CBE flow once)")
		os.Exit(1)
	}
}
