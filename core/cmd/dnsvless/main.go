// Command dnsvless probes the experimental transport. Account configuration is
// read from standard input only; it must never appear in argv, logs or source.
package main

import (
	"context"
	"crypto/x509"
	"dnsvlesslite/engine"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

func main() { os.Exit(run()) }
func run() int {
	var cfg engine.Config
	dec := json.NewDecoder(io.LimitReader(os.Stdin, 16*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		fmt.Fprintln(os.Stderr, "Invalid private configuration on stdin")
		return 2
	}
	tun, err := engine.New(cfg)
	cfg.UUID = ""

	if err != nil {
		fmt.Fprintln(os.Stderr, "Core configuration rejected")
		return 2
	}
	defer tun.Close()
	if err := tun.VerifySession(); err != nil {
		json.NewEncoder(os.Stdout).Encode(map[string]any{"candidateOnly": true, "verifiedHTTPS": false, "failureClass": "DNSTT control handshake failed", "dns": tun.Stats()})
		return 1
	}

	if cfg.Listen == "socks" {
		var output sync.Mutex
		emit := func(event any) { output.Lock(); defer output.Unlock(); json.NewEncoder(os.Stdout).Encode(event) }
		if e := engine.Serve(tun, cfg, emit); e != nil {
			return 1
		}
		return 0
	}
	tr := &http.Transport{DisableKeepAlives: true, TLSHandshakeTimeout: 20 * time.Second, ResponseHeaderTimeout: 20 * time.Second, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, ps, e := net.SplitHostPort(addr)
		if e != nil {
			return nil, e
		}
		port, e := strconv.Atoi(ps)
		if e != nil {
			return nil, e
		}
		conn, e := tun.Open(host, port, 1)
		if e != nil {
			return nil, e
		}
		deadline := time.Now().Add(25 * time.Second)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		conn.SetDeadline(deadline)
		return conn, nil
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 30 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	// No direct-network fallback and no TLS certificate bypass.
	target := "https://example.com/"
	if os.Getenv("DNS_VLESS_PROBE_TARGET") == "google" {
		target = "https://www.google.com/generate_204"
	}
	res, err := client.Get(target)
	out := map[string]any{"candidateOnly": true, "dns": tun.Stats(), "verifiedHTTPS": false}
	if err != nil {
		out["result"] = "Tunnel HTTPS probe failed; server compatibility remains unconfirmed"
		reason := "other transport failure"
		var certErr x509.UnknownAuthorityError
		var hostErr x509.HostnameError
		var timeout net.Error
		switch {
		case errors.Is(err, io.ErrUnexpectedEOF):
			reason = "unexpected end of stream"
		case errors.Is(err, io.EOF):
			reason = "remote closed stream"
		case errors.As(err, &certErr):
			reason = "TLS certificate authority untrusted"
		case errors.As(err, &hostErr):
			reason = "TLS certificate hostname mismatch"
		case errors.As(err, &timeout) && timeout.Timeout():
			reason = "timeout"
		case strings.Contains(err.Error(), "unexpected VLESS response version"):
			reason = "VLESS response version mismatch"
		case strings.Contains(err.Error(), "invalid protocol"):
			reason = "multiplexer protocol mismatch"
		case strings.Contains(err.Error(), "closed pipe"):
			reason = "multiplexer closed"
		}
		out["failureClass"] = reason
		json.NewEncoder(os.Stdout).Encode(out)
		return 1
	}
	defer res.Body.Close()
	_, err = io.Copy(io.Discard, io.LimitReader(res.Body, 128*1024))
	if err != nil {
		out["result"] = "Incomplete HTTPS response"
		json.NewEncoder(os.Stdout).Encode(out)
		return 1
	}
	out["dns"] = tun.Stats()
	out["verifiedHTTPS"] = true
	out["httpStatus"] = res.StatusCode
	out["result"] = "Certificate-verified HTTPS reached through candidate tunnel; Android and other QTYPEs remain unvalidated"
	json.NewEncoder(os.Stdout).Encode(out)
	return 0
}
