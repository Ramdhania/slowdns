package engine

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Serve exposes an authenticated loopback SOCKS endpoint to the Android TUN
// adapter. DNS uses the compatibility policy; general IPv4 UDP uses VLESS UDP.
func Serve(t *Tunnel, c Config, emit func(any)) error {
	if len(c.Password) < 24 {
		return errors.New("local authentication required")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	go func() { <-t.closed; listener.Close() }()
	var tcp, dnsOK, fail, drop, tx, rx, filtered, ipv6Rejected atomic.Int64
	var udpStats udpCounters
	udpSlots := make(chan struct{}, 256)
	var mu sync.Mutex
	clients := map[net.Conn]bool{}
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		for c := range clients {
			c.Close()
		}
	}()
	slots := make(chan struct{}, 256)
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-t.closed:
				return
			case <-ticker.C:
			}
			s := t.Stats()
			udpStats.stats(s)
			s["dnsFiltered"] = filtered.Load()
			s["ipv6Rejected"] = ipv6Rejected.Load()
			s["tcp"] = tcp.Load()
			s["dnsOK"] = dnsOK.Load()
			s["fail"] = fail.Load()
			s["udpDrop"] = drop.Load()
			s["tx"] = tx.Load()
			s["rx"] = rx.Load()
			emit(map[string]any{"event": "stats", "stats": s})
		}
	}()
	emit(map[string]any{"event": "ready", "port": listener.Addr().(*net.TCPAddr).Port})
	go func() {
		tr := &http.Transport{DisableKeepAlives: true, TLSHandshakeTimeout: 18 * time.Second, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, ps, e := net.SplitHostPort(addr)
			if e != nil {
				return nil, e
			}
			port, _ := strconv.Atoi(ps)
			conn, e := t.Open(host, port, 1)
			if e == nil {
				conn.SetDeadline(time.Now().Add(20 * time.Second))
			}
			return conn, e
		}}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 22 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		response, e := client.Get("https://www.google.com/generate_204")
		ok := false
		if e == nil {
			ok = response.StatusCode == 204
			response.Body.Close()
		}
		emit(map[string]any{"event": "probe", "verifiedHTTPS": ok})
	}()
	for {
		local, e := listener.Accept()
		if e != nil {
			return e
		}
		select {
		case slots <- struct{}{}:
		default:
			local.Close()
			continue
		}
		mu.Lock()
		clients[local] = true
		mu.Unlock()
		go func() {
			defer func() { <-slots; local.Close(); mu.Lock(); delete(clients, local); mu.Unlock() }()
			local.SetDeadline(time.Now().Add(20 * time.Second))
			err := func() error {
				var h [2]byte
				if _, e := io.ReadFull(local, h[:]); e != nil || h[0] != 5 {
					return io.ErrUnexpectedEOF
				}
				methods := make([]byte, int(h[1]))
				if _, e := io.ReadFull(local, methods); e != nil {
					return e
				}
				auth := false
				for _, m := range methods {
					if m == 2 {
						auth = true
					}
				}
				if !auth {
					local.Write([]byte{5, 255})
					return errors.New("auth required")
				}
				local.Write([]byte{5, 2})
				if _, e := io.ReadFull(local, h[:]); e != nil || h[0] != 1 {
					return io.ErrUnexpectedEOF
				}
				user := make([]byte, int(h[1]))
				if _, e := io.ReadFull(local, user); e != nil {
					return e
				}
				if _, e := io.ReadFull(local, h[:1]); e != nil {
					return e
				}
				password := make([]byte, int(h[0]))
				if _, e := io.ReadFull(local, password); e != nil {
					return e
				}
				if subtle.ConstantTimeCompare(user, []byte("dns")) != 1 || subtle.ConstantTimeCompare(password, []byte(c.Password)) != 1 {
					local.Write([]byte{1, 1})
					return errors.New("auth failed")
				}
				local.Write([]byte{1, 0})
				var request [3]byte
				if _, e := io.ReadFull(local, request[:]); e != nil || request[0] != 5 || request[2] != 0 {
					return io.ErrUnexpectedEOF
				}
				host, port, _, e := readTarget(local)
				if e != nil {
					return e
				}
				if request[1] == 3 {
					return udpRelay(local, t, &dnsOK, &fail, &drop, &filtered, &ipv6Rejected, &udpStats, udpSlots)
				}
				if request[1] != 1 {
					local.Write([]byte{5, 7, 0, 1, 127, 0, 0, 1, 0, 0})
					return errors.New("unsupported command")
				}
				if ip := net.ParseIP(host); ip != nil && ip.To4() == nil && port != 53 {
					ipv6Rejected.Add(1)
					local.Write([]byte{5, 8, 0, 1, 127, 0, 0, 1, 0, 0})
					return nil
				}
				tcp.Add(1)
				if port == 53 {
					local.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
					local.SetDeadline(time.Now().Add(60 * time.Second))
					return tcpDNS(local, t, host, &dnsOK, &filtered)
				}
				remote, e := t.Open(host, port, 1)
				if e != nil {
					local.Write([]byte{5, 5, 0, 1, 127, 0, 0, 1, 0, 0})
					return e
				}
				defer remote.Close()
				local.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
				local.SetDeadline(time.Time{})
				remote.SetDeadline(time.Now().Add(5 * time.Minute))
				done := make(chan struct{})
				go func() {
					_, _ = io.Copy(countedWriter{remote, &tx}, local)
					if c, ok := remote.(interface{ CloseWrite() error }); ok {
						c.CloseWrite()
					} else {
						remote.Close()
					}
					close(done)
				}()
				_, e = io.Copy(countedWriter{local, &rx}, remote)
				local.Close()
				remote.Close()
				<-done
				return e
			}()
			if err != nil {
				fail.Add(1)
			}
		}()
	}
}
func readTarget(r io.Reader) (string, int, []byte, error) {
	var kind [1]byte
	if _, e := io.ReadFull(r, kind[:]); e != nil {
		return "", 0, nil, e
	}
	wire := []byte{kind[0]}
	n := 0
	switch kind[0] {
	case 1:
		n = 4
	case 4:
		n = 16
	case 3:
		if _, e := io.ReadFull(r, kind[:]); e != nil {
			return "", 0, nil, e
		}
		n = int(kind[0])
		wire = append(wire, byte(n))
	default:
		return "", 0, nil, errors.New("address type")
	}
	b := make([]byte, n+2)
	if _, e := io.ReadFull(r, b); e != nil {
		return "", 0, nil, e
	}
	wire = append(wire, b...)
	host := string(b[:n])
	if wire[0] != 3 {
		host = net.IP(b[:n]).String()
	}
	return host, int(binary.BigEndian.Uint16(b[n:])), wire, nil
}
func udpRelay(control net.Conn, t *Tunnel, ok, fail, drop, filtered, ipv6Rejected *atomic.Int64, stats *udpCounters, slots chan struct{}) error {
	relay, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		return e
	}
	association := &udpAssociation{tunnel: t, relay: relay, slots: slots, stats: stats, flows: make(map[string]*udpFlow)}
	defer association.close()
	p := relay.LocalAddr().(*net.UDPAddr).Port
	control.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(p >> 8), byte(p)})
	control.SetDeadline(time.Time{})
	go func() { io.Copy(io.Discard, control); relay.Close() }()
	limit := make(chan struct{}, 64)
	buf := make([]byte, 65535)
	var peer *net.UDPAddr
	for {
		n, addr, e := relay.ReadFromUDP(buf)
		if e != nil {
			return nil
		}
		if !addr.IP.IsLoopback() {
			continue
		}
		if peer == nil {
			peer = addr
		}
		if addr.Port != peer.Port {
			continue
		}
		packet := append([]byte(nil), buf[:n]...)
		if len(packet) < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
			drop.Add(1)
			continue
		}
		reader := &sliceReader{b: packet[3:]}
		host, port, wire, e := readTarget(reader)
		if e != nil || port < 1 || len(reader.b) > maxUDPDatagram {
			drop.Add(1)
			continue
		}
		if port != 53 {
			if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
				ipv6Rejected.Add(1)
				drop.Add(1)
				continue
			}
			if e := association.send(host, port, wire, reader.b, *addr); e != nil {
				stats.failures.Add(1)
				drop.Add(1)
			}
			continue
		}
		if len(reader.b) < 12 {
			drop.Add(1)
			continue
		}
		select {
		case limit <- struct{}{}:
		default:
			drop.Add(1)
			continue
		}
		dest := *addr
		go func() {
			defer func() { <-limit }()
			answer, e := t.resolveDNS(host, reader.b, filtered)
			if e != nil {
				fail.Add(1)
				return
			}

			out := append([]byte{0, 0, 0}, wire...)
			out = append(out, answer...)
			if _, e = relay.WriteToUDP(out, &dest); e == nil {
				ok.Add(1)
			} else {
				fail.Add(1)
			}
		}()
	}
}

type sliceReader struct{ b []byte }

func (s *sliceReader) Read(p []byte) (int, error) {
	if len(s.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.b)
	s.b = s.b[n:]
	return n, nil
}
