package engine

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSOCKSAndroidAdapterPath(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "socks-through-dns-ok") }))
	defer target.Close()
	resolver := localFixture(t, 99, 2, strings.TrimPrefix(target.URL, "https://"))
	cfg := Config{UUID: "11111111-1111-1111-1111-111111111111", Domain: "tunnel.example.invalid", Resolver: resolver, QType: "SPF", SmuxVersion: 2, Password: strings.Repeat("a", 40)}
	tunnel, e := New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	if e = tunnel.VerifySession(); e != nil {
		tunnel.Close()
		t.Fatal("control handshake:", e)
	}
	port := make(chan int, 1)
	done := make(chan error, 1)
	go func() {
		done <- Serve(tunnel, cfg, func(event any) {
			m := event.(map[string]any)
			if m["event"] == "ready" {
				port <- m["port"].(int)
			}
		})
	}()
	t.Cleanup(func() {
		tunnel.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("SOCKS listener did not stop")
		}
	})
	var p int
	select {
	case p = <-port:
	case <-time.After(3 * time.Second):
		t.Fatal("no ready event")
	}
	authenticate := func(password string) net.Conn {
		t.Helper()
		c, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p), time.Second)
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(15 * time.Second))
		c.Write([]byte{5, 1, 2})
		var reply [2]byte
		if _, e = io.ReadFull(c, reply[:]); e != nil || reply != [2]byte{5, 2} {
			t.Fatal("method selection failed")
		}
		auth := append([]byte{1, 3, 'd', 'n', 's', byte(len(password))}, []byte(password)...)
		c.Write(auth)
		if _, e = io.ReadFull(c, reply[:]); e != nil {
			t.Fatal(e)
		}
		if password != cfg.Password {
			if reply[1] == 0 {
				t.Fatal("bad password accepted")
			}
			c.Close()
			return nil
		}
		if reply[1] != 0 {
			t.Fatal("correct auth rejected")
		}
		return c
	}
	authenticate(strings.Repeat("b", 40))

	// Cached IPv6 destinations are rejected immediately, allowing IPv4 fallback.
	ipv6 := authenticate(cfg.Password)
	ipv6.Write(append([]byte{5, 1, 0, 4}, append(make([]byte, 16), 1, 187)...))
	reject := make([]byte, 10)
	if _, e = io.ReadFull(ipv6, reject); e != nil || reject[1] != 8 {
		t.Fatal("IPv6 not rejected")
	}
	ipv6.Close()
	// HEV-style UDP DNS reaches the same compatibility filter as TCP DNS.
	control := authenticate(cfg.Password)
	control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	association := make([]byte, 10)
	if _, e = io.ReadFull(control, association); e != nil || association[1] != 0 {
		t.Fatal("UDP association")
	}
	udpPort := int(association[8])<<8 | int(association[9])
	u, e := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: udpPort})
	if e != nil {
		t.Fatal(e)
	}
	u.SetDeadline(time.Now().Add(3 * time.Second))
	query := dnsQuery(t, 28)
	u.Write(append([]byte{0, 0, 0, 1, 198, 18, 0, 2, 0, 53}, query...))
	buf := make([]byte, 2048)
	n, e := u.Read(buf)
	if e != nil || n < 22 || buf[13]&15 != 0 || buf[16] != 0 || buf[17] != 0 {
		t.Fatal("UDP DNS policy reply")
	}
	// General UDP is now VLESS command2, with one stream per destination.
	// Multiple datagrams must retain their boundaries, including an empty one.
	for _, port := range []int{9000, 9001} {
		for _, size := range []int{0, 1, 31, 1200, 4096} {
			payload := bytes.Repeat([]byte{byte(size % 251)}, size)
			header := []byte{0, 0, 0, 1, 192, 0, 2, 10, byte(port >> 8), byte(port)}
			u.SetDeadline(time.Now().Add(10 * time.Second))
			u.Write(append(header, payload...))
			answer := make([]byte, 8192)
			n, e := u.Read(answer)
			if e != nil || n != len(header)+len(payload) || !bytes.Equal(answer[:n], append(header, payload...)) {
				t.Fatalf("UDP packet boundary/echo port=%d size=%d err=%v", port, size, e)
			}
		}
	}
	u.Close()
	control.Close()
	conn := authenticate(cfg.Password)
	defer conn.Close()
	host := "example.invalid"
	request := append([]byte{5, 1, 0, 3, byte(len(host))}, []byte(host)...)
	request = append(request, 1, 187)
	conn.Write(request)
	reply := make([]byte, 10)
	if _, e = io.ReadFull(conn, reply); e != nil || reply[1] != 0 {
		t.Fatal("SOCKS CONNECT failed")
	}
	trust := target.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	trust.ServerName = "example.com"
	secure := tls.Client(conn, trust)
	if e = secure.Handshake(); e != nil {
		t.Fatal(e)
	}
	fmt.Fprint(secure, "GET / HTTP/1.1\r\nHost: example.invalid\r\nConnection: close\r\n\r\n")
	all, e := io.ReadAll(secure)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Contains(all, []byte("socks-through-dns-ok")) {
		t.Fatal("SOCKS payload mismatch")
	}
}
