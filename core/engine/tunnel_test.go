package engine

import (
	"bytes"
	"crypto/tls"
	"dnsvlesslite/dns"
	"dnsvlesslite/turbotunnel"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// This independent local fixture tests the candidate design, NOT the reference
// application or the real server. All addresses and account IDs are dummy.
func localFixture(t *testing.T, qtype uint16, version int, target string) string {
	t.Helper()
	zone, _ := dns.ParseName("tunnel.example.invalid")
	udp, e := net.ListenPacket("udp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	packets := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, time.Minute)
	listener, e := kcp.ServeConn(nil, 0, 0, packets)
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	done := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			n, addr, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			query, err := dns.MessageFromWireFormat(buf[:n])
			if err != nil || len(query.Question) != 1 {
				continue
			}
			q := query.Question[0]
			if q.Type != qtype {
				continue
			}
			prefix, ok := q.Name.TrimSuffix(zone)
			if !ok {
				continue
			}
			payload, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(string(bytes.Join(prefix, nil))))
			if err != nil || len(payload) < 8 {
				continue
			}
			var client turbotunnel.ClientID
			copy(client[:], payload[:8])
			p := payload[8:]
			for len(p) > 0 {
				n := int(p[0])
				p = p[1:]
				if n >= 224 {
					n -= 224
					if n > len(p) {
						break
					}
					p = p[n:]
					continue
				}
				if n > len(p) {
					break
				}
				packets.QueueIncoming(p[:n], client)
				p = p[n:]
			}
			var downstream []byte
			select {
			case p := <-packets.OutgoingQueue(client):
				downstream = append([]byte{byte(len(p) >> 8), byte(len(p))}, p...)
			case <-time.After(5 * time.Millisecond):
			case <-done:
				return
			}
			data := downstream
			if qtype == 48 {
				data = append([]byte{1, 0, 3, 253}, data...)
			}
			if qtype == 256 {
				encoded := []byte(strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(data)))
				data = append([]byte{0, 10, 0, 1}, dns.EncodeRDataTXT(encoded)...)
			}
			if qtype == 257 {
				encoded := []byte(strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(data)))
				data = append([]byte{0, 5, 'i', 's', 's', 'u', 'e'}, encoded...)
			}
			if qtype == 16 || qtype == 99 {
				data = dns.EncodeRDataTXT(data)
			}
			reply := dns.Message{ID: query.ID, Flags: 0x8180, Question: query.Question, Answer: []dns.RR{{Name: q.Name, Type: qtype, Class: 1, Data: data}}}
			wire, err := reply.WireFormat()
			if err == nil {
				udp.WriteTo(wire, addr)
			}
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := listener.AcceptKCP()
			if err != nil {
				return
			}
			conn.SetStreamMode(true)
			conn.SetNoDelay(0, 20, 0, 1)
			conn.SetWindowSize(64, 64)
			conn.SetMtu(120)
			cfg := smux.DefaultConfig()
			cfg.Version = version
			sess, err := smux.Server(conn, cfg)
			if err != nil {
				conn.Close()
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer conn.Close()
				defer sess.Close()
				go func() { <-done; sess.Close() }()
				for {
					stream, err := sess.AcceptStream()
					if err != nil {
						return
					}
					wg.Add(1)
					go func() {
						defer wg.Done()
						defer stream.Close()
						stream.SetDeadline(time.Now().Add(15 * time.Second))
						hdr := make([]byte, 21)
						if _, e := io.ReadFull(stream, hdr[:1]); e != nil {
							return
						}
						if hdr[0] == 1 {
							stream.Write([]byte{1})
							return
						}
						if _, e := io.ReadFull(stream, hdr[1:]); e != nil {
							return
						}
						if hdr[0] != 0 || !bytes.Equal(hdr[1:17], bytes.Repeat([]byte{0x11}, 16)) || hdr[17] != 0 || (hdr[18] != 1 && hdr[18] != 2) {
							return
						}
						var kind [1]byte
						if _, e := io.ReadFull(stream, kind[:]); e != nil {
							return
						}
						size := 0
						switch kind[0] {
						case 1:
							size = 4
						case 3:
							size = 16
						case 2:
							if _, e := io.ReadFull(stream, kind[:]); e != nil {
								return
							}
							size = int(kind[0])
						default:
							return
						}
						if _, e := io.CopyN(io.Discard, stream, int64(size)); e != nil {
							return
						}
						// Local VLESS UDP fixture: preserve packet boundaries and echo.
						if hdr[18] == 2 {
							stream.Write([]byte{0, 0})
							for {
								var h [2]byte
								if _, e := io.ReadFull(stream, h[:]); e != nil {
									return
								}
								n := int(h[0])<<8 | int(h[1])
								payload := make([]byte, n)
								if _, e := io.ReadFull(stream, payload); e != nil {
									return
								}
								if _, e := stream.Write(append(h[:], payload...)); e != nil {
									return
								}
							}
						}
						remote, e := net.DialTimeout("tcp", target, 3*time.Second)
						if e != nil {
							return
						}
						defer remote.Close()
						stream.Write([]byte{0, 0})
						copyDone := make(chan struct{})
						go func() { io.Copy(remote, stream); remote.Close(); close(copyDone) }()
						io.Copy(stream, remote)
						stream.Close()
						<-copyDone
					}()
				}
			}()
		}
	}()
	t.Cleanup(func() { close(done); udp.Close(); listener.Close(); packets.Close(); wg.Wait() })
	return udp.LocalAddr().String()
}

func TestCandidateDNSVlessVerifiedTLS(t *testing.T) {
	expected := strings.Repeat("independent-test-payload-", 512)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, expected) }))
	defer target.Close()
	for _, qt := range []struct {
		name string
		code uint16
	}{{"NULL", 10}, {"TXT", 16}, {"SPF", 99}, {"URI", 256}, {"CAA", 257}, {"DNSKEY", 48}} {
		for _, version := range []int{1, 2} {
			t.Run(fmt.Sprintf("%s-smux%d", qt.name, version), func(t *testing.T) {
				resolver := localFixture(t, qt.code, version, strings.TrimPrefix(target.URL, "https://"))
				tun, e := New(Config{UUID: "11111111-1111-1111-1111-111111111111", Domain: "tunnel.example.invalid", Resolver: resolver, QType: qt.name, SmuxVersion: version})
				if e != nil {
					t.Fatal(e)
				}
				defer tun.Close()
				if e = tun.VerifySession(); e != nil {
					t.Fatal("control handshake:", e)
				}
				if tun.Stats()["sessionConfirmed"] != 1 {
					t.Fatal("session not confirmed")
				}
				conn, e := tun.Open("example.invalid", 443, 1)
				if e != nil {
					t.Fatal(e)
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(20 * time.Second))
				// Trust ONLY the local test server certificate. Verification is NOT disabled.
				config := target.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
				config.ServerName = "example.com"
				secure := tls.Client(conn, config)
				if e = secure.Handshake(); e != nil {
					t.Fatal("certificate-verified TLS:", e)
				}
				fmt.Fprint(secure, "GET / HTTP/1.1\r\nHost: example.invalid\r\nConnection: close\r\n\r\n")
				all, e := io.ReadAll(secure)
				if e != nil {
					t.Fatal(e)
				}
				if !bytes.Contains(all, []byte(expected)) {
					t.Fatal("response mismatch")
				}
				st := tun.Stats()
				if st["dnsSent"] == 0 || st["dnsPayloads"] == 0 {
					t.Fatal("missing tunnel traffic")
				}
			})
		}
	}
}
func TestConfigRejectsUnsupported(t *testing.T) {
	valid := Config{UUID: "11111111-1111-1111-1111-111111111111", Domain: "tunnel.example.invalid", Resolver: "127.0.0.1:53", QType: "NULL"}
	for _, q := range []string{"A", "AAAA", "CNAME", "bogus"} {
		c := valid
		c.QType = q
		if tun, e := New(c); e == nil {
			tun.Close()
			t.Fatalf("accepted unsupported %s", q)
		}
	}
	c := valid
	c.UUID = "invalid"
	if _, e := New(c); e == nil {
		t.Fatal("accepted invalid UUID")
	}
	c = valid
	c.Domain = strings.Repeat("a", 64) + ".invalid"
	if _, e := New(c); e == nil {
		t.Fatal("accepted bad domain")
	}
	c = valid
	c.SmuxVersion = 99
	if _, e := New(c); e == nil {
		t.Fatal("accepted bad smux version")
	}
}
func TestVlessResponseValidation(t *testing.T) {
	for _, test := range []struct {
		name string
		wire []byte
		want string
		bad  bool
	}{{"normal", []byte{0, 0, 'O', 'K'}, "OK", false}, {"addon", []byte{0, 2, 8, 9, 'O', 'K'}, "OK", false}, {"wrong-version", []byte{1, 0}, "", true}, {"truncated", []byte{0, 3, 8}, "", true}} {
		t.Run(test.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			go func() { defer b.Close(); b.Write(test.wire) }()
			c := &vlessConn{Conn: a}
			got, e := io.ReadAll(c)
			if (e != nil) != test.bad || string(got) != test.want {
				t.Fatalf("result %q, err %v", got, e)
			}
		})
	}
}
func TestCloseCancelsPendingRead(t *testing.T) {
	sink, e := net.ListenPacket("udp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer sink.Close()
	tun, e := New(Config{UUID: "11111111-1111-1111-1111-111111111111", Domain: "tunnel.example.invalid", Resolver: sink.LocalAddr().String(), QType: "NULL"})
	if e != nil {
		t.Fatal(e)
	}
	stream, e := tun.Open("example.invalid", 443, 1)
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { var b [1]byte; _, e := stream.Read(b[:]); done <- e }()
	tun.Close()
	tun.Close()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("read unexpectedly succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("close did not cancel read")
	}
}

// Keep exact port representation tested to avoid byte-order regressions.
func TestHeaderPort(t *testing.T) {
	p, _ := strconv.Atoi("443")
	b := []byte{byte(p >> 8), byte(p)}
	if binary.BigEndian.Uint16(b) != 443 {
		t.Fatal("port endian")
	}
}

func TestLargeBufferProfileVerifiedTLS(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len("large-buffer-payload")*8192))
		io.WriteString(w, strings.Repeat("large-buffer-payload", 8192))
	}))
	defer target.Close()
	resolver := localFixture(t, 99, 2, strings.TrimPrefix(target.URL, "https://"))
	tun, e := New(Config{UUID: "11111111-1111-1111-1111-111111111111", Domain: "tunnel.example.invalid", Resolver: resolver, QType: "SPF", SmuxVersion: 2, Performance: true})
	if e != nil {
		t.Fatal(e)
	}
	defer tun.Close()
	if e = tun.VerifySession(); e != nil {
		t.Fatal(e)
	}
	conn, e := tun.Open("example.invalid", 443, 1)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	config := target.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	config.ServerName = "example.com"
	secure := tls.Client(conn, config)
	if e = secure.Handshake(); e != nil {
		t.Fatal(e)
	}
	fmt.Fprint(secure, "GET / HTTP/1.1\r\nHost: example.invalid\r\nConnection: close\r\n\r\n")
	all, e := io.ReadAll(secure)
	if e != nil || !bytes.Contains(all, []byte(strings.Repeat("large-buffer-payload", 8192))) {
		t.Fatal("large-buffer transfer mismatch", e)
	}
}
