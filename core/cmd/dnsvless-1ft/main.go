package main

import (
	"bytes"
	"context"
	"dnsvlesslite/dns"
	"dnsvlesslite/turbotunnel"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

const version = "0.6.13.6-native-1ft-e2-xq0726-100u-14qtype"

const (
	defaultMaxUDP        = 1232
	maxXQSessions        = 1024
	maxKCPSessions       = 1024
	maxStreamsPerSession = 256
	sessionIdleTimeout   = 60 * time.Second
	handshakeTimeout     = 35 * time.Second
	upstreamDialTO       = 10 * time.Second
	smuxMaxFrameSize     = 32768
	smuxMaxRecvBuf       = 1536 * 1024 // 1.5 MiB (2.6x lower RAM/session, >60 Mbps capable)
	smuxMaxStreamBuf     = 512 * 1024  // 512 KiB (>40 Mbps/stream at 100ms RTT)
)

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

type ftServer struct {
	domain        dns.Name
	upstreamAddr  string
	serverPriv    []byte
	serverPub     []byte
	maxUDP        int
	kcpWindow     int
	kcpInterval   int
	kcpAckNoDelay bool
	appLockStrict bool

	udpConn  *net.UDPConn
	pconn    *turbotunnel.QueuePacketConn
	dupCache *dupQueryCache

	xqMu       sync.RWMutex
	xqSessions map[turbotunnel.ClientID]*xqConn

	kcpMu      sync.Mutex
	kcpQTypes  map[turbotunnel.ClientID]uint16
	kcpBudgets map[turbotunnel.ClientID]int
	kcpConns   map[turbotunnel.ClientID]*kcp.UDPSession
	kcpMTUs    map[turbotunnel.ClientID]int

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	xqQueries  atomic.Int64
	kcpQueries atomic.Int64
	activeSess atomic.Int64
}

func envInt(name string, def, minVal, maxVal int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	if v < minVal {
		return minVal
	}
	if maxVal > 0 && v > maxVal {
		return maxVal
	}
	return v
}

func envBool(name string, def bool) bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(name)))
	switch raw {
	case "1", "true", "on", "yes":
		return true
	case "0", "false", "off", "no":
		return false
	default:
		return def
	}
}

func main() {
	var (
		udpAddr     string
		privkeyFile string
		pubkeyFile  string
		genKey      bool
		mtu         int
		recordQueue int
		showVersion bool
	)
	flag.StringVar(&udpAddr, "udp", "127.0.0.1:5354", "UDP listen address")
	flag.StringVar(&privkeyFile, "privkey-file", "", "server private key file")
	flag.StringVar(&pubkeyFile, "pubkey-file", "", "server public key file (for -gen-key)")
	flag.BoolVar(&genKey, "gen-key", false, "generate a Curve25519 keypair and exit")
	flag.IntVar(&mtu, "mtu", defaultMaxUDP, "maximum UDP DNS response size (EDNS0 MTU)")
	flag.IntVar(&recordQueue, "record-queue", 2048, "per-client outgoing queue / XQ window capacity")
	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.Parse()

	if showVersion {
		fmt.Printf("DNS VLESS 1FTunnel Server %s\n", version)
		return
	}
	if genKey {
		if err := handleGenKey(privkeyFile, pubkeyFile); err != nil {
			log.Fatalf("gen-key: %v", err)
		}
		return
	}
	if flag.NArg() != 2 {
		fmt.Fprintf(os.Stderr, "Usage: %s -udp ADDR -privkey-file FILE [-mtu N] [-record-queue N] DOMAIN UPSTREAM\n", os.Args[0])
		os.Exit(2)
	}
	if privkeyFile == "" {
		log.Fatal("-privkey-file is required")
	}
	domain, err := dns.ParseName(flag.Arg(0))
	if err != nil {
		log.Fatalf("invalid domain %q: %v", flag.Arg(0), err)
	}
	upstreamAddr := strings.TrimSpace(flag.Arg(1))
	if upstreamAddr == "" {
		log.Fatal("upstream address is required")
	}

	serverPriv, serverPub, err := readNoiseKeyFile(privkeyFile)
	if err != nil {
		log.Fatalf("load private key: %v", err)
	}

	if mtu < 400 {
		mtu = 400
	}
	if mtu > 4096 {
		mtu = 4096
	}
	kcpWin := envInt("SLOWDNS_KCP_WINDOW", 2048, 64, 16384)
	kcpInterval := envInt("SLOWDNS_KCP_INTERVAL", 10, 10, 100)
	kcpAckNoDelay := envBool("SLOWDNS_KCP_ACK_NODELAY", true)
	udpRcvBuf := envInt("SLOWDNS_UDP_RCVBUF", 2097152, 0, 33554432)
	appLockStrict := envBool("SLOWDNS_APP_LOCK", false)

	laddr, err := net.ResolveUDPAddr("udp", udpAddr)
	if err != nil {
		log.Fatalf("resolve -udp %q: %v", udpAddr, err)
	}
	udpConn, err := net.ListenUDP("udp", laddr)
	if err != nil {
		log.Fatalf("listen udp %s: %v", udpAddr, err)
	}
	if udpRcvBuf > 0 {
		_ = udpConn.SetReadBuffer(udpRcvBuf)
		_ = udpConn.SetWriteBuffer(udpRcvBuf)
	}

	ctx, cancel := context.WithCancel(context.Background())
	srv := &ftServer{
		domain:        domain,
		upstreamAddr:  upstreamAddr,
		serverPriv:    serverPriv,
		serverPub:     serverPub,
		maxUDP:        mtu,
		kcpWindow:     kcpWin,
		kcpInterval:   kcpInterval,
		kcpAckNoDelay: kcpAckNoDelay,
		appLockStrict: appLockStrict,
		udpConn:       udpConn,
		pconn:         turbotunnel.NewQueuePacketConn(udpConn.LocalAddr(), sessionIdleTimeout),
		dupCache:      newDupQueryCache(),
		xqSessions:    make(map[turbotunnel.ClientID]*xqConn, 64),
		kcpQTypes:     make(map[turbotunnel.ClientID]uint16, 64),
		kcpBudgets:    make(map[turbotunnel.ClientID]int, 64),
		kcpConns:      make(map[turbotunnel.ClientID]*kcp.UDPSession, 64),
		kcpMTUs:       make(map[turbotunnel.ClientID]int, 64),
		ctx:           ctx,
		cancel:        cancel,
	}

	kcpListener, err := kcp.ServeConn(nil, 0, 0, srv.pconn)
	if err != nil {
		_ = udpConn.Close()
		log.Fatalf("kcp.ServeConn: %v", err)
	}

	log.Printf("1FTunnel Native v2 (%s) listening on %s domain=%s upstream=%s mtu=%d kcpWin=%d kcpInt=%dms ackNoDelay=%v appLock=%v dupCache=true (ENGINE 1 KCP + ENGINE 2 XQ + 14 QTYPE + Noise_KK)",
		version, udpAddr, domain.String(), upstreamAddr, mtu, kcpWin, kcpInterval, kcpAckNoDelay, appLockStrict)

	srv.wg.Add(3)
	go func() {
		defer srv.wg.Done()
		srv.acceptKCPSessions(kcpListener)
	}()
	go func() {
		defer srv.wg.Done()
		srv.reapIdleXQSessions()
	}()
	go func() {
		defer srv.wg.Done()
		srv.serveUDP(recordQueue)
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Printf("1FTunnel Native v2 shutting down (xqQueries=%d kcpQueries=%d)...", srv.xqQueries.Load(), srv.kcpQueries.Load())
	cancel()
	_ = udpConn.Close()
	_ = kcpListener.Close()
	_ = srv.pconn.Close()
	srv.closeAllXQSessions()
	srv.wg.Wait()
}

type udpJob struct {
	pkt  []byte
	addr *net.UDPAddr
}

func (s *ftServer) serveUDP(recordQueue int) {
	workers := runtime.GOMAXPROCS(0) * 8
	if workers < 16 {
		workers = 16
	}
	if workers > 64 {
		workers = 64
	}
	qCap := recordQueue * 4
	if qCap < 8192 {
		qCap = 8192
	}
	jobs := make(chan udpJob, qCap)
	var wwg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wwg.Add(1)
		go func() {
			defer wwg.Done()
			for job := range jobs {
				s.handleUDPQuery(job.pkt, job.addr, len(jobs))
			}
		}()
	}

	buf := make([]byte, 4096)
	for {
		n, addr, err := s.udpConn.ReadFromUDP(buf)
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			continue
		}
		if n < 12 {
			continue
		}
		cp := make([]byte, n)
		copy(cp, buf[:n])
		select {
		case jobs <- udpJob{pkt: cp, addr: addr}:
		default:
		}
	}
	close(jobs)
	wwg.Wait()
}

func (s *ftServer) handleUDPQuery(raw []byte, clientAddr *net.UDPAddr, queuedJobs int) {
	query, err := dns.MessageFromWireFormat(raw)
	if err != nil {
		return
	}
	if query.Flags&0x8000 != 0 || query.Opcode() != 0 || len(query.Question) != 1 {
		return
	}

	budget := 512
	hasOPT := false
	for _, rr := range query.Additional {
		if rr.Type == 41 {
			hasOPT = true
			if rr.TTL>>16&0xff != 0 {
				resp := dns.Message{
					ID:         query.ID,
					Flags:      0x8400 | (query.Flags & 0x0100),
					Question:   query.Question,
					Additional: []dns.RR{{Type: 41, Class: uint16(s.maxUDP), TTL: 0x01000000}},
				}
				if w, err := resp.WireFormat(); err == nil {
					_, _ = s.udpConn.WriteToUDP(w, clientAddr)
				}
				return
			}
			if int(rr.Class) > budget {
				budget = int(rr.Class)
			}
		}
	}
	if budget > s.maxUDP {
		budget = s.maxUDP
	}

	q := query.Question[0]
	prefix, ok := q.Name.TrimSuffix(s.domain)
	if !ok {
		if w, err := build1FTDNSResponse(&query, nil, dns.RcodeNameError, hasOPT, s.maxUDP); err == nil {
			_, _ = s.udpConn.WriteToUDP(w, clientAddr)
		}
		return
	}
	if len(prefix) == 0 {
		var ans []dns.RR
		if q.Type == 6 {
			ans = []dns.RR{makeSOA(s.domain)}
		}
		resp := dns.Message{
			ID:       query.ID,
			Flags:    0x8400 | (query.Flags & 0x0100),
			Question: query.Question,
			Answer:   ans,
		}
		if len(ans) == 0 {
			resp.Authority = []dns.RR{makeSOA(s.domain)}
		}
		if hasOPT {
			resp.Additional = []dns.RR{{Type: 41, Class: uint16(s.maxUDP)}}
		}
		if w, err := resp.WireFormat(); err == nil {
			_, _ = s.udpConn.WriteToUDP(w, clientAddr)
		}
		return
	}

	if !isSupported1FTQType(q.Type) {
		if w, err := build1FTDNSResponse(&query, nil, dns.RcodeNoError, hasOPT, s.maxUDP); err == nil {
			_, _ = s.udpConn.WriteToUDP(w, clientAddr)
		}
		return
	}

	// Exact v6.6 sc-fast22 duplicate query replay ("salinan query dijawab sama: true"):
	nowNano := time.Now().UnixNano()
	if cached, hit := s.dupCache.Lookup(q.Type, q.Name, query.ID, query.Flags, raw, nowNano); hit {
		_, _ = s.udpConn.WriteToUDP(cached, clientAddr)
		return
	}

	// Route ENGINE 2 (XQ) vs ENGINE 1 (KCP):
	// XQ queries place label "0" immediately before the tunnel domain (<base32>.0.<domain>).
	if len(prefix) >= 2 && len(prefix[len(prefix)-1]) == 1 && prefix[len(prefix)-1][0] == '0' {
		s.handleXQQuery(&query, prefix[:len(prefix)-1], q, budget, hasOPT, clientAddr, queuedJobs)
		return
	}
	s.handleKCPQuery(&query, prefix, q, budget, hasOPT, clientAddr)
}

func decodeBase32Labels(labels dns.Name) ([]byte, error) {
	total := 0
	for _, l := range labels {
		total += len(l)
	}
	if total == 0 {
		return nil, errors.New("empty labels")
	}
	joined := make([]byte, 0, total)
	for _, l := range labels {
		for _, c := range l {
			if c >= 'a' && c <= 'z' {
				c -= 'a' - 'A'
			}
			joined = append(joined, c)
		}
	}
	out := make([]byte, b32NoPad.DecodedLen(len(joined)))
	n, err := b32NoPad.Decode(out, joined)
	if err != nil {
		return nil, err
	}
	return out[:n], nil
}

func (s *ftServer) handleXQQuery(query *dns.Message, dataLabels dns.Name, q dns.Question, budget int, hasOPT bool, clientAddr *net.UDPAddr, queuedJobs int) {
	s.xqQueries.Add(1)
	raw, err := decodeBase32Labels(dataLabels)
	if err != nil || len(raw) < 12 {
		if w, err := build1FTDNSResponse(query, nil, dns.RcodeNameError, hasOPT, s.maxUDP); err == nil {
			_, _ = s.udpConn.WriteToUDP(w, clientAddr)
		}
		return
	}
	var id turbotunnel.ClientID
	copy(id[:], raw[:8])
	seed := raw[8]
	xqRaw := raw[9:]
	xqMask(seed, xqRaw)

	pkt, err := xqParse(xqRaw)
	if err != nil {
		if w, err := build1FTDNSResponse(query, nil, dns.RcodeFormatError, hasOPT, s.maxUDP); err == nil {
			_, _ = s.udpConn.WriteToUDP(w, clientAddr)
		}
		return
	}

	sess, isNew := s.getOrCreateXQSession(id, pkt.Flags&xqFlagReset != 0)
	if sess == nil {
		ans := encode1FTAnswers(q.Name, q.Type, xqResetReply())
		if w, err := build1FTDNSResponse(query, ans, dns.RcodeNoError, hasOPT, s.maxUDP); err == nil {
			_, _ = s.udpConn.WriteToUDP(w, clientAddr)
		}
		return
	}
	if isNew {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.serveSessionConn(sess, id, "XQ", q.Type)
			s.removeXQSession(id, sess)
		}()
	}

	qnameWireLen := qnameWireLength(q.Name)
	var piggyWait time.Duration
	if pkt.Flags&xqFlagData != 0 && queuedJobs < 2 {
		piggyWait = 200 * time.Microsecond
	}
	now := time.Now()
	activeNow := int(s.activeSess.Load())
	replyBytes, wireLimit, alive := sess.onPacketAndBuildReply(now, pkt, q.Type, budget, qnameWireLen, hasOPT, piggyWait, activeNow)
	if !alive {
		s.removeXQSession(id, sess)
	}
	ans := encode1FTAnswers(q.Name, q.Type, replyBytes)
	if ans == nil {
		ans = encode1FTAnswers(q.Name, q.Type, xqResetReply())
	}
	wire, err := build1FTDNSResponse(query, ans, dns.RcodeNoError, hasOPT, s.maxUDP)
	if err == nil && len(wire) <= wireLimit && len(wire) <= budget {
		s.dupCache.Store(q.Type, q.Name, wire, now.UnixNano())
		_, _ = s.udpConn.WriteToUDP(wire, clientAddr)
		return
	}
	ackOnly := (&xqPacket{Ack: sess.currentAck()}).appendTo(make([]byte, 0, 3))
	ans = encode1FTAnswers(q.Name, q.Type, ackOnly)
	if wire, err := build1FTDNSResponse(query, ans, dns.RcodeNoError, hasOPT, s.maxUDP); err == nil {
		s.dupCache.Store(q.Type, q.Name, wire, now.UnixNano())
		_, _ = s.udpConn.WriteToUDP(wire, clientAddr)
	}
}

func (s *ftServer) getOrCreateXQSession(id turbotunnel.ClientID, isReset bool) (*xqConn, bool) {
	s.xqMu.RLock()
	existing := s.xqSessions[id]
	s.xqMu.RUnlock()
	if existing != nil {
		return existing, false
	}
	if isReset || s.ctx.Err() != nil {
		return nil, false
	}
	s.xqMu.Lock()
	defer s.xqMu.Unlock()
	if existing = s.xqSessions[id]; existing != nil {
		return existing, false
	}
	var evicted *xqConn
	if len(s.xqSessions) >= maxXQSessions {
		// Evict the stalest idle session (>20s inactive) so new users are never blocked by zombies.
		now := time.Now()
		var oldestID turbotunnel.ClientID
		var oldestTime time.Time
		for sid, sc := range s.xqSessions {
			la := sc.lastActivity()
			if now.Sub(la) > 20*time.Second && (evicted == nil || la.Before(oldestTime)) {
				evicted = sc
				oldestID = sid
				oldestTime = la
			}
		}
		if evicted == nil {
			return nil, false
		}
		delete(s.xqSessions, oldestID)
	}
	c := newXQConn(id, s.udpConn.LocalAddr(), s.kcpWindow)
	s.xqSessions[id] = c
	if evicted != nil {
		go func(old *xqConn) { _ = old.Close() }(evicted)
	}
	return c, true
}

func (s *ftServer) removeXQSession(id turbotunnel.ClientID, target *xqConn) {
	s.xqMu.Lock()
	if cur, ok := s.xqSessions[id]; ok && cur == target {
		delete(s.xqSessions, id)
	}
	s.xqMu.Unlock()
	_ = target.Close()
}

func (s *ftServer) closeAllXQSessions() {
	s.xqMu.Lock()
	list := make([]*xqConn, 0, len(s.xqSessions))
	for id, c := range s.xqSessions {
		list = append(list, c)
		delete(s.xqSessions, id)
	}
	s.xqMu.Unlock()
	for _, c := range list {
		_ = c.Close()
	}
}

func (s *ftServer) reapIdleXQSessions() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-ticker.C:
			s.xqMu.Lock()
			var stale []*xqConn
			activeList := make([]*xqConn, 0, len(s.xqSessions))
			for id, c := range s.xqSessions {
				if c.isIdle(now, sessionIdleTimeout) {
					stale = append(stale, c)
					delete(s.xqSessions, id)
				} else {
					activeList = append(activeList, c)
				}
			}
			s.xqMu.Unlock()
			for _, c := range stale {
				_ = c.Close()
			}
			for _, c := range activeList {
				c.maybeShrinkBuffers(now)
			}
			s.dupCache.PurgeExpired(now.UnixNano())
		}
	}
}

func nextKCPPacket(r *bytes.Reader) ([]byte, error) {
	for {
		n, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if n >= 224 {
			padLen := int(n - 224)
			if _, err := io.CopyN(io.Discard, r, int64(padLen)); err != nil {
				return nil, err
			}
			continue
		}
		if n == 0 {
			return nil, io.EOF
		}
		pkt := make([]byte, n)
		if _, err := io.ReadFull(r, pkt); err != nil {
			return nil, err
		}
		return pkt, nil
	}
}

func safeKCPMTUFor1FTQType(qtype uint16, budget int) int {
	if budget < 512 {
		budget = 512
	}
	// Use worst-case 255-byte QNAME wire length so any KCP segment fits even on full upstream data queries.
	maxPay := maxRawPayload1FT(qtype, budget, 255, true)
	mtu := maxPay - 2
	if mtu > 900 {
		mtu = 900
	}
	if mtu < 80 {
		mtu = 80
	}
	return mtu
}

func (s *ftServer) handleKCPQuery(query *dns.Message, dataLabels dns.Name, q dns.Question, budget int, hasOPT bool, clientAddr *net.UDPAddr) {
	s.kcpQueries.Add(1)
	raw, err := decodeBase32Labels(dataLabels)
	if err != nil || len(raw) < 8 {
		if w, err := build1FTDNSResponse(query, nil, dns.RcodeNameError, hasOPT, s.maxUDP); err == nil {
			_, _ = s.udpConn.WriteToUDP(w, clientAddr)
		}
		return
	}
	var id turbotunnel.ClientID
	copy(id[:], raw[:8])

	s.kcpMu.Lock()
	prevQT := s.kcpQTypes[id]
	prevBudget := s.kcpBudgets[id]
	if prevQT != q.Type || prevBudget != budget {
		s.kcpQTypes[id] = q.Type
		s.kcpBudgets[id] = budget
		if kc := s.kcpConns[id]; kc != nil {
			target := safeKCPMTUFor1FTQType(q.Type, budget)
			if s.kcpMTUs[id] != target && kc.SetMtu(target) {
				s.kcpMTUs[id] = target
			}
		}
	}
	s.kcpMu.Unlock()

	r := bytes.NewReader(raw[8:])
	for {
		pkt, err := nextKCPPacket(r)
		if err != nil {
			break
		}
		s.pconn.QueueIncoming(pkt, id)
	}

	qnameWireLen := qnameWireLength(q.Name)
	maxPay := maxRawPayload1FT(q.Type, budget, qnameWireLen, hasOPT)
	payload := make([]byte, 0, maxPay)
	unstash := s.pconn.Unstash(id)
	outgoing := s.pconn.OutgoingQueue(id)

	for {
		var pkt []byte
		select {
		case pkt = <-unstash:
		default:
			select {
			case pkt = <-outgoing:
			default:
				if len(payload) == 0 {
					timer := time.NewTimer(250 * time.Microsecond)
					select {
					case pkt = <-outgoing:
					case <-timer.C:
					case <-s.ctx.Done():
					}
					timer.Stop()
				}
			}
		}
		if len(pkt) == 0 {
			break
		}
		if len(payload)+2+len(pkt) > maxPay {
			if len(payload) > 0 || qnameWireLen > 120 {
				s.pconn.Stash(pkt, id)
			}
			break
		}
		cand := append(payload, byte(len(pkt)>>8), byte(len(pkt)))
		cand = append(cand, pkt...)
		ans := encode1FTAnswers(q.Name, q.Type, cand)
		if ans == nil {
			if len(payload) > 0 || qnameWireLen > 120 {
				s.pconn.Stash(pkt, id)
			}
			break
		}
		wire, err := build1FTDNSResponse(query, ans, dns.RcodeNoError, hasOPT, s.maxUDP)
		if err != nil || len(wire) > budget {
			if len(payload) > 0 || qnameWireLen > 120 {
				s.pconn.Stash(pkt, id)
			}
			break
		}
		payload = cand
	}

	// ENGINE 1 (KCP) burst-poll signal matching libdnstt.so DNSPacketConn.recvLoop (0xfe 0x01).
	if len(payload) > 0 && len(payload)+4 <= maxPay && (len(unstash) > 0 || len(outgoing) > 0) {
		moreCand := append(payload, 0x00, 0x02, 0xfe, 0x01)
		if moreAns := encode1FTAnswers(q.Name, q.Type, moreCand); moreAns != nil {
			if moreWire, err := build1FTDNSResponse(query, moreAns, dns.RcodeNoError, hasOPT, s.maxUDP); err == nil && len(moreWire) <= budget {
				s.dupCache.Store(q.Type, q.Name, moreWire, time.Now().UnixNano())
				_, _ = s.udpConn.WriteToUDP(moreWire, clientAddr)
				return
			}
		}
	}
	ans := encode1FTAnswers(q.Name, q.Type, payload)
	if wire, err := build1FTDNSResponse(query, ans, dns.RcodeNoError, hasOPT, s.maxUDP); err == nil {
		s.dupCache.Store(q.Type, q.Name, wire, time.Now().UnixNano())
		_, _ = s.udpConn.WriteToUDP(wire, clientAddr)
	}
}

func (s *ftServer) acceptKCPSessions(ln *kcp.Listener) {
	sem := make(chan struct{}, maxKCPSessions)
	for {
		conn, err := ln.AcceptKCP()
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}

		id, ok := conn.RemoteAddr().(turbotunnel.ClientID)
		if !ok {
			_ = conn.Close()
			<-sem
			continue
		}

		conn.SetStreamMode(true)
		conn.SetNoDelay(1, s.kcpInterval, 2, 1)
		conn.SetWindowSize(s.kcpWindow, s.kcpWindow)
		conn.SetACKNoDelay(s.kcpAckNoDelay)

		s.kcpMu.Lock()
		qt := s.kcpQTypes[id]
		if qt == 0 {
			qt = 16
		}
		effBudget := s.kcpBudgets[id]
		if effBudget <= 0 {
			effBudget = s.maxUDP
		}
		mtu := safeKCPMTUFor1FTQType(qt, effBudget)
		if conn.SetMtu(mtu) {
			s.kcpMTUs[id] = mtu
		}
		s.kcpConns[id] = conn
		s.kcpMu.Unlock()

		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() {
				s.kcpMu.Lock()
				if s.kcpConns[id] == conn {
					delete(s.kcpConns, id)
					delete(s.kcpMTUs, id)
					delete(s.kcpQTypes, id)
					delete(s.kcpBudgets, id)
				}
				s.kcpMu.Unlock()
				_ = conn.Close()
				<-sem
			}()
			s.serveSessionConn(conn, id, "KCP", qt)
		}()
	}
}

func (s *ftServer) serveSessionConn(raw net.Conn, id turbotunnel.ClientID, engine string, qtype uint16) {
	_ = raw.SetDeadline(time.Now().Add(handshakeTimeout))
	nconn, mode, err := newNoise1FTServerConn(raw, s.serverPriv, s.serverPub, s.appLockStrict)
	if err != nil {
		return
	}
	_ = raw.SetDeadline(time.Time{})

	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveInterval = 10 * time.Second
	cfg.KeepAliveTimeout = 60 * time.Second
	cfg.MaxFrameSize = smuxMaxFrameSize
	cfg.MaxReceiveBuffer = smuxMaxRecvBuf
	cfg.MaxStreamBuffer = smuxMaxStreamBuf

	sess, err := smux.Server(nconn, cfg)
	if err != nil {
		return
	}
	defer sess.Close()

	active := s.activeSess.Add(1)
	defer func() {
		rem := s.activeSess.Add(-1)
		if xc, ok := raw.(*xqConn); ok {
			st := xc.stats()
			log.Printf("1FTunnel session %s ended: engine=XQ qtype=%d wireCap=%d cwnd=%d minRTT=%dms srtt=%dms tx=%d retrans=%d ack=%d dupHit=%d down=%dKB up=%dKB active=%d",
				id.String(), qtype, st.wireCap, st.cwnd, st.minRTT.Milliseconds(), st.srtt.Milliseconds(), st.txChunks, st.retrans, st.acked, s.dupCache.hits.Load(), st.downBytes/1024, st.upBytes/1024, rem)
		}
	}()
	log.Printf("1FTunnel session %s started: engine=%s noise=%s qtype=%d active=%d", id.String(), engine, mode, qtype, active)

	streamSem := make(chan struct{}, maxStreamsPerSession)
	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			return
		}
		select {
		case streamSem <- struct{}{}:
		default:
			_ = stream.Close()
			continue
		}
		s.wg.Add(1)
		go func(st *smux.Stream) {
			defer s.wg.Done()
			defer func() { <-streamSem }()
			s.proxyStream(st)
		}(stream)
	}
}

func (s *ftServer) proxyStream(stream *smux.Stream) {
	defer stream.Close()
	dialer := net.Dialer{Timeout: upstreamDialTO}
	up, err := dialer.DialContext(s.ctx, "tcp", s.upstreamAddr)
	if err != nil {
		return
	}
	defer up.Close()
	if tc, ok := up.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	done := make(chan struct{})
	go func() {
		bp := copyBufPool.Get().(*[]byte)
		defer copyBufPool.Put(bp)
		_, _ = io.CopyBuffer(up, stream, *bp)
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		close(done)
	}()
	bp := copyBufPool.Get().(*[]byte)
	_, _ = io.CopyBuffer(stream, up, *bp)
	copyBufPool.Put(bp)
	_ = stream.Close()
	<-done
}
