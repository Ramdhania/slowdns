package server

import (
	"context"
	"dnsvlesslite/dns"
	"dnsvlesslite/turbotunnel"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ftRelayPendingSize = 8192
	ftRelayPendingMask = ftRelayPendingSize - 1
	ftRelayQueueSize   = 4096
	ftRelayPendingTTL  = 4 * time.Second

	DefaultFTMTU           = 1232
	DefaultFTRecordQueue   = 2048
	DefaultFTKCPWindow     = 2048
	DefaultFTKCPInterval   = 10
	DefaultFTKCPAckNoDelay = true
	DefaultFTUDPRcvBuf     = 2 * 1024 * 1024
	DefaultFTAppLock       = false

	MinFTMTU         = 512
	MaxFTMTU         = 1400
	MinFTRecordQueue = 100
	MaxFTRecordQueue = 8192
	MinFTKCPWindow   = 128
	MaxFTKCPWindow   = 16384
	MinFTKCPInterval = 10
	MaxFTKCPInterval = 50
	MinFTUDPRcvBuf   = 65536
	MaxFTUDPRcvBuf   = 33554432
)

type ftRelayPending struct {
	relayID    uint16
	origID     uint16
	clientAddr net.Addr
	replySock  *net.UDPConn
	expires    int64
	active     bool
}

// ftRelay asynchronously forwards DNS queries for <ftSubdomain>.<domain> to the
// isolated local loopback 1FTunnel SlowDNS backend (dnstt sc-fast22) without
// sharing worker queues, buffers, QPS counters, or stream slots with the primary
// engine (MaxDNS/DeemXray/DnsVlessL) or HTTP Custom (hcRelay).
type ftRelay struct {
	zone    dns.Name
	target  *net.UDPAddr
	sock    *net.UDPConn
	txCh    chan dnsJob
	maxQPS  int64
	rate    atomic.Int64
	nextID  atomic.Uint32
	queries atomic.Int64
	answers atomic.Int64
	drops   atomic.Int64
	limited atomic.Int64

	mu    sync.Mutex
	slots [ftRelayPendingSize]ftRelayPending
}

func newFTRelay(zone dns.Name, targetAddr string, maxQPS int) (*ftRelay, error) {
	target, err := net.ResolveUDPAddr("udp4", targetAddr)
	if err != nil {
		return nil, err
	}
	var bindAddr *net.UDPAddr
	if target.IP.IsLoopback() {
		bindAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
	}
	sock, err := net.ListenUDP("udp4", bindAddr)
	if err != nil {
		return nil, err
	}
	_ = sock.SetReadBuffer(4 * 1024 * 1024)
	_ = sock.SetWriteBuffer(4 * 1024 * 1024)
	if maxQPS <= 0 {
		maxQPS = 20000
	}
	return &ftRelay{
		zone:   zone,
		target: target,
		sock:   sock,
		txCh:   make(chan dnsJob, ftRelayQueueSize),
		maxQPS: int64(maxQPS),
	}, nil
}

func (r *ftRelay) Close() {
	if r != nil && r.sock != nil {
		_ = r.sock.Close()
	}
}

func (r *ftRelay) ResetRate() {
	if r != nil {
		r.rate.Store(0)
	}
}

// MatchesQuery performs a zero-allocation check on a raw DNS wire query to test
// whether QNAME equals or is a subdomain of the configured 1FTunnel relay zone.
func (r *ftRelay) MatchesQuery(pkt []byte) bool {
	if r == nil || len(pkt) < 17 {
		return false
	}
	if (pkt[2]&0x80) != 0 || pkt[4] != 0 || pkt[5] != 1 {
		return false
	}
	var labels [128][]byte
	count := 0
	off := 12
	for off < len(pkt) {
		l := int(pkt[off])
		off++
		if l == 0 {
			break
		}
		if l >= 64 || off+l > len(pkt) || count >= len(labels) {
			return false
		}
		labels[count] = pkt[off : off+l]
		count++
		off += l
	}
	if off+4 > len(pkt) || count < len(r.zone) {
		return false
	}
	base := count - len(r.zone)
	for i := range r.zone {
		if !asciiEqualFold(labels[base+i], r.zone[i]) {
			return false
		}
	}
	return true
}

// Enqueue schedules a DNS query for non-blocking forwarding to the 1FTunnel backend.
func (r *ftRelay) Enqueue(pkt []byte, clientAddr net.Addr, replySock *net.UDPConn) {
	r.queries.Add(1)
	if r.rate.Add(1) > r.maxQPS {
		r.limited.Add(1)
		return
	}
	select {
	case r.txCh <- dnsJob{data: pkt, addr: clientAddr, sock: replySock}:
	default:
		r.drops.Add(1)
	}
}

func (r *ftRelay) Start(ctx context.Context, wg *sync.WaitGroup) {
	wg.Add(2)
	go func() {
		defer wg.Done()
		r.sendLoop(ctx)
	}()
	go func() {
		defer wg.Done()
		r.recvLoop(ctx)
	}()
}

func (r *ftRelay) sendLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-r.txCh:
			if len(job.data) < 12 || job.sock == nil || job.addr == nil {
				continue
			}
			origID := binary.BigEndian.Uint16(job.data[:2])
			relayID := uint16(r.nextID.Add(1))
			slot := int(relayID & ftRelayPendingMask)
			r.mu.Lock()
			r.slots[slot] = ftRelayPending{
				relayID:    relayID,
				origID:     origID,
				clientAddr: job.addr,
				replySock:  job.sock,
				expires:    time.Now().Add(ftRelayPendingTTL).UnixNano(),
				active:     true,
			}
			r.mu.Unlock()
			binary.BigEndian.PutUint16(job.data[:2], relayID)
			if _, err := r.sock.WriteToUDP(job.data, r.target); err != nil {
				r.drops.Add(1)
			}
		}
	}
}

func (r *ftRelay) recvLoop(ctx context.Context) {
	buf := make([]byte, 4097)
	for {
		n, _, err := r.sock.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if n < 12 || n > 4096 {
			continue
		}
		relayID := binary.BigEndian.Uint16(buf[:2])
		slot := int(relayID & ftRelayPendingMask)
		now := time.Now().UnixNano()
		r.mu.Lock()
		p := r.slots[slot]
		if p.active && p.relayID == relayID {
			r.slots[slot] = ftRelayPending{}
		} else {
			p.active = false
		}
		r.mu.Unlock()
		if !p.active || now > p.expires || p.replySock == nil || p.clientAddr == nil {
			continue
		}
		binary.BigEndian.PutUint16(buf[:2], p.origID)
		if _, err := p.replySock.WriteTo(buf[:n], p.clientAddr); err == nil {
			r.answers.Add(1)
		}
	}
}

// ExchangeTCP forwards a single DNS-over-TCP query to the 1FTunnel UDP backend.
func (r *ftRelay) ExchangeTCP(ctx context.Context, query []byte) []byte {
	if r == nil || len(query) < 12 {
		return nil
	}
	r.queries.Add(1)
	if r.rate.Add(1) > r.maxQPS {
		r.limited.Add(1)
		return nil
	}
	var d net.Dialer
	d.Timeout = 2 * time.Second
	conn, err := d.DialContext(ctx, "udp4", r.target.String())
	if err != nil {
		r.drops.Add(1)
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(query); err != nil {
		r.drops.Add(1)
		return nil
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || n < 12 {
		r.drops.Add(1)
		return nil
	}
	r.answers.Add(1)
	return buf[:n]
}

// acceptLocalVLESS1FT accepts loopback TCP streams forwarded by the 1FTunnel
// SlowDNS backend and runs them through the shared VLESS/WS/TLS engine using
// its own dedicated concurrency slot pool (ftStreamSlots) so 1FTunnel traffic
// never starves primary tunnels or HTTP Custom.
func (s *Server) acceptLocalVLESS1FT(l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		select {
		case s.ftStreamSlots <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		s.connectionsMu.Lock()
		if s.ctx.Err() != nil {
			s.connectionsMu.Unlock()
			_ = conn.Close()
			<-s.ftStreamSlots
			return
		}
		s.connections[conn] = true
		s.connectionsMu.Unlock()

		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() {
				<-s.ftStreamSlots
				s.connectionsMu.Lock()
				delete(s.connections, c)
				s.connectionsMu.Unlock()
			}()
			s.handleVLESSConnWithCounter(c, nil, turbotunnel.ClientID{}, nil, nil, &s.stats.ftLocalOK)
		}(conn)
	}
}

// ==============================================================================
// Isolated 1FTunnel Tuning Manager (/etc/dns-vless-server/1ft.env)
// Completely decoupled from tuning.json (Primary) and hc.env (HTTP Custom).
// ==============================================================================

type OneFTTuning struct {
	Preset        string `json:"preset"`
	MTU           int    `json:"mtu"`
	RecordQueue   int    `json:"recordQueue"`
	KCPWindow     int    `json:"kcpWindow"`
	KCPInterval   int    `json:"kcpInterval"`
	KCPAckNoDelay bool   `json:"kcpAckNoDelay"`
	UDPRcvBuf     int    `json:"udpRcvBuf"`
	AppLock       bool   `json:"appLock"`
}

type OneFTTuningPatch struct {
	Reset         bool   `json:"reset,omitempty"`
	Preset        string `json:"preset,omitempty"`
	MTU           *int   `json:"mtu,omitempty"`
	RecordQueue   *int   `json:"recordQueue,omitempty"`
	KCPWindow     *int   `json:"kcpWindow,omitempty"`
	KCPInterval   *int   `json:"kcpInterval,omitempty"`
	KCPAckNoDelay *bool  `json:"kcpAckNoDelay,omitempty"`
	UDPRcvBuf     *int   `json:"udpRcvBuf,omitempty"`
	AppLock       *bool  `json:"appLock,omitempty"`
}

func DefaultOneFTTuning() OneFTTuning {
	return OneFTTuning{
		Preset:        "balanced",
		MTU:           DefaultFTMTU,
		RecordQueue:   DefaultFTRecordQueue,
		KCPWindow:     DefaultFTKCPWindow,
		KCPInterval:   DefaultFTKCPInterval,
		KCPAckNoDelay: DefaultFTKCPAckNoDelay,
		UDPRcvBuf:     DefaultFTUDPRcvBuf,
		AppLock:       DefaultFTAppLock,
	}
}

func PresetOneFTTuning(name string, keepAppLock bool) (OneFTTuning, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "stable", "lowping", "antidrop":
		return OneFTTuning{
			Preset:        "stable",
			MTU:           1000,
			RecordQueue:   2048,
			KCPWindow:     1024,
			KCPInterval:   10,
			KCPAckNoDelay: true,
			UDPRcvBuf:     2 * 1024 * 1024,
			AppLock:       keepAppLock,
		}, nil
	case "balanced", "default":
		t := DefaultOneFTTuning()
		t.AppLock = keepAppLock
		return t, nil
	case "maxspeed", "fast":
		return OneFTTuning{
			Preset:        "maxspeed",
			MTU:           1232,
			RecordQueue:   4096,
			KCPWindow:     4096,
			KCPInterval:   10,
			KCPAckNoDelay: true,
			UDPRcvBuf:     4 * 1024 * 1024,
			AppLock:       keepAppLock,
		}, nil
	default:
		return OneFTTuning{}, fmt.Errorf("unknown 1ft preset %q (use: stable, balanced, maxspeed)", name)
	}
}

func detectOneFTPreset(t OneFTTuning) string {
	for _, p := range []string{"balanced", "stable", "maxspeed"} {
		ref, err := PresetOneFTTuning(p, t.AppLock)
		if err != nil {
			continue
		}
		if t.MTU == ref.MTU &&
			t.RecordQueue == ref.RecordQueue &&
			t.KCPWindow == ref.KCPWindow &&
			t.KCPInterval == ref.KCPInterval &&
			t.KCPAckNoDelay == ref.KCPAckNoDelay &&
			t.UDPRcvBuf == ref.UDPRcvBuf {
			return p
		}
	}
	return "custom"
}

func (t OneFTTuning) Validate() error {
	if t.MTU < MinFTMTU || t.MTU > MaxFTMTU {
		return fmt.Errorf("1ft mtu must be between %d and %d", MinFTMTU, MaxFTMTU)
	}
	if t.RecordQueue < MinFTRecordQueue || t.RecordQueue > MaxFTRecordQueue {
		return fmt.Errorf("1ft recordQueue must be between %d and %d", MinFTRecordQueue, MaxFTRecordQueue)
	}
	if t.KCPWindow < MinFTKCPWindow || t.KCPWindow > MaxFTKCPWindow {
		return fmt.Errorf("1ft kcpWindow must be between %d and %d", MinFTKCPWindow, MaxFTKCPWindow)
	}
	if t.KCPInterval < MinFTKCPInterval || t.KCPInterval > MaxFTKCPInterval {
		return fmt.Errorf("1ft kcpInterval must be between %d and %d", MinFTKCPInterval, MaxFTKCPInterval)
	}
	if t.UDPRcvBuf != 0 && (t.UDPRcvBuf < MinFTUDPRcvBuf || t.UDPRcvBuf > MaxFTUDPRcvBuf) {
		return fmt.Errorf("1ft udpRcvBuf must be 0 or between %d and %d", MinFTUDPRcvBuf, MaxFTUDPRcvBuf)
	}
	return nil
}

type OneFTTuningManager struct {
	mu      sync.Mutex
	envPath string
	val     atomic.Value // stores OneFTTuning
}

func NewOneFTTuningManager(envPath string) *OneFTTuningManager {
	m := &OneFTTuningManager{
		envPath: strings.TrimSpace(envPath),
	}
	cur := DefaultOneFTTuning()
	if m.envPath != "" {
		if loaded, ok := readOneFTEnv(m.envPath); ok {
			cur = loaded
		}
	}
	cur.Preset = detectOneFTPreset(cur)
	m.val.Store(cur)
	return m
}

func (m *OneFTTuningManager) Current() OneFTTuning {
	if m == nil {
		return DefaultOneFTTuning()
	}
	if v, ok := m.val.Load().(OneFTTuning); ok {
		return v
	}
	return DefaultOneFTTuning()
}

func (m *OneFTTuningManager) Update(patch OneFTTuningPatch) (updated OneFTTuning, reloadTriggered bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cur := m.Current()
	next := cur
	hasChange := false

	if patch.Reset {
		next = DefaultOneFTTuning()
		hasChange = true
	}
	if strings.TrimSpace(patch.Preset) != "" && strings.ToLower(strings.TrimSpace(patch.Preset)) != "custom" {
		p, err := PresetOneFTTuning(patch.Preset, next.AppLock)
		if err != nil {
			return cur, false, err
		}
		next = p
		hasChange = true
	}
	if patch.MTU != nil {
		next.MTU = *patch.MTU
		hasChange = true
	}
	if patch.RecordQueue != nil {
		next.RecordQueue = *patch.RecordQueue
		hasChange = true
	}
	if patch.KCPWindow != nil {
		next.KCPWindow = *patch.KCPWindow
		hasChange = true
	}
	if patch.KCPInterval != nil {
		next.KCPInterval = *patch.KCPInterval
		hasChange = true
	}
	if patch.KCPAckNoDelay != nil {
		next.KCPAckNoDelay = *patch.KCPAckNoDelay
		hasChange = true
	}
	if patch.UDPRcvBuf != nil {
		next.UDPRcvBuf = *patch.UDPRcvBuf
		hasChange = true
	}
	if patch.AppLock != nil {
		next.AppLock = *patch.AppLock
		hasChange = true
	}
	if !hasChange {
		return cur, false, errors.New("no 1ft tuning fields provided")
	}
	if err := next.Validate(); err != nil {
		return cur, false, err
	}
	next.Preset = detectOneFTPreset(next)

	reloadTriggered = next.MTU != cur.MTU ||
		next.RecordQueue != cur.RecordQueue ||
		next.KCPWindow != cur.KCPWindow ||
		next.KCPInterval != cur.KCPInterval ||
		next.KCPAckNoDelay != cur.KCPAckNoDelay ||
		next.UDPRcvBuf != cur.UDPRcvBuf ||
		next.AppLock != cur.AppLock

	if m.envPath != "" && reloadTriggered {
		ackVal := 0
		if next.KCPAckNoDelay {
			ackVal = 1
		}
		lockVal := "off"
		if next.AppLock {
			lockVal = "on"
		}
		content := fmt.Sprintf(
			"FT_MTU=%d\nFT_RECORD_QUEUE=%d\nFT_KCP_WINDOW=%d\nFT_KCP_INTERVAL=%d\nFT_KCP_ACK_NODELAY=%d\nFT_UDP_RCVBUF=%d\nFT_APP_LOCK=%s\n",
			next.MTU, next.RecordQueue, next.KCPWindow, next.KCPInterval, ackVal, next.UDPRcvBuf, lockVal,
		)
		if err := writeFileAtomic(m.envPath, []byte(content), 0o640); err != nil {
			return cur, false, fmt.Errorf("save 1ft.env: %w", err)
		}
	}

	m.val.Store(next)
	return next, reloadTriggered, nil
}

func readOneFTEnv(path string) (OneFTTuning, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return OneFTTuning{}, false
	}
	t := DefaultOneFTTuning()
	foundAny := false
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.TrimSpace(strings.Trim(parts[1], `"'`))
		switch k {
		case "FT_MTU":
			if n, err := strconv.Atoi(v); err == nil && n >= MinFTMTU && n <= MaxFTMTU {
				t.MTU = n
				foundAny = true
			}
		case "FT_RECORD_QUEUE":
			if n, err := strconv.Atoi(v); err == nil && n >= MinFTRecordQueue && n <= MaxFTRecordQueue {
				t.RecordQueue = n
				foundAny = true
			}
		case "FT_KCP_WINDOW":
			if n, err := strconv.Atoi(v); err == nil && n >= MinFTKCPWindow && n <= MaxFTKCPWindow {
				t.KCPWindow = n
				foundAny = true
			}
		case "FT_KCP_INTERVAL":
			if n, err := strconv.Atoi(v); err == nil && n >= MinFTKCPInterval && n <= MaxFTKCPInterval {
				t.KCPInterval = n
				foundAny = true
			}
		case "FT_KCP_ACK_NODELAY":
			if v == "0" || strings.EqualFold(v, "false") {
				t.KCPAckNoDelay = false
				foundAny = true
			} else if v == "1" || strings.EqualFold(v, "true") {
				t.KCPAckNoDelay = true
				foundAny = true
			}
		case "FT_UDP_RCVBUF":
			if n, err := strconv.Atoi(v); err == nil && (n == 0 || (n >= MinFTUDPRcvBuf && n <= MaxFTUDPRcvBuf)) {
				t.UDPRcvBuf = n
				foundAny = true
			}
		case "FT_APP_LOCK":
			lv := strings.ToLower(v)
			if lv == "on" || lv == "1" || lv == "true" {
				t.AppLock = true
				foundAny = true
			} else if lv == "off" || lv == "0" || lv == "false" {
				t.AppLock = false
				foundAny = true
			}
		}
	}
	t.Preset = detectOneFTPreset(t)
	return t, foundAny
}
