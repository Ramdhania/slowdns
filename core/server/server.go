package server

import (
	"context"
	"crypto/tls"
	"dnsvlesslite/dns"
	"dnsvlesslite/turbotunnel"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

type counters struct {
	queries, answers, limited, authOK, authFail, limitReject, quotaExceeded, noiseOK, noiseFail, tlsOK, tlsFail, wsOK, wsFail, mux, dropped, dnsRedirected, tcp, udp, udpTX, udpRX, tx, rx, connectFail, hcLocalOK, ftLocalOK atomic.Int64
}

type dnsJob struct {
	data []byte
	addr net.Addr
	sock *net.UDPConn
}

type Server struct {
	cfg                                 Config
	zone, dxZone, nameserver            dns.Name
	accounts                            *AccountManager
	noisePriv, noisePub                 []byte
	pubKeyHex                           string
	tlsCfg                              *tls.Config
	apiListener                         net.Listener
	apiServer                           *http.Server
	apiTLSCfg                           *tls.Config
	apiCertSHA256                       string
	apiAllowedNets                      []*net.IPNet
	udp                                 *net.UDPConn
	udpAlt                              *net.UDPConn
	tcp                                 net.Listener
	tcpAlt                              net.Listener
	hcRelay                             *hcRelay
	hcVlessLn                           net.Listener
	ftRelay                             *ftRelay
	ftVlessLn                           net.Listener
	self                                net.IP
	hub                                 *packetHub
	listener                            *kcp.Listener
	ctx                                 context.Context
	cancel                              context.CancelFunc
	shutdown                            sync.Once
	wg                                  sync.WaitGroup
	jobs                                chan dnsJob
	rate                                atomic.Int64
	stats                               counters
	sessionSlots, streamSlots, tcpSlots, hcStreamSlots, ftStreamSlots chan struct{}
	sessionsMu                          sync.Mutex
	sessions                            map[*smux.Session]bool
	connectionsMu                       sync.Mutex
	connections                         map[net.Conn]bool
	kcpSessionsMu                       sync.Mutex
	kcpSessions                         map[*kcp.UDPSession]*peer
	tuning                              *TuningManager
	ftTuning                            *OneFTTuningManager
	resources                           *ResourceManager
	statsStore                          *StatsStore
	hcStatsOffset                       struct {
		queries atomic.Int64
		answers atomic.Int64
		drops   atomic.Int64
	}
	ftStatsOffset                       struct {
		queries atomic.Int64
		answers atomic.Int64
		drops   atomic.Int64
	}
	diagMu                              sync.RWMutex
	lastTLSErr                          string
	lastWSErr                           string
	lastNoiseErr                        string
	lastAuthErr                         string
	lastConnectErr                      string
	lastDropReason                      string
	lastPeerBudget                      atomic.Int64
	dial                                func(context.Context, string, string) (net.Conn, error)
}

func New(c Config) (*Server, error) {
	c.Defaults()
	if e := c.Validate(); e != nil {
		return nil, e
	}
	accounts, e := NewAccountManager(c.AccountsFile, c.UUID)
	if e != nil {
		return nil, e
	}
	var noisePriv, noisePub []byte
	var pubKeyHex string
	if c.PrivKeyFile != "" {
		noisePriv, noisePub, e = LoadOrCreateNoiseKeypair(c.PrivKeyFile, c.PubKeyFile)
		if e != nil {
			return nil, e
		}
		pubKeyHex = hex.EncodeToString(noisePub)
	}
	tlsCfg, e := initTLSConfig(c)
	if e != nil {
		return nil, e
	}
	addr, e := net.ResolveUDPAddr("udp4", c.Listen)
	if e != nil {
		return nil, e
	}
	udp, e := net.ListenUDP("udp4", addr)
	if e != nil {
		return nil, e
	}
	// Separate primary UDP socket buffer (1 MB, exact v4.1) from HC loopback relay (4 MB in hc_relay.go)
	udp.SetReadBuffer(1024 * 1024)
	udp.SetWriteBuffer(1024 * 1024)
	tcp, e := net.Listen("tcp4", udp.LocalAddr().String())
	if e != nil {
		udp.Close()
		return nil, e
	}
	altAddr, e := net.ResolveUDPAddr("udp4", c.AltListen)
	if e != nil {
		tcp.Close()
		udp.Close()
		return nil, e
	}
	udpAlt, e := net.ListenUDP("udp4", altAddr)
	if e != nil {
		tcp.Close()
		udp.Close()
		return nil, e
	}
	udpAlt.SetReadBuffer(1024 * 1024)
	udpAlt.SetWriteBuffer(1024 * 1024)
	tcpAlt, e := net.Listen("tcp4", udpAlt.LocalAddr().String())
	if e != nil {
		udpAlt.Close()
		tcp.Close()
		udp.Close()
		return nil, e
	}
	var apiAllowedNets []*net.IPNet
	if len(c.APIAllowedIPs) > 0 {
		apiAllowedNets, e = parseAllowedAPIAddrs(c.APIAllowedIPs)
		if e != nil {
			tcpAlt.Close()
			udpAlt.Close()
			tcp.Close()
			udp.Close()
			return nil, e
		}
	}
	var apiTLSCfg *tls.Config
	var apiCertSHA256 string
	var apiLn net.Listener
	if c.APIListen != "" {
		if c.APITLSCertFile != "" && c.APITLSKeyFile != "" {
			if _, e = EnsureAPITLSCert(c.APITLSCertFile, c.APITLSKeyFile, c.Nameserver, ""); e != nil {
				tcpAlt.Close()
				udpAlt.Close()
				tcp.Close()
				udp.Close()
				return nil, e
			}
			apiTLSCfg, apiCertSHA256, e = loadAPITLSConfig(c.APITLSCertFile, c.APITLSKeyFile)
			if e != nil {
				tcpAlt.Close()
				udpAlt.Close()
				tcp.Close()
				udp.Close()
				return nil, e
			}
		}
		apiLn, e = net.Listen("tcp", c.APIListen)
		if e != nil {
			tcpAlt.Close()
			udpAlt.Close()
			tcp.Close()
			udp.Close()
			return nil, e
		}
		if apiTLSCfg != nil {
			apiLn = tls.NewListener(apiLn, apiTLSCfg)
		}
	}
	maxPeers := c.MaxSessions * 2
	if maxPeers < 32 {
		maxPeers = 32
	}
	hub := newHub(maxPeers)
	listener, e := kcp.ServeConn(nil, 0, 0, hub)
	if e != nil {
		if apiLn != nil {
			apiLn.Close()
		}
		tcpAlt.Close()
		udpAlt.Close()
		tcp.Close()
		udp.Close()
		return nil, e
	}
	zone, _ := dns.ParseName(c.Domain)
	var dxZone dns.Name
	if c.DXDomain != "" {
		dxZone, _ = dns.ParseName(c.DXDomain)
	}
	ns, _ := dns.ParseName(c.Nameserver)
	var relay *hcRelay
	if c.HCRelayTarget != "" {
		hcZone, ze := dns.ParseName(c.EffectiveHCDomain())
		if ze != nil {
			listener.Close()
			hub.Close()
			if apiLn != nil {
				apiLn.Close()
			}
			tcpAlt.Close()
			udpAlt.Close()
			tcp.Close()
			udp.Close()
			return nil, ze
		}
		relay, e = newHCRelay(hcZone, c.HCRelayTarget, c.MaxQPS)
		if e != nil {
			listener.Close()
			hub.Close()
			if apiLn != nil {
				apiLn.Close()
			}
			tcpAlt.Close()
			udpAlt.Close()
			tcp.Close()
			udp.Close()
			return nil, e
		}
	}
	var hcVlessLn net.Listener
	if c.HCVlessListen != "" {
		hcVlessLn, e = net.Listen("tcp", c.HCVlessListen)
		if e != nil {
			if relay != nil {
				relay.Close()
			}
			listener.Close()
			hub.Close()
			if apiLn != nil {
				apiLn.Close()
			}
			tcpAlt.Close()
			udpAlt.Close()
			tcp.Close()
			udp.Close()
			return nil, e
		}
	}
	var ftRel *ftRelay
	if c.FTRelayTarget != "" {
		ftZone, ze := dns.ParseName(c.EffectiveFTDomain())
		if ze != nil {
			if hcVlessLn != nil {
				hcVlessLn.Close()
			}
			if relay != nil {
				relay.Close()
			}
			listener.Close()
			hub.Close()
			if apiLn != nil {
				apiLn.Close()
			}
			tcpAlt.Close()
			udpAlt.Close()
			tcp.Close()
			udp.Close()
			return nil, ze
		}
		ftRel, e = newFTRelay(ftZone, c.FTRelayTarget, c.MaxQPS)
		if e != nil {
			if hcVlessLn != nil {
				hcVlessLn.Close()
			}
			if relay != nil {
				relay.Close()
			}
			listener.Close()
			hub.Close()
			if apiLn != nil {
				apiLn.Close()
			}
			tcpAlt.Close()
			udpAlt.Close()
			tcp.Close()
			udp.Close()
			return nil, e
		}
	}
	var ftVlessLn net.Listener
	if c.FTVlessListen != "" {
		ftVlessLn, e = net.Listen("tcp", c.FTVlessListen)
		if e != nil {
			if ftRel != nil {
				ftRel.Close()
			}
			if hcVlessLn != nil {
				hcVlessLn.Close()
			}
			if relay != nil {
				relay.Close()
			}
			listener.Close()
			hub.Close()
			if apiLn != nil {
				apiLn.Close()
			}
			tcpAlt.Close()
			udpAlt.Close()
			tcp.Close()
			udp.Close()
			return nil, e
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		cfg:          c,
		zone:         zone,
		dxZone:       dxZone,
		nameserver:   ns,
		accounts:     accounts,
		noisePriv:    noisePriv,
		noisePub:     noisePub,
		pubKeyHex:    pubKeyHex,
		tlsCfg:       tlsCfg,
		apiListener:    apiLn,
		apiTLSCfg:      apiTLSCfg,
		apiCertSHA256:  apiCertSHA256,
		apiAllowedNets: apiAllowedNets,
		udp:          udp,
		udpAlt:       udpAlt,
		tcp:          tcp,
		tcpAlt:       tcpAlt,
		hcRelay:      relay,
		hcVlessLn:    hcVlessLn,
		ftRelay:      ftRel,
		ftVlessLn:    ftVlessLn,
		self:         addr.IP,
		hub:          hub,
		listener:     listener,
		ctx:          ctx,
		cancel:       cancel,
		jobs:         make(chan dnsJob, 16384),
		sessionSlots:  make(chan struct{}, c.MaxSessions),
		streamSlots:   make(chan struct{}, c.MaxStreams),
		tcpSlots:      make(chan struct{}, 8),
		hcStreamSlots: make(chan struct{}, c.MaxStreams),
		ftStreamSlots: make(chan struct{}, c.MaxStreams),
		sessions:     make(map[*smux.Session]bool),
		connections:  make(map[net.Conn]bool),
		kcpSessions:  make(map[*kcp.UDPSession]*peer),
	}
	var tuningPath, hcEnvPath, ftEnvPath, resEnvPath, statsPath string
	if strings.TrimSpace(c.AccountsFile) != "" {
		baseDir := filepath.Dir(strings.TrimSpace(c.AccountsFile))
		tuningPath = filepath.Join(baseDir, "tuning.json")
		hcEnvPath = filepath.Join(baseDir, "hc.env")
		ftEnvPath = filepath.Join(baseDir, "1ft.env")
		resEnvPath = filepath.Join(baseDir, "resources.env")
		statsPath = filepath.Join(baseDir, "server_stats.json")
	}
	s.tuning = NewTuningManager(tuningPath, hcEnvPath)
	s.ftTuning = NewOneFTTuningManager(ftEnvPath)
	s.resources = NewResourceManager(resEnvPath)
	s.statsStore = NewStatsStore(statsPath)
	s.loadPersistedStats()
	s.dial = s.dialPublic
	s.accounts.SetStaleChecker(func(cid turbotunnel.ClientID) bool {
		p := s.hub.get(cid, false)
		if p == nil {
			return true
		}
		last := p.last.Load()
		return last > 0 && time.Since(time.Unix(0, last)) > 12*time.Second
	})
	if apiLn != nil {
		s.apiServer = s.newAPIServer()
	}
	return s, nil
}

func (s *Server) Addr() string { return s.udp.LocalAddr().String() }

func (s *Server) AltAddr() string {
	if s.udpAlt != nil {
		return s.udpAlt.LocalAddr().String()
	}
	return ""
}

func (s *Server) APIAddr() string {
	if s.apiListener != nil {
		return s.apiListener.Addr().String()
	}
	return ""
}

func (s *Server) HCVlessAddr() string {
	if s.hcVlessLn != nil {
		return s.hcVlessLn.Addr().String()
	}
	return ""
}

func (s *Server) FTVlessAddr() string {
	if s.ftVlessLn != nil {
		return s.ftVlessLn.Addr().String()
	}
	return ""
}

func (s *Server) CurrentOneFTTuning() OneFTTuning {
	if s == nil || s.ftTuning == nil {
		return DefaultOneFTTuning()
	}
	return s.ftTuning.Current()
}


func (s *Server) CurrentTuning() RuntimeTuning {
	if s == nil || s.tuning == nil {
		return DefaultRuntimeTuning()
	}
	return s.tuning.Current()
}

func (s *Server) LiveKCPSessionCount() int {
	s.kcpSessionsMu.Lock()
	n := len(s.kcpSessions)
	s.kcpSessionsMu.Unlock()
	return n
}

func (s *Server) ApplyLiveTuning(rt RuntimeTuning) int {
	type pair struct {
		conn *kcp.UDPSession
		peer *peer
	}
	s.kcpSessionsMu.Lock()
	list := make([]pair, 0, len(s.kcpSessions))
	for kc, p := range s.kcpSessions {
		list = append(list, pair{conn: kc, peer: p})
	}
	s.kcpSessionsMu.Unlock()

	nc := 0
	if rt.KCPNoCongestion {
		nc = 1
	}
	for _, item := range list {
		win := s.cfg.Window
		if win <= 0 || win > rt.KCPWindow {
			win = rt.KCPWindow
		}
		if item.peer != nil && item.peer.isNoise.Load() && win > 4096 {
			win = 4096
		}
		item.conn.SetNoDelay(1, rt.KCPIntervalMs, 2, nc)
		item.conn.SetACKNoDelay(true)
		item.conn.SetWindowSize(win, win)
		if item.peer != nil && item.peer.authenticated.Load() {
			pb := int(item.peer.budget.Load())
			targetMTU := safeV42KCPMTU(pb, s.cfg.MaxUDP, rt.UDPCap, s.cfg.MTU())
			if !item.peer.isNoise.Load() && item.peer.deemMode.Load() {
				targetMTU = deemSafeKCPMTU(targetMTU, uint16(item.peer.deemQType.Load()))
			} else if !item.peer.deemMode.Load() {
				if qt := uint16(item.peer.lastQType.Load()); qt != 0 {
					targetMTU = maxDNSSafeKCPMTU(targetMTU, qt)
				}
			}
			curMTU := int(item.peer.kcpMTU.Load())
			// Only grow MTU live on active KCP sessions; reduced MTU applies cleanly on new sessions.
			if targetMTU > curMTU && item.conn.SetMtu(targetMTU) {
				item.peer.kcpMTU.Store(int32(targetMTU))
			}
		}
	}
	return len(list)
}


// syncDeemPeerMTU updates an active plain DeemXray KCP session's MTU when the peer
// switches QTYPE (e.g. from a capped single-name QTYPE back to full-capacity SPF/TXT/URI).
// Noise (MaxDNS), HC, and 1FTunnel peers are never touched.
func (s *Server) syncDeemPeerMTU(p *peer, qtype uint16) {
	if p == nil || p.isNoise.Load() {
		return
	}
	s.kcpSessionsMu.Lock()
	var targetConn *kcp.UDPSession
	for kc, kp := range s.kcpSessions {
		if kp == p {
			targetConn = kc
			break
		}
	}
	s.kcpSessionsMu.Unlock()
	if targetConn == nil {
		return
	}
	rt := s.CurrentTuning()
	pb := int(p.budget.Load())
	targetMTU := deemSafeKCPMTU(safeV42KCPMTU(pb, s.cfg.MaxUDP, rt.UDPCap, s.cfg.MTU()), qtype)
	curMTU := int(p.kcpMTU.Load())
	if targetMTU != curMTU && targetConn.SetMtu(targetMTU) {
		p.kcpMTU.Store(int32(targetMTU))
	}
}

// syncNonDeemPeerMTU updates an active non-.dx (MaxDNS 5.47) KCP session MTU when
// the peer switches QTYPE. DeemXray (.dx), HC, and 1FTunnel peers are never touched.
func (s *Server) syncNonDeemPeerMTU(p *peer, qtype uint16) {
	if p == nil || p.deemMode.Load() {
		return
	}
	s.kcpSessionsMu.Lock()
	var targetConn *kcp.UDPSession
	for kc, kp := range s.kcpSessions {
		if kp == p {
			targetConn = kc
			break
		}
	}
	s.kcpSessionsMu.Unlock()
	if targetConn == nil {
		return
	}
	rt := s.CurrentTuning()
	pb := int(p.budget.Load())
	targetMTU := maxDNSSafeKCPMTU(safeV42KCPMTU(pb, s.cfg.MaxUDP, rt.UDPCap, s.cfg.MTU()), qtype)
	curMTU := int(p.kcpMTU.Load())
	if targetMTU != curMTU && targetConn.SetMtu(targetMTU) {
		p.kcpMTU.Store(int32(targetMTU))
	}
}

func (s *Server) PublicKeyHex() string { return s.pubKeyHex }

func (s *Server) DXDomain() string {
	return s.cfg.EffectiveDXDomain()
}

func (s *Server) HCDomain() string {
	return s.cfg.EffectiveHCDomain()
}

func (s *Server) HCPublicKeyHex() string {
	if s.cfg.HCRelayTarget == "" {
		return ""
	}
	baseDir := "/etc/dns-vless-server"
	if s.cfg.PrivKeyFile != "" {
		baseDir = filepath.Dir(s.cfg.PrivKeyFile)
	}
	raw, err := os.ReadFile(filepath.Join(baseDir, "hc", "server.pub"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func (s *Server) FTDomain() string {
	return s.cfg.EffectiveFTDomain()
}

func (s *Server) FTPublicKeyHex() string {
	if s.cfg.FTRelayTarget == "" {
		return ""
	}
	baseDir := "/etc/dns-vless-server"
	if s.cfg.PrivKeyFile != "" {
		baseDir = filepath.Dir(s.cfg.PrivKeyFile)
	}
	raw, err := os.ReadFile(filepath.Join(baseDir, "1ft", "server.pub"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func (s *Server) setLastTLSErr(err error) {
	if err == nil {
		return
	}
	s.diagMu.Lock()
	s.lastTLSErr = err.Error()
	s.diagMu.Unlock()
}

func (s *Server) setLastWSErr(err error) {
	if err == nil {
		return
	}
	s.diagMu.Lock()
	s.lastWSErr = err.Error()
	s.diagMu.Unlock()
}

func (s *Server) setLastNoiseErr(err error) {
	if err == nil {
		return
	}
	s.diagMu.Lock()
	s.lastNoiseErr = err.Error()
	s.diagMu.Unlock()
}

func (s *Server) setLastAuthErr(err error) {
	if err == nil {
		return
	}
	s.diagMu.Lock()
	s.lastAuthErr = err.Error()
	s.diagMu.Unlock()
}

func (s *Server) setLastConnectErr(err error) {
	if err == nil {
		return
	}
	s.diagMu.Lock()
	s.lastConnectErr = err.Error()
	s.diagMu.Unlock()
}

func (s *Server) setLastDropReason(reason string) {
	if reason == "" {
		return
	}
	s.diagMu.Lock()
	s.lastDropReason = reason
	s.diagMu.Unlock()
}

func (s *Server) Diagnostics() map[string]any {
	s.diagMu.RLock()
	tlsErr := s.lastTLSErr
	wsErr := s.lastWSErr
	noiseErr := s.lastNoiseErr
	authErr := s.lastAuthErr
	connErr := s.lastConnectErr
	dropReason := s.lastDropReason
	s.diagMu.RUnlock()
	tlsMode := "self-signed"
	if s.cfg.TLSCertFile != "" {
		tlsMode = "custom-cert"
	}
	return map[string]any{
		"tlsMode":          tlsMode,
		"lastPeerBudget":   s.lastPeerBudget.Load(),
		"lastTLSError":     tlsErr,
		"lastWSError":      wsErr,
		"lastNoiseError":   noiseErr,
		"lastAuthError":    authErr,
		"lastConnectError": connErr,
		"lastDropReason":   dropReason,
	}
}

func (s *Server) Accounts() *AccountManager { return s.accounts }

func (s *Server) Snapshot() map[string]int64 {
	totalAcc, activeAcc, onlineSess := s.accounts.Stats()
	return map[string]int64{
		"dnsQueries":           s.stats.queries.Load(),
		"dnsAnswers":           s.stats.answers.Load(),
		"rateLimited":          s.stats.limited.Load(),
		"queueDrops":           s.hub.drops.Load(),
		"jobsPending":          int64(len(s.jobs)),
		"authenticatedStreams": s.stats.authOK.Load(),
		"authFailed":           s.stats.authFail.Load(),
		"limitRejected":        s.stats.limitReject.Load(),
		"quotaExceeded":        s.stats.quotaExceeded.Load(),
		"noiseSessionsOK":      s.stats.noiseOK.Load(),
		"noiseSessionsFailed":  s.stats.noiseFail.Load(),
		"tlsStreams":           s.stats.tlsOK.Load(),
		"tlsFailed":            s.stats.tlsFail.Load(),
		"wsStreams":            s.stats.wsOK.Load(),
		"wsFailed":             s.stats.wsFail.Load(),
		"muxStreams":           s.stats.mux.Load(),
		"droppedStreams":       s.stats.dropped.Load(),
		"dnsRedirected":        s.stats.dnsRedirected.Load(),
		"tcpStreams":           s.stats.tcp.Load(),
		"udpStreams":           s.stats.udp.Load(),
		"udpTX":                s.stats.udpTX.Load(),
		"udpRX":                s.stats.udpRX.Load(),
		"txBytes":              s.stats.tx.Load(),
		"rxBytes":              s.stats.rx.Load(),
		"connectFailed":        s.stats.connectFail.Load(),
		"totalAccounts":        totalAcc,
		"activeAccounts":       activeAcc,
		"onlineSessions":       onlineSess,
		"hcRelayQueries":       s.hcRelayQueries(),
		"hcRelayAnswers":       s.hcRelayAnswers(),
		"hcRelayDrops":         s.hcRelayDrops(),
		"hcLocalStreams":       s.stats.hcLocalOK.Load(),
		"ftRelayQueries":       s.ftRelayQueries(),
		"ftRelayAnswers":       s.ftRelayAnswers(),
		"ftRelayDrops":         s.ftRelayDrops(),
		"ftLocalStreams":       s.stats.ftLocalOK.Load(),
	}
}

func (s *Server) hcRelayQueries() int64 {
	if s.hcRelay == nil {
		return 0
	}
	return clampNonNeg(s.hcStatsOffset.queries.Load() + s.hcRelay.queries.Load())
}

func (s *Server) hcRelayAnswers() int64 {
	if s.hcRelay == nil {
		return 0
	}
	return clampNonNeg(s.hcStatsOffset.answers.Load() + s.hcRelay.answers.Load())
}

func (s *Server) hcRelayDrops() int64 {
	if s.hcRelay == nil {
		return 0
	}
	return clampNonNeg(s.hcStatsOffset.drops.Load() + s.hcRelay.drops.Load())
}

func (s *Server) ftRelayQueries() int64 {
	if s.ftRelay == nil {
		return 0
	}
	return clampNonNeg(s.ftStatsOffset.queries.Load() + s.ftRelay.queries.Load())
}

func (s *Server) ftRelayAnswers() int64 {
	if s.ftRelay == nil {
		return 0
	}
	return clampNonNeg(s.ftStatsOffset.answers.Load() + s.ftRelay.answers.Load())
}

func (s *Server) ftRelayDrops() int64 {
	if s.ftRelay == nil {
		return 0
	}
	return clampNonNeg(s.ftStatsOffset.drops.Load() + s.ftRelay.drops.Load())
}

func (s *Server) Close() {
	s.shutdown.Do(func() {
		s.cancel()
		if s.apiServer != nil {
			_ = s.apiServer.Close()
		} else if s.apiListener != nil {
			_ = s.apiListener.Close()
		}
		s.udp.Close()
		s.udpAlt.Close()
		s.tcp.Close()
		s.tcpAlt.Close()
		if s.hcRelay != nil {
			s.hcRelay.Close()
		}
		if s.hcVlessLn != nil {
			_ = s.hcVlessLn.Close()
		}
		if s.ftRelay != nil {
			s.ftRelay.Close()
		}
		if s.ftVlessLn != nil {
			_ = s.ftVlessLn.Close()
		}
		s.listener.Close()
		s.hub.Close()
		s.sessionsMu.Lock()
		for session := range s.sessions {
			session.Close()
		}
		s.sessionsMu.Unlock()
		s.connectionsMu.Lock()
		for c := range s.connections {
			c.Close()
		}
		s.connectionsMu.Unlock()
		if s.accounts != nil {
			_ = s.accounts.Save()
		}
		_ = s.SaveStats(false)
	})
}

func (s *Server) Run(ctx context.Context) error {
	go func() {
		select {
		case <-ctx.Done():
			s.Close()
		case <-s.ctx.Done():
		}
	}()
	s.wg.Add(7 + s.cfg.Workers)
	go func() { defer s.wg.Done(); s.readUDP(s.udp) }()
	go func() { defer s.wg.Done(); s.readUDP(s.udpAlt) }()
	go func() { defer s.wg.Done(); s.acceptTCP(s.tcp) }()
	go func() { defer s.wg.Done(); s.acceptTCP(s.tcpAlt) }()
	go func() { defer s.wg.Done(); s.acceptKCP() }()
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				s.rate.Store(0)
				if s.hcRelay != nil {
					s.hcRelay.ResetRate()
				}
				if s.ftRelay != nil {
					s.ftRelay.ResetRate()
				}
			}
		}
	}()
	go func() {
		defer s.wg.Done()
		enforceTicker := time.NewTicker(5 * time.Second)
		saveTicker := time.NewTicker(15 * time.Second)
		defer enforceTicker.Stop()
		defer saveTicker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-enforceTicker.C:
				s.accounts.EnforceAll()
			case <-saveTicker.C:
				if s.accounts.ConsumeDirty() {
					_ = s.accounts.Save()
				}
				_ = s.SaveStats(false)
			}
		}
	}()
	if s.apiServer != nil && s.apiListener != nil {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			_ = s.apiServer.Serve(s.apiListener)
		}()
	}
	if s.hcRelay != nil {
		s.hcRelay.Start(s.ctx, &s.wg)
	}
	if s.hcVlessLn != nil {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.acceptLocalVLESS(s.hcVlessLn)
		}()
	}
	if s.ftRelay != nil {
		s.ftRelay.Start(s.ctx, &s.wg)
	}
	if s.ftVlessLn != nil {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.acceptLocalVLESS1FT(s.ftVlessLn)
		}()
	}
	for i := 0; i < s.cfg.Workers; i++ {
		go func() {
			defer s.wg.Done()
			for {
				select {
				case <-s.ctx.Done():
					return
				case job := <-s.jobs:
					if b := s.response(job.data, false); b != nil {
						if _, e := job.sock.WriteTo(b, job.addr); e == nil {
							s.stats.answers.Add(1)
						}
					}
				}
			}
		}()
	}
	<-s.ctx.Done()
	s.Close()
	s.wg.Wait()
	return nil
}

func (s *Server) allowQuery() bool {
	s.stats.queries.Add(1)
	if s.rate.Add(1) > int64(s.cfg.MaxQPS) {
		s.stats.limited.Add(1)
		return false
	}
	return true
}

func (s *Server) readUDP(sock *net.UDPConn) {
	b := make([]byte, 4097)
	for {
		n, addr, e := sock.ReadFrom(b)
		if e != nil {
			return
		}
		if n > 4096 {
			continue
		}
		if s.hcRelay != nil && s.hcRelay.MatchesQuery(b[:n]) {
			s.hcRelay.Enqueue(append([]byte(nil), b[:n]...), addr, sock)
			continue
		}
		if s.ftRelay != nil && s.ftRelay.MatchesQuery(b[:n]) {
			s.ftRelay.Enqueue(append([]byte(nil), b[:n]...), addr, sock)
			continue
		}
		if !s.allowQuery() {
			continue
		}
		job := dnsJob{append([]byte(nil), b[:n]...), addr, sock}
		select {
		case s.jobs <- job:
		case <-s.ctx.Done():
			return
		default:
			s.hub.drops.Add(1)
		}
	}
}

func (s *Server) acceptTCP(l net.Listener) {
	for {
		conn, e := l.Accept()
		if e != nil {
			return
		}
		select {
		case s.tcpSlots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		s.connectionsMu.Lock()
		if s.ctx.Err() != nil {
			s.connectionsMu.Unlock()
			conn.Close()
			<-s.tcpSlots
			return
		}
		s.connections[conn] = true
		s.connectionsMu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() {
				conn.Close()
				<-s.tcpSlots
				s.connectionsMu.Lock()
				delete(s.connections, conn)
				s.connectionsMu.Unlock()
			}()
			for {
				conn.SetDeadline(time.Now().Add(15 * time.Second))
				var h [2]byte
				if _, e := io.ReadFull(conn, h[:]); e != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(h[:]))
				if n < 12 || n > 4096 {
					return
				}
				b := make([]byte, n)
				if _, e := io.ReadFull(conn, b); e != nil {
					return
				}
				var answer []byte
				relayed := false
				if s.hcRelay != nil && s.hcRelay.MatchesQuery(b) {
					answer = s.hcRelay.ExchangeTCP(s.ctx, b)
					relayed = true
				} else if s.ftRelay != nil && s.ftRelay.MatchesQuery(b) {
					answer = s.ftRelay.ExchangeTCP(s.ctx, b)
					relayed = true
				} else {
					if !s.allowQuery() {
						return
					}
					answer = s.response(b, true)
				}
				if len(answer) == 0 {
					return
				}
				frame := append([]byte{byte(len(answer) >> 8), byte(len(answer))}, answer...)
				if _, e := conn.Write(frame); e != nil {
					return
				}
				if !relayed {
					s.stats.answers.Add(1)
				}
			}
		}()
	}
}

func (s *Server) acceptKCP() {
	for {
		conn, e := s.listener.AcceptKCP()
		if e != nil {
			return
		}
		select {
		case s.sessionSlots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		id, ok := conn.RemoteAddr().(turbotunnel.ClientID)
		if !ok {
			conn.Close()
			<-s.sessionSlots
			continue
		}
		p := s.hub.get(id, false)
		if p == nil {
			conn.Close()
			<-s.sessionSlots
			continue
		}
		rtInit := s.CurrentTuning()
		initWin := s.cfg.Window
		if initWin > rtInit.KCPWindow {
			initWin = rtInit.KCPWindow
		}
		initNC := 0
		if rtInit.KCPNoCongestion {
			initNC = 1
		}
		conn.SetStreamMode(true)
		conn.SetNoDelay(1, rtInit.KCPIntervalMs, 2, initNC)
		conn.SetWindowSize(initWin, initWin)
		conn.SetACKNoDelay(true)
		initMTU := s.cfg.MTU()
		if p.deemMode.Load() {
			initMTU = deemSafeKCPMTU(initMTU, uint16(p.deemQType.Load()))
		} else if qt := uint16(p.lastQType.Load()); qt != 0 {
			initMTU = maxDNSSafeKCPMTU(initMTU, qt)
		}
		if !conn.SetMtu(initMTU) {
			conn.Close()
			<-s.sessionSlots
			continue
		}
		p.kcpMTU.Store(int32(initMTU))

		// Handle protocol auto-detection (Plain Mode 2 vs Noise PublicKey) in a goroutine
		// so a slow client never blocks AcceptKCP for other users.
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() {
				conn.Close()
				<-s.sessionSlots
			}()

			s.connectionsMu.Lock()
			if s.ctx.Err() != nil {
				s.connectionsMu.Unlock()
				return
			}
			s.connections[conn] = true
			s.connectionsMu.Unlock()
			s.kcpSessionsMu.Lock()
			s.kcpSessions[conn] = p
			s.kcpSessionsMu.Unlock()
			defer func() {
				s.kcpSessionsMu.Lock()
				delete(s.kcpSessions, conn)
				s.kcpSessionsMu.Unlock()
				s.connectionsMu.Lock()
				delete(s.connections, conn)
				s.connectionsMu.Unlock()
			}()

			sessionConn, smuxVer, isNoise, negErr := s.negotiateSessionConn(conn, p)
			if negErr != nil {
				if isNoise {
					s.stats.noiseFail.Add(1)
					s.setLastNoiseErr(negErr)
				}
				return
			}
			pb := int(p.budget.Load())
			if pb > 0 {
				s.lastPeerBudget.Store(int64(pb))
			}
			rt := s.CurrentTuning()
			nc := 0
			if rt.KCPNoCongestion {
				nc = 1
			}
			if isNoise {
				s.stats.noiseOK.Add(1)
				p.authenticated.Store(true)
				p.isNoise.Store(true)
				noiseWin := s.cfg.Window
				if noiseWin > rt.KCPWindow {
					noiseWin = rt.KCPWindow
				}
				if noiseWin > 4096 {
					noiseWin = 4096
				}
				conn.SetNoDelay(1, rt.KCPIntervalMs, 2, nc)
				conn.SetACKNoDelay(true)
				conn.SetWindowSize(noiseWin, noiseWin)
			} else {
				plainWin := s.cfg.Window
				if plainWin > rt.KCPWindow {
					plainWin = rt.KCPWindow
				}
				conn.SetNoDelay(1, rt.KCPIntervalMs, 2, nc)
				conn.SetACKNoDelay(true)
				conn.SetWindowSize(plainWin, plainWin)
			}
			// Exact v4.1-strict MTU logic: keep full 480B MTU on 1232B resolvers; only reduce
			// if resolver EDNS0 budget or admin UDP Cap forces safeMTU < cfg.MTU().
			targetMTU := safeV42KCPMTU(pb, s.cfg.MaxUDP, rt.UDPCap, s.cfg.MTU())
			if !isNoise && p.deemMode.Load() {
				targetMTU = deemSafeKCPMTU(targetMTU, uint16(p.deemQType.Load()))
			} else if !p.deemMode.Load() {
				if qt := uint16(p.lastQType.Load()); qt != 0 {
					targetMTU = maxDNSSafeKCPMTU(targetMTU, qt)
				}
			}
			if targetMTU != initMTU && conn.SetMtu(targetMTU) {
				p.kcpMTU.Store(int32(targetMTU))
			}

			cfg := smux.DefaultConfig()
			cfg.Version = smuxVer
			cfg.KeepAliveInterval = 10 * time.Second
			cfg.KeepAliveTimeout = 90 * time.Second
			if isNoise {
				// Exact v4.1-strict Noise smux settings (default 2 KB frames, 4 MB recv, 256 KB stream).
				fs := rt.SmuxFrameSize
				if fs < 1 {
					fs = DefaultSmuxFrameSize
				} else if fs > 65535 {
					fs = 65535
				}
				cfg.MaxFrameSize = fs
				cfg.MaxReceiveBuffer = 4 * 1024 * 1024
				cfg.MaxStreamBuffer = 256 * 1024
			} else {
				// Exact v4.1-strict Plain Mode 2 (DeemXray / DnsVlessLite) smux settings.
				cfg.MaxReceiveBuffer = 8 * 1024 * 1024
				cfg.MaxStreamBuffer = 1024 * 1024
			}
			session, e := smux.Server(sessionConn, cfg)
			if e != nil {
				return
			}

			s.sessionsMu.Lock()
			if s.ctx.Err() != nil {
				s.sessionsMu.Unlock()
				session.Close()
				return
			}
			s.sessions[session] = true
			s.sessionsMu.Unlock()

			var vlessSess *vlessSessionState
			if !isNoise {
				vlessSess = newVLESSSessionState()
			}
			authenticated := make(chan struct{})
			var once sync.Once
			authenticate := func() { once.Do(func() { close(authenticated) }) }
			sessionDone := make(chan struct{})
			defer func() {
				vlessSess.Close()
				close(sessionDone)
				authenticate()
				s.accounts.ReleaseSession(session)
				session.Close()
				s.sessionsMu.Lock()
				delete(s.sessions, session)
				s.sessionsMu.Unlock()
			}()

			go func() {
				authTimeout := 20 * time.Second
				if isNoise {
					authTimeout = 60 * time.Second
				}
				timer := time.NewTimer(authTimeout)
				defer timer.Stop()
				select {
				case <-authenticated:
				case <-timer.C:
					session.Close()
					return
				case <-sessionDone:
					return
				case <-s.ctx.Done():
					return
				}

				// Peer inactivity watchdog (exact v4.1): check every 10s and tolerate up to 120s
				// of DNS silence on mobile resolvers before closing the session.
				idleCheck := time.NewTicker(10 * time.Second)
				defer idleCheck.Stop()
				for {
					select {
					case <-sessionDone:
						return
					case <-s.ctx.Done():
						return
					case <-idleCheck.C:
						last := p.last.Load()
						if last > 0 && time.Since(time.Unix(0, last)) > 120*time.Second {
							session.Close()
							return
						}
					}
				}
			}()

			for {
				stream, e := session.AcceptStream()
				if e != nil {
					return
				}
				select {
				case s.streamSlots <- struct{}{}:
				default:
					stream.Close()
					continue
				}
				s.wg.Add(1)
				go func() {
					defer s.wg.Done()
					defer func() { <-s.streamSlots }()
					s.handleStreamWithSession(stream, session, id, p, authenticate, vlessSess)
				}()
			}
		}()
	}
}

// safeV42KCPMTU reproduces exact v4.1-strict MTU selection: keeps cfg.MTU() (480B on
// 1232B configs) unless the peer's EDNS0 budget or an explicit admin udpCap (<1232)
// leaves less than cfg.MTU() + 320 bytes.
func safeV42KCPMTU(peerBudget, maxUDP, udpCap, cfgMTU int) int {
	eff := peerBudget
	if eff <= 0 {
		eff = maxUDP
	}
	if maxUDP <= 1232 && udpCap > 0 && udpCap < 1232 && eff > udpCap {
		eff = udpCap
	}
	safeMTU := eff - 320
	if safeMTU < 160 {
		safeMTU = 160
	}
	if safeMTU < cfgMTU {
		return safeMTU
	}
	return cfgMTU
}
