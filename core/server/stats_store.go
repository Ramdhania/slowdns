package server

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// PersistedStats stores cumulative server telemetry counters so statistics
// survive `dns-vlessctl update`, service restarts, and VPS reboots.
type PersistedStats struct {
	DNSQueries           int64  `json:"dnsQueries"`
	DNSAnswers           int64  `json:"dnsAnswers"`
	RateLimited          int64  `json:"rateLimited"`
	QueueDrops           int64  `json:"queueDrops"`
	AuthenticatedStreams int64  `json:"authenticatedStreams"`
	AuthFailed           int64  `json:"authFailed"`
	LimitRejected        int64  `json:"limitRejected"`
	QuotaExceeded        int64  `json:"quotaExceeded"`
	NoiseSessionsOK      int64  `json:"noiseSessionsOK"`
	NoiseSessionsFailed  int64  `json:"noiseSessionsFailed"`
	TLSStreams           int64  `json:"tlsStreams"`
	TLSFailed            int64  `json:"tlsFailed"`
	WSStreams            int64  `json:"wsStreams"`
	WSFailed             int64  `json:"wsFailed"`
	MuxStreams           int64  `json:"muxStreams"`
	DroppedStreams       int64  `json:"droppedStreams"`
	DNSRedirected        int64  `json:"dnsRedirected"`
	TCPStreams           int64  `json:"tcpStreams"`
	UDPStreams           int64  `json:"udpStreams"`
	UDPTX                int64  `json:"udpTX"`
	UDPRX                int64  `json:"udpRX"`
	TXBytes              int64  `json:"txBytes"`
	RXBytes              int64  `json:"rxBytes"`
	ConnectFailed        int64  `json:"connectFailed"`
	HCRelayQueries       int64  `json:"hcRelayQueries"`
	HCRelayAnswers       int64  `json:"hcRelayAnswers"`
	HCRelayDrops         int64  `json:"hcRelayDrops"`
	HCLocalStreams       int64  `json:"hcLocalStreams"`
	FTRelayQueries       int64  `json:"ftRelayQueries"`
	FTRelayAnswers       int64  `json:"ftRelayAnswers"`
	FTRelayDrops         int64  `json:"ftRelayDrops"`
	FTLocalStreams       int64  `json:"ftLocalStreams"`
	ResetAt              string `json:"resetAt,omitempty"`
	UpdatedAt            string `json:"updatedAt,omitempty"`
}

func (p PersistedStats) withoutTimestamps() PersistedStats {
	p.UpdatedAt = ""
	return p
}

func clampNonNeg(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

// StatsStore handles atomic, change-aware persistence of server_stats.json.
type StatsStore struct {
	mu        sync.Mutex
	filePath  string
	resetAt   string
	lastSaved PersistedStats
	hasSaved  bool
}

func NewStatsStore(filePath string) *StatsStore {
	return &StatsStore{
		filePath: strings.TrimSpace(filePath),
	}
}

func (s *Server) StatsPersisted() bool {
	return s != nil && s.statsStore != nil && s.statsStore.filePath != ""
}

func (s *Server) StatsResetAt() string {
	if s == nil || s.statsStore == nil {
		return ""
	}
	s.statsStore.mu.Lock()
	defer s.statsStore.mu.Unlock()
	return s.statsStore.resetAt
}

func (s *Server) hcRelayTotalQueries() int64 {
	v := s.hcStatsOffset.queries.Load()
	if s.hcRelay != nil {
		v += s.hcRelay.queries.Load()
	}
	return clampNonNeg(v)
}

func (s *Server) hcRelayTotalAnswers() int64 {
	v := s.hcStatsOffset.answers.Load()
	if s.hcRelay != nil {
		v += s.hcRelay.answers.Load()
	}
	return clampNonNeg(v)
}

func (s *Server) hcRelayTotalDrops() int64 {
	v := s.hcStatsOffset.drops.Load()
	if s.hcRelay != nil {
		v += s.hcRelay.drops.Load()
	}
	return clampNonNeg(v)
}

func (s *Server) ftRelayTotalQueries() int64 {
	v := s.ftStatsOffset.queries.Load()
	if s.ftRelay != nil {
		v += s.ftRelay.queries.Load()
	}
	return clampNonNeg(v)
}

func (s *Server) ftRelayTotalAnswers() int64 {
	v := s.ftStatsOffset.answers.Load()
	if s.ftRelay != nil {
		v += s.ftRelay.answers.Load()
	}
	return clampNonNeg(v)
}

func (s *Server) ftRelayTotalDrops() int64 {
	v := s.ftStatsOffset.drops.Load()
	if s.ftRelay != nil {
		v += s.ftRelay.drops.Load()
	}
	return clampNonNeg(v)
}

func (s *Server) collectPersistedStatsLocked() PersistedStats {
	var qDrops int64
	if s.hub != nil {
		qDrops = clampNonNeg(s.hub.drops.Load())
	}
	var resetAt string
	if s.statsStore != nil {
		resetAt = s.statsStore.resetAt
	}
	return PersistedStats{
		DNSQueries:           clampNonNeg(s.stats.queries.Load()),
		DNSAnswers:           clampNonNeg(s.stats.answers.Load()),
		RateLimited:          clampNonNeg(s.stats.limited.Load()),
		QueueDrops:           qDrops,
		AuthenticatedStreams: clampNonNeg(s.stats.authOK.Load()),
		AuthFailed:           clampNonNeg(s.stats.authFail.Load()),
		LimitRejected:        clampNonNeg(s.stats.limitReject.Load()),
		QuotaExceeded:        clampNonNeg(s.stats.quotaExceeded.Load()),
		NoiseSessionsOK:      clampNonNeg(s.stats.noiseOK.Load()),
		NoiseSessionsFailed:  clampNonNeg(s.stats.noiseFail.Load()),
		TLSStreams:           clampNonNeg(s.stats.tlsOK.Load()),
		TLSFailed:            clampNonNeg(s.stats.tlsFail.Load()),
		WSStreams:            clampNonNeg(s.stats.wsOK.Load()),
		WSFailed:             clampNonNeg(s.stats.wsFail.Load()),
		MuxStreams:           clampNonNeg(s.stats.mux.Load()),
		DroppedStreams:       clampNonNeg(s.stats.dropped.Load()),
		DNSRedirected:        clampNonNeg(s.stats.dnsRedirected.Load()),
		TCPStreams:           clampNonNeg(s.stats.tcp.Load()),
		UDPStreams:           clampNonNeg(s.stats.udp.Load()),
		UDPTX:                clampNonNeg(s.stats.udpTX.Load()),
		UDPRX:                clampNonNeg(s.stats.udpRX.Load()),
		TXBytes:              clampNonNeg(s.stats.tx.Load()),
		RXBytes:              clampNonNeg(s.stats.rx.Load()),
		ConnectFailed:        clampNonNeg(s.stats.connectFail.Load()),
		HCRelayQueries:       s.hcRelayTotalQueries(),
		HCRelayAnswers:       s.hcRelayTotalAnswers(),
		HCRelayDrops:         s.hcRelayTotalDrops(),
		HCLocalStreams:       clampNonNeg(s.stats.hcLocalOK.Load()),
		FTRelayQueries:       s.ftRelayTotalQueries(),
		FTRelayAnswers:       s.ftRelayTotalAnswers(),
		FTRelayDrops:         s.ftRelayTotalDrops(),
		FTLocalStreams:       clampNonNeg(s.stats.ftLocalOK.Load()),
		ResetAt:              resetAt,
	}
}

func (s *Server) loadPersistedStats() {
	if s == nil || s.statsStore == nil || s.statsStore.filePath == "" {
		return
	}
	s.statsStore.mu.Lock()
	defer s.statsStore.mu.Unlock()

	raw, err := os.ReadFile(s.statsStore.filePath)
	if err != nil {
		return
	}
	var ps PersistedStats
	if err := json.Unmarshal(raw, &ps); err != nil {
		return
	}

	s.stats.queries.Store(clampNonNeg(ps.DNSQueries))
	s.stats.answers.Store(clampNonNeg(ps.DNSAnswers))
	s.stats.limited.Store(clampNonNeg(ps.RateLimited))
	if s.hub != nil {
		s.hub.drops.Store(clampNonNeg(ps.QueueDrops))
	}
	s.stats.authOK.Store(clampNonNeg(ps.AuthenticatedStreams))
	s.stats.authFail.Store(clampNonNeg(ps.AuthFailed))
	s.stats.limitReject.Store(clampNonNeg(ps.LimitRejected))
	s.stats.quotaExceeded.Store(clampNonNeg(ps.QuotaExceeded))
	s.stats.noiseOK.Store(clampNonNeg(ps.NoiseSessionsOK))
	s.stats.noiseFail.Store(clampNonNeg(ps.NoiseSessionsFailed))
	s.stats.tlsOK.Store(clampNonNeg(ps.TLSStreams))
	s.stats.tlsFail.Store(clampNonNeg(ps.TLSFailed))
	s.stats.wsOK.Store(clampNonNeg(ps.WSStreams))
	s.stats.wsFail.Store(clampNonNeg(ps.WSFailed))
	s.stats.mux.Store(clampNonNeg(ps.MuxStreams))
	s.stats.dropped.Store(clampNonNeg(ps.DroppedStreams))
	s.stats.dnsRedirected.Store(clampNonNeg(ps.DNSRedirected))
	s.stats.tcp.Store(clampNonNeg(ps.TCPStreams))
	s.stats.udp.Store(clampNonNeg(ps.UDPStreams))
	s.stats.udpTX.Store(clampNonNeg(ps.UDPTX))
	s.stats.udpRX.Store(clampNonNeg(ps.UDPRX))
	s.stats.tx.Store(clampNonNeg(ps.TXBytes))
	s.stats.rx.Store(clampNonNeg(ps.RXBytes))
	s.stats.connectFail.Store(clampNonNeg(ps.ConnectFailed))
	s.stats.hcLocalOK.Store(clampNonNeg(ps.HCLocalStreams))

	// Load HC relay baseline into offset counters so hc_relay.go remains untouched.
	s.hcStatsOffset.queries.Store(clampNonNeg(ps.HCRelayQueries))
	s.hcStatsOffset.answers.Store(clampNonNeg(ps.HCRelayAnswers))
	s.hcStatsOffset.drops.Store(clampNonNeg(ps.HCRelayDrops))
	s.stats.ftLocalOK.Store(clampNonNeg(ps.FTLocalStreams))
	s.ftStatsOffset.queries.Store(clampNonNeg(ps.FTRelayQueries))
	s.ftStatsOffset.answers.Store(clampNonNeg(ps.FTRelayAnswers))
	s.ftStatsOffset.drops.Store(clampNonNeg(ps.FTRelayDrops))

	s.statsStore.resetAt = strings.TrimSpace(ps.ResetAt)
	s.statsStore.lastSaved = s.collectPersistedStatsLocked().withoutTimestamps()
	s.statsStore.hasSaved = true
}

// SaveStats persists cumulative server stats atomically to server_stats.json.
// When force is false, disk writes are skipped if no counter has changed since last save.
func (s *Server) SaveStats(force bool) error {
	if s == nil || s.statsStore == nil || s.statsStore.filePath == "" {
		return nil
	}
	s.statsStore.mu.Lock()
	defer s.statsStore.mu.Unlock()

	cur := s.collectPersistedStatsLocked()
	norm := cur.withoutTimestamps()
	if !force && s.statsStore.hasSaved && norm == s.statsStore.lastSaved {
		return nil
	}
	// Avoid writing an all-zero file before any traffic or explicit reset occurs.
	if !force && !s.statsStore.hasSaved && norm == (PersistedStats{}) {
		return nil
	}
	cur.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	data, err := json.MarshalIndent(cur, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := writeFileAtomic(s.statsStore.filePath, data, 0o640); err != nil {
		return fmt.Errorf("save server_stats.json: %w", err)
	}
	s.statsStore.lastSaved = norm
	s.statsStore.hasSaved = true
	return nil
}

// ResetStats resets all cumulative telemetry counters to 0 (without touching
// accounts, per-account quota usage, active sessions, or HTTP Custom relay).
func (s *Server) ResetStats() error {
	if s == nil {
		return nil
	}
	if s.statsStore != nil {
		s.statsStore.mu.Lock()
		defer s.statsStore.mu.Unlock()
	}

	s.stats.queries.Store(0)
	s.stats.answers.Store(0)
	s.stats.limited.Store(0)
	if s.hub != nil {
		s.hub.drops.Store(0)
	}
	s.stats.authOK.Store(0)
	s.stats.authFail.Store(0)
	s.stats.limitReject.Store(0)
	s.stats.quotaExceeded.Store(0)
	s.stats.noiseOK.Store(0)
	s.stats.noiseFail.Store(0)
	s.stats.tlsOK.Store(0)
	s.stats.tlsFail.Store(0)
	s.stats.wsOK.Store(0)
	s.stats.wsFail.Store(0)
	s.stats.mux.Store(0)
	s.stats.dropped.Store(0)
	s.stats.dnsRedirected.Store(0)
	s.stats.tcp.Store(0)
	s.stats.udp.Store(0)
	s.stats.udpTX.Store(0)
	s.stats.udpRX.Store(0)
	s.stats.tx.Store(0)
	s.stats.rx.Store(0)
	s.stats.connectFail.Store(0)
	s.stats.hcLocalOK.Store(0)

	// Re-baseline HC relay offsets against current in-memory hcRelay atomics so
	// hcRelayQueries/Answers/Drops immediately read 0 without touching hc_relay.go.
	if s.hcRelay != nil {
		s.hcStatsOffset.queries.Store(-s.hcRelay.queries.Load())
		s.hcStatsOffset.answers.Store(-s.hcRelay.answers.Load())
		s.hcStatsOffset.drops.Store(-s.hcRelay.drops.Load())
	} else {
		s.hcStatsOffset.queries.Store(0)
		s.hcStatsOffset.answers.Store(0)
		s.hcStatsOffset.drops.Store(0)
	}
	s.stats.ftLocalOK.Store(0)
	if s.ftRelay != nil {
		s.ftStatsOffset.queries.Store(-s.ftRelay.queries.Load())
		s.ftStatsOffset.answers.Store(-s.ftRelay.answers.Load())
		s.ftStatsOffset.drops.Store(-s.ftRelay.drops.Load())
	} else {
		s.ftStatsOffset.queries.Store(0)
		s.ftStatsOffset.answers.Store(0)
		s.ftStatsOffset.drops.Store(0)
	}

	if s.statsStore == nil {
		return nil
	}
	s.statsStore.resetAt = time.Now().UTC().Format(time.RFC3339)
	if s.statsStore.filePath == "" {
		return nil
	}
	cur := s.collectPersistedStatsLocked()
	cur.UpdatedAt = s.statsStore.resetAt
	data, err := json.MarshalIndent(cur, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := writeFileAtomic(s.statsStore.filePath, data, 0o640); err != nil {
		return fmt.Errorf("reset server_stats.json: %w", err)
	}
	s.statsStore.lastSaved = cur.withoutTimestamps()
	s.statsStore.hasSaved = true
	return nil
}
