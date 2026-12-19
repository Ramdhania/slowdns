package server

import (
	"crypto/rand"
	"dnsvlesslite/turbotunnel"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/smux"
)

const (
	BytesPerGB int64   = 1024 * 1024 * 1024
	MaxQuotaGB float64 = 1048576 // 1 PB upper bound to prevent int64 overflow
)

var (
	ErrAuthInvalid     = errors.New("invalid account uuid")
	ErrAccountDisabled = errors.New("account disabled")
	ErrAccountExpired  = errors.New("account expired")
	ErrQuotaExceeded   = errors.New("account quota exceeded")
	ErrIPLimitExceeded = errors.New("account ip/session limit exceeded")
	ErrSessionConflict = errors.New("session already bound to another account")
	ErrAccountNotFound = errors.New("account not found")
	ErrAccountExists   = errors.New("account name or uuid already exists")
)

type AccountRecord struct {
	UUID               string    `json:"uuid"`
	Name               string    `json:"name"`
	CreatedAt          time.Time `json:"createdAt"`
	ExpiresAt          time.Time `json:"expiresAt"`
	PausedRemainingSec int64     `json:"pausedRemainingSec,omitempty"`
	MaxIP              int       `json:"maxIP"`
	QuotaBytes         int64     `json:"quotaBytes"`
	UsedBytes          int64     `json:"usedBytes"`
	Enabled            bool      `json:"enabled"`
}

type AccountView struct {
	UUID               string    `json:"uuid"`
	Name               string    `json:"name"`
	CreatedAt          time.Time `json:"createdAt"`
	ExpiresAt          time.Time `json:"expiresAt"`
	Expired            bool      `json:"expired"`
	Paused             bool      `json:"paused,omitempty"`
	PausedRemainingSec int64     `json:"pausedRemainingSec,omitempty"`
	DaysLeft           float64   `json:"daysLeft"`
	MaxIP              int       `json:"maxIP"`
	ActiveSessions     int       `json:"activeSessions"`
	QuotaBytes         int64     `json:"quotaBytes"`
	QuotaGB            float64   `json:"quotaGB"`
	UsedBytes          int64     `json:"usedBytes"`
	UsedGB             float64   `json:"usedGB"`
	QuotaExceeded      bool      `json:"quotaExceeded"`
	Enabled            bool      `json:"enabled"`
	Status             string    `json:"status"`
}

type liveAccount struct {
	mu                 sync.RWMutex
	rawUUID            [16]byte
	uuid               string
	name               string
	createdAt          time.Time
	expiresAt          time.Time
	pausedRemainingSec int64
	maxIP              int
	quotaBytes         atomic.Int64
	usedBytes          atomic.Int64
	enabled            atomic.Bool
}

type accountFilePayload struct {
	AllPaused bool            `json:"allPaused,omitempty"`
	Accounts  []AccountRecord `json:"accounts"`
}

type AccountManager struct {
	mu       sync.RWMutex
	saveMu   sync.Mutex
	filePath string
	byRaw    map[[16]byte]*liveAccount
	byUUID   map[string]*liveAccount
	byName   map[string]*liveAccount

	// Lock ordering rule: NEVER acquire mu while holding sessMu.
	sessMu       sync.Mutex
	sessByAcc    map[string]map[*smux.Session]turbotunnel.ClientID
	accBySess    map[*smux.Session]string
	localByAcc   map[string]map[net.Conn]struct{}
	accByLocal   map[net.Conn]string
	staleChecker func(turbotunnel.ClientID) bool

	allPaused atomic.Bool
	dirty     atomic.Bool
}

func (m *AccountManager) IsAllPaused() bool {
	return m.allPaused.Load()
}

// SetStaleChecker registers a callback that reports whether a ClientID has stopped
// sending DNS polls (stale/disconnected) so reconnects can reclaim its slot cleanly.
func (m *AccountManager) SetStaleChecker(fn func(turbotunnel.ClientID) bool) {
	m.sessMu.Lock()
	m.staleChecker = fn
	m.sessMu.Unlock()
}

func NewAccountManager(filePath, legacyUUID string) (*AccountManager, error) {
	return newAccountManager(filePath, legacyUUID, false)
}

// NewAccountManagerReadOnly loads accounts without writing or creating files on disk.
// Used by CLI inspection commands like -profile running as root.
func NewAccountManagerReadOnly(filePath, legacyUUID string) (*AccountManager, error) {
	return newAccountManager(filePath, legacyUUID, true)
}

func newAccountManager(filePath, legacyUUID string, readOnly bool) (*AccountManager, error) {
	m := &AccountManager{
		filePath:  strings.TrimSpace(filePath),
		byRaw:     make(map[[16]byte]*liveAccount),
		byUUID:    make(map[string]*liveAccount),
		byName:    make(map[string]*liveAccount),
		sessByAcc:  make(map[string]map[*smux.Session]turbotunnel.ClientID),
		accBySess:  make(map[*smux.Session]string),
		localByAcc: make(map[string]map[net.Conn]struct{}),
		accByLocal: make(map[net.Conn]string),
	}

	loadedFromFile := false
	if m.filePath != "" {
		data, err := os.ReadFile(m.filePath)
		if err == nil {
			var payload accountFilePayload
			if err := json.Unmarshal(data, &payload); err != nil {
				return nil, fmt.Errorf("parse accounts file: %w", err)
			}
			for _, rec := range payload.Accounts {
				if err := m.insertRecordLocked(rec); err != nil {
					return nil, fmt.Errorf("load account %q: %w", rec.Name, err)
				}
			}
			m.allPaused.Store(payload.AllPaused)
			loadedFromFile = true
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("read accounts file: %w", err)
		}
	}

	if !loadedFromFile && legacyUUID != "" {
		rec := AccountRecord{
			UUID:       strings.ToLower(strings.TrimSpace(legacyUUID)),
			Name:       "default",
			CreatedAt:  time.Now().UTC(),
			ExpiresAt:  time.Time{},
			MaxIP:      0,
			QuotaBytes: 0,
			UsedBytes:  0,
			Enabled:    true,
		}
		if err := m.insertRecordLocked(rec); err != nil {
			return nil, err
		}
		if !readOnly && m.filePath != "" {
			if err := m.Save(); err != nil {
				return nil, err
			}
		}
	}

	return m, nil
}

func validateQuotaGB(v float64, allowZero bool) error {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return errors.New("quotaGB must be a finite number")
	}
	if allowZero {
		if v < 0 || v > MaxQuotaGB {
			return fmt.Errorf("quotaGB must be between 0 and %.0f", MaxQuotaGB)
		}
	} else {
		if v <= 0 || v > MaxQuotaGB {
			return fmt.Errorf("quotaGB must be > 0 and <= %.0f", MaxQuotaGB)
		}
	}
	return nil
}

func parseUUIDBytes(s string) ([16]byte, error) {
	var out [16]byte
	s = strings.ToLower(strings.TrimSpace(s))
	if !validUUID(s) {
		return out, ErrAuthInvalid
	}
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(b) != 16 {
		return out, ErrAuthInvalid
	}
	copy(out[:], b)
	return out, nil
}

func generateUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func (m *AccountManager) insertRecordLocked(rec AccountRecord) error {
	raw, err := parseUUIDBytes(rec.UUID)
	if err != nil {
		return err
	}
	uuidStr := strings.ToLower(strings.TrimSpace(rec.UUID))
	name := strings.TrimSpace(rec.Name)
	if name == "" {
		name = "user-" + uuidStr[:8]
	}
	if strings.ContainsAny(name, " /\t\r\n") {
		return errors.New("account name cannot contain spaces or slashes")
	}
	nameKey := strings.ToLower(name)
	if _, exists := m.byUUID[uuidStr]; exists {
		return ErrAccountExists
	}
	if _, exists := m.byName[nameKey]; exists {
		return ErrAccountExists
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	if rec.MaxIP < 0 {
		rec.MaxIP = 0
	}
	if rec.QuotaBytes < 0 {
		rec.QuotaBytes = 0
	}
	if rec.UsedBytes < 0 {
		rec.UsedBytes = 0
	}

	pausedSec := rec.PausedRemainingSec
	if pausedSec < 0 {
		pausedSec = 0
	}
	acc := &liveAccount{
		rawUUID:            raw,
		uuid:               uuidStr,
		name:               name,
		createdAt:          rec.CreatedAt.UTC(),
		expiresAt:          rec.ExpiresAt.UTC(),
		pausedRemainingSec: pausedSec,
		maxIP:              rec.MaxIP,
	}
	acc.quotaBytes.Store(rec.QuotaBytes)
	acc.usedBytes.Store(rec.UsedBytes)
	acc.enabled.Store(rec.Enabled)

	m.byRaw[raw] = acc
	m.byUUID[uuidStr] = acc
	m.byName[nameKey] = acc
	return nil
}

func (m *AccountManager) findLocked(identifier string) *liveAccount {
	key := strings.ToLower(strings.TrimSpace(identifier))
	if key == "" {
		return nil
	}
	if acc, ok := m.byUUID[key]; ok {
		return acc
	}
	if acc, ok := m.byName[key]; ok {
		return acc
	}
	return nil
}

func (m *AccountManager) AuthenticateSession(rawUUID [16]byte, sess *smux.Session, clientID turbotunnel.ClientID) (*liveAccount, error) {
	m.mu.RLock()
	acc := m.byRaw[rawUUID]
	m.mu.RUnlock()
	if acc == nil {
		return nil, ErrAuthInvalid
	}

	if !acc.enabled.Load() {
		return nil, ErrAccountDisabled
	}

	acc.mu.RLock()
	expiresAt := acc.expiresAt
	maxIP := acc.maxIP
	uuidStr := acc.uuid
	acc.mu.RUnlock()

	if !expiresAt.IsZero() && time.Now().UTC().After(expiresAt) {
		return nil, ErrAccountExpired
	}
	if quota := acc.quotaBytes.Load(); quota > 0 && acc.usedBytes.Load() >= quota {
		return nil, ErrQuotaExceeded
	}

	m.sessMu.Lock()
	defer m.sessMu.Unlock()

	if boundUUID, ok := m.accBySess[sess]; ok {
		if boundUUID == uuidStr {
			return acc, nil
		}
		return nil, ErrSessionConflict
	}

	sessions := m.sessByAcc[uuidStr]
	if sessions == nil {
		sessions = make(map[*smux.Session]turbotunnel.ClientID)
		m.sessByAcc[uuidStr] = sessions
	}

	for s := range sessions {
		if s.IsClosed() {
			delete(sessions, s)
			delete(m.accBySess, s)
		}
	}

	if maxIP > 0 && len(sessions) >= maxIP && m.staleChecker != nil {
		var staleToClose []*smux.Session
		for s, cid := range sessions {
			if m.staleChecker(cid) {
				delete(sessions, s)
				delete(m.accBySess, s)
				staleToClose = append(staleToClose, s)
			}
		}
		for _, s := range staleToClose {
			go s.Close()
		}
	}

	if maxIP > 0 && len(sessions) >= maxIP {
		return nil, ErrIPLimitExceeded
	}

	sessions[sess] = clientID
	m.accBySess[sess] = uuidStr
	return acc, nil
}

func (m *AccountManager) ReleaseSession(sess *smux.Session) {
	if sess == nil {
		return
	}
	m.sessMu.Lock()
	defer m.sessMu.Unlock()
	if uuidStr, ok := m.accBySess[sess]; ok {
		delete(m.accBySess, sess)
		if sessions, ok := m.sessByAcc[uuidStr]; ok {
			delete(sessions, sess)
			if len(sessions) == 0 {
				delete(m.sessByAcc, uuidStr)
			}
		}
	}
}

// AuthenticateLocalConn validates UUID, enabled status, expiry, and quota for
// local loopback VLESS streams (e.g., HTTP Custom SlowDNS relay) without
// counting individual TCP streams against smux maxIP limits.
func (m *AccountManager) AuthenticateLocalConn(rawUUID [16]byte, conn net.Conn) (*liveAccount, error) {
	m.mu.RLock()
	acc := m.byRaw[rawUUID]
	m.mu.RUnlock()
	if acc == nil {
		return nil, ErrAuthInvalid
	}

	if !acc.enabled.Load() {
		return nil, ErrAccountDisabled
	}

	acc.mu.RLock()
	expiresAt := acc.expiresAt
	uuidStr := acc.uuid
	acc.mu.RUnlock()

	if !expiresAt.IsZero() && time.Now().UTC().After(expiresAt) {
		return nil, ErrAccountExpired
	}
	if quota := acc.quotaBytes.Load(); quota > 0 && acc.usedBytes.Load() >= quota {
		return nil, ErrQuotaExceeded
	}

	if conn != nil {
		m.sessMu.Lock()
		conns := m.localByAcc[uuidStr]
		if conns == nil {
			conns = make(map[net.Conn]struct{})
			m.localByAcc[uuidStr] = conns
		}
		conns[conn] = struct{}{}
		m.accByLocal[conn] = uuidStr
		m.sessMu.Unlock()
	}
	return acc, nil
}

func (m *AccountManager) ReleaseLocalConn(conn net.Conn) {
	if conn == nil {
		return
	}
	m.sessMu.Lock()
	defer m.sessMu.Unlock()
	if uuidStr, ok := m.accByLocal[conn]; ok {
		delete(m.accByLocal, conn)
		if conns, ok := m.localByAcc[uuidStr]; ok {
			delete(conns, conn)
			if len(conns) == 0 {
				delete(m.localByAcc, uuidStr)
			}
		}
	}
}

func (m *AccountManager) AddUsage(acc *liveAccount, n int64) bool {
	if acc == nil || n <= 0 {
		return true
	}
	used := acc.usedBytes.Add(n)
	m.dirty.Store(true)
	quota := acc.quotaBytes.Load()
	if quota > 0 && used >= quota {
		return false
	}
	return true
}

func (m *AccountManager) ConsumeDirty() bool {
	return m.dirty.Swap(false)
}

func (m *AccountManager) KickAccount(uuidStr string) int {
	m.sessMu.Lock()
	sessions := m.sessByAcc[uuidStr]
	toClose := make([]*smux.Session, 0, len(sessions))
	for s := range sessions {
		toClose = append(toClose, s)
	}
	localConns := m.localByAcc[uuidStr]
	toCloseLocal := make([]net.Conn, 0, len(localConns))
	for c := range localConns {
		toCloseLocal = append(toCloseLocal, c)
	}
	m.sessMu.Unlock()

	for _, s := range toClose {
		_ = s.Close()
	}
	for _, c := range toCloseLocal {
		_ = c.Close()
	}
	kicked := len(toClose)
	if len(toCloseLocal) > 0 {
		kicked++
	}
	return kicked
}

func (m *AccountManager) kickExcessSessions(uuidStr string, maxIP int) int {
	if maxIP <= 0 {
		return 0
	}
	m.sessMu.Lock()
	sessions := m.sessByAcc[uuidStr]
	var toClose []*smux.Session
	active := 0
	for s := range sessions {
		if s.IsClosed() {
			delete(sessions, s)
			delete(m.accBySess, s)
			continue
		}
		active++
		if active > maxIP {
			toClose = append(toClose, s)
		}
	}
	m.sessMu.Unlock()

	for _, s := range toClose {
		_ = s.Close()
	}
	return len(toClose)
}

func (m *AccountManager) EnforceAll() {
	now := time.Now().UTC()
	var kickList []string

	m.mu.RLock()
	for _, acc := range m.byUUID {
		if !acc.enabled.Load() {
			kickList = append(kickList, acc.uuid)
			continue
		}
		acc.mu.RLock()
		exp := acc.expiresAt
		acc.mu.RUnlock()
		if !exp.IsZero() && now.After(exp) {
			kickList = append(kickList, acc.uuid)
			continue
		}
		if q := acc.quotaBytes.Load(); q > 0 && acc.usedBytes.Load() >= q {
			kickList = append(kickList, acc.uuid)
		}
	}
	m.mu.RUnlock()

	for _, u := range kickList {
		m.KickAccount(u)
	}
}

func (m *AccountManager) activeSessionCount(uuidStr string) int {
	m.sessMu.Lock()
	defer m.sessMu.Unlock()
	sessions := m.sessByAcc[uuidStr]
	count := 0
	for s := range sessions {
		if s.IsClosed() {
			delete(sessions, s)
			delete(m.accBySess, s)
			continue
		}
		count++
	}
	if len(m.localByAcc[uuidStr]) > 0 {
		count++
	}
	return count
}

func (m *AccountManager) Stats() (totalAccounts, activeAccounts, onlineSessions int64) {
	now := time.Now().UTC()
	m.mu.RLock()
	totalAccounts = int64(len(m.byUUID))
	for _, acc := range m.byUUID {
		acc.mu.RLock()
		exp := acc.expiresAt
		acc.mu.RUnlock()
		expired := !exp.IsZero() && now.After(exp)
		q := acc.quotaBytes.Load()
		overQuota := q > 0 && acc.usedBytes.Load() >= q
		if acc.enabled.Load() && !expired && !overQuota {
			activeAccounts++
		}
	}
	m.mu.RUnlock()

	m.sessMu.Lock()
	for _, sessions := range m.sessByAcc {
		for s := range sessions {
			if !s.IsClosed() {
				onlineSessions++
			}
		}
	}
	for _, conns := range m.localByAcc {
		if len(conns) > 0 {
			onlineSessions++
		}
	}
	m.sessMu.Unlock()
	return totalAccounts, activeAccounts, onlineSessions
}

func (m *AccountManager) buildView(acc *liveAccount) AccountView {
	now := time.Now().UTC()
	acc.mu.RLock()
	uuidStr := acc.uuid
	name := acc.name
	createdAt := acc.createdAt
	expiresAt := acc.expiresAt
	pausedSec := acc.pausedRemainingSec
	maxIP := acc.maxIP
	acc.mu.RUnlock()

	quotaBytes := acc.quotaBytes.Load()
	usedBytes := acc.usedBytes.Load()
	enabled := acc.enabled.Load()
	paused := !enabled && (pausedSec > 0 || m.allPaused.Load())
	expired := !paused && !expiresAt.IsZero() && now.After(expiresAt)
	quotaExceeded := quotaBytes > 0 && usedBytes >= quotaBytes

	daysLeft := -1.0
	if pausedSec > 0 {
		daysLeft = math.Round((float64(pausedSec)/86400.0)*100) / 100
	} else if !expiresAt.IsZero() {
		diff := expiresAt.Sub(now).Hours() / 24.0
		if diff < 0 {
			diff = 0
		}
		daysLeft = math.Round(diff*100) / 100
	}

	status := "active"
	switch {
	case paused:
		status = "paused"
	case !enabled:
		status = "disabled"
	case expired:
		status = "expired"
	case quotaExceeded:
		status = "quota_exceeded"
	}

	return AccountView{
		UUID:               uuidStr,
		Name:               name,
		CreatedAt:          createdAt,
		ExpiresAt:          expiresAt,
		Expired:            expired,
		Paused:             paused,
		PausedRemainingSec: pausedSec,
		DaysLeft:           daysLeft,
		MaxIP:              maxIP,
		ActiveSessions:     m.activeSessionCount(uuidStr),
		QuotaBytes:         quotaBytes,
		QuotaGB:            math.Round((float64(quotaBytes)/float64(BytesPerGB))*100) / 100,
		UsedBytes:          usedBytes,
		UsedGB:             math.Round((float64(usedBytes)/float64(BytesPerGB))*1000) / 1000,
		QuotaExceeded:      quotaExceeded,
		Enabled:            enabled,
		Status:             status,
	}
}

func (m *AccountManager) ListAccounts() []AccountView {
	m.mu.RLock()
	accs := make([]*liveAccount, 0, len(m.byUUID))
	for _, acc := range m.byUUID {
		accs = append(accs, acc)
	}
	m.mu.RUnlock()

	views := make([]AccountView, 0, len(accs))
	for _, acc := range accs {
		views = append(views, m.buildView(acc))
	}
	sort.Slice(views, func(i, j int) bool {
		return views[i].CreatedAt.Before(views[j].CreatedAt)
	})
	return views
}

func (m *AccountManager) GetAccount(identifier string) (AccountView, error) {
	m.mu.RLock()
	acc := m.findLocked(identifier)
	m.mu.RUnlock()
	if acc == nil {
		return AccountView{}, ErrAccountNotFound
	}
	return m.buildView(acc), nil
}

func (m *AccountManager) CreateAccount(name, customUUID string, days int, maxIP int, quotaGB float64) (AccountView, error) {
	if days < 0 {
		return AccountView{}, errors.New("days must be >= 0")
	}
	if maxIP < 0 {
		return AccountView{}, errors.New("maxIP must be >= 0")
	}
	if err := validateQuotaGB(quotaGB, true); err != nil {
		return AccountView{}, err
	}

	uuidStr := strings.ToLower(strings.TrimSpace(customUUID))
	if uuidStr == "" {
		var err error
		uuidStr, err = generateUUIDv4()
		if err != nil {
			return AccountView{}, err
		}
	}

	now := time.Now().UTC()
	var expiresAt time.Time
	if days > 0 {
		expiresAt = now.Add(time.Duration(days) * 24 * time.Hour)
	}
	quotaBytes := int64(math.Round(quotaGB * float64(BytesPerGB)))

	rec := AccountRecord{
		UUID:       uuidStr,
		Name:       strings.TrimSpace(name),
		CreatedAt:  now,
		ExpiresAt:  expiresAt,
		MaxIP:      maxIP,
		QuotaBytes: quotaBytes,
		UsedBytes:  0,
		Enabled:    true,
	}

	m.mu.Lock()
	if err := m.insertRecordLocked(rec); err != nil {
		m.mu.Unlock()
		return AccountView{}, err
	}
	acc := m.byUUID[uuidStr]
	m.mu.Unlock()

	if err := m.Save(); err != nil {
		return AccountView{}, err
	}
	return m.buildView(acc), nil
}

func (m *AccountManager) DeleteAccount(identifier string) error {
	m.mu.Lock()
	acc := m.findLocked(identifier)
	if acc == nil {
		m.mu.Unlock()
		return ErrAccountNotFound
	}
	delete(m.byRaw, acc.rawUUID)
	delete(m.byUUID, acc.uuid)
	delete(m.byName, strings.ToLower(acc.name))
	if len(m.byUUID) == 0 {
		m.allPaused.Store(false)
	}
	uuidStr := acc.uuid
	m.mu.Unlock()

	m.KickAccount(uuidStr)
	return m.Save()
}

func (m *AccountManager) DeleteAllAccounts() (int, error) {
	m.mu.Lock()
	uuids := make([]string, 0, len(m.byUUID))
	for u := range m.byUUID {
		uuids = append(uuids, u)
	}
	m.byRaw = make(map[[16]byte]*liveAccount)
	m.byUUID = make(map[string]*liveAccount)
	m.byName = make(map[string]*liveAccount)
	m.allPaused.Store(false)
	m.mu.Unlock()

	for _, u := range uuids {
		m.KickAccount(u)
	}
	if err := m.Save(); err != nil {
		return len(uuids), err
	}
	return len(uuids), nil
}

func (m *AccountManager) RenewAccount(identifier string, addDays int) (AccountView, error) {
	if addDays <= 0 {
		return AccountView{}, errors.New("days must be > 0")
	}
	m.mu.RLock()
	acc := m.findLocked(identifier)
	m.mu.RUnlock()
	if acc == nil {
		return AccountView{}, ErrAccountNotFound
	}

	now := time.Now().UTC()
	acc.mu.Lock()
	if acc.pausedRemainingSec > 0 {
		acc.pausedRemainingSec += int64(addDays) * 86400
		acc.expiresAt = now.Add(time.Duration(acc.pausedRemainingSec) * time.Second)
	} else {
		base := acc.expiresAt
		if base.IsZero() || base.Before(now) {
			base = now
		}
		acc.expiresAt = base.Add(time.Duration(addDays) * 24 * time.Hour)
	}
	acc.mu.Unlock()

	if err := m.Save(); err != nil {
		return AccountView{}, err
	}
	return m.buildView(acc), nil
}

func (m *AccountManager) UpdateLimits(identifier string, maxIP *int, quotaGB *float64) (AccountView, error) {
	m.mu.RLock()
	acc := m.findLocked(identifier)
	m.mu.RUnlock()
	if acc == nil {
		return AccountView{}, ErrAccountNotFound
	}

	if maxIP != nil {
		if *maxIP < 0 {
			return AccountView{}, errors.New("maxIP must be >= 0")
		}
		acc.mu.Lock()
		acc.maxIP = *maxIP
		acc.mu.Unlock()
		if *maxIP > 0 {
			m.kickExcessSessions(acc.uuid, *maxIP)
		}
	}

	if quotaGB != nil {
		if err := validateQuotaGB(*quotaGB, true); err != nil {
			return AccountView{}, err
		}
		newQuota := int64(math.Round(*quotaGB * float64(BytesPerGB)))
		acc.quotaBytes.Store(newQuota)
		if newQuota > 0 && acc.usedBytes.Load() >= newQuota {
			m.KickAccount(acc.uuid)
		}
	}

	if err := m.Save(); err != nil {
		return AccountView{}, err
	}
	return m.buildView(acc), nil
}

func (m *AccountManager) AddQuotaGB(identifier string, addGB float64) (AccountView, error) {
	if err := validateQuotaGB(addGB, false); err != nil {
		return AccountView{}, err
	}
	m.mu.RLock()
	acc := m.findLocked(identifier)
	m.mu.RUnlock()
	if acc == nil {
		return AccountView{}, ErrAccountNotFound
	}
	cur := acc.quotaBytes.Load()
	if cur <= 0 {
		return AccountView{}, errors.New("account already has unlimited quota")
	}
	addBytes := int64(math.Round(addGB * float64(BytesPerGB)))
	acc.quotaBytes.Add(addBytes)
	if err := m.Save(); err != nil {
		return AccountView{}, err
	}
	return m.buildView(acc), nil
}

func (m *AccountManager) UpdateAllLimits(maxIP *int, quotaGB *float64) (int, error) {
	if maxIP != nil && *maxIP < 0 {
		return 0, errors.New("maxIP must be >= 0")
	}
	if quotaGB != nil {
		if err := validateQuotaGB(*quotaGB, true); err != nil {
			return 0, err
		}
	}

	m.mu.RLock()
	accs := make([]*liveAccount, 0, len(m.byUUID))
	for _, acc := range m.byUUID {
		accs = append(accs, acc)
	}
	m.mu.RUnlock()

	for _, acc := range accs {
		if maxIP != nil {
			acc.mu.Lock()
			acc.maxIP = *maxIP
			acc.mu.Unlock()
			if *maxIP > 0 {
				m.kickExcessSessions(acc.uuid, *maxIP)
			}
		}
		if quotaGB != nil {
			newQuota := int64(math.Round(*quotaGB * float64(BytesPerGB)))
			acc.quotaBytes.Store(newQuota)
			if newQuota > 0 && acc.usedBytes.Load() >= newQuota {
				m.KickAccount(acc.uuid)
			}
		}
	}

	if err := m.Save(); err != nil {
		return len(accs), err
	}
	return len(accs), nil
}

func (m *AccountManager) ResetQuota(identifier string) (AccountView, error) {
	m.mu.RLock()
	acc := m.findLocked(identifier)
	m.mu.RUnlock()
	if acc == nil {
		return AccountView{}, ErrAccountNotFound
	}
	acc.usedBytes.Store(0)
	if err := m.Save(); err != nil {
		return AccountView{}, err
	}
	return m.buildView(acc), nil
}

func (m *AccountManager) SetEnabled(identifier string, enabled bool) (AccountView, error) {
	m.mu.RLock()
	acc := m.findLocked(identifier)
	m.mu.RUnlock()
	if acc == nil {
		return AccountView{}, ErrAccountNotFound
	}
	if enabled {
		now := time.Now().UTC()
		acc.mu.Lock()
		if acc.pausedRemainingSec > 0 {
			acc.expiresAt = now.Add(time.Duration(acc.pausedRemainingSec) * time.Second)
			acc.pausedRemainingSec = 0
		}
		acc.mu.Unlock()
	}
	acc.enabled.Store(enabled)
	if enabled && m.allPaused.Load() {
		m.mu.RLock()
		anyDisabled := false
		for _, other := range m.byUUID {
			if !other.enabled.Load() {
				anyDisabled = true
				break
			}
		}
		m.mu.RUnlock()
		if !anyDisabled {
			m.allPaused.Store(false)
		}
	}
	if !enabled {
		m.KickAccount(acc.uuid)
	}
	if err := m.Save(); err != nil {
		return AccountView{}, err
	}
	return m.buildView(acc), nil
}

// SetAllEnabled pauses (enabled=false) or resumes (enabled=true) all accounts.
// When pausing, each non-expired account's exact remaining validity duration is
// frozen in pausedRemainingSec; when resuming, expiresAt is shifted forward so
// no validity time is lost while paused.
func (m *AccountManager) SetAllEnabled(enabled bool) (updated int, kicked int, err error) {
	m.mu.RLock()
	accs := make([]*liveAccount, 0, len(m.byUUID))
	for _, acc := range m.byUUID {
		accs = append(accs, acc)
	}
	m.mu.RUnlock()

	now := time.Now().UTC()
	if !enabled {
		for _, acc := range accs {
			acc.mu.Lock()
			if !acc.expiresAt.IsZero() && acc.pausedRemainingSec == 0 && acc.expiresAt.After(now) {
				remSec := int64(acc.expiresAt.Sub(now) / time.Second)
				if remSec < 1 {
					remSec = 1
				}
				acc.pausedRemainingSec = remSec
			}
			acc.mu.Unlock()
			acc.enabled.Store(false)
			kicked += m.KickAccount(acc.uuid)
			updated++
		}
		m.allPaused.Store(len(accs) > 0)
	} else {
		for _, acc := range accs {
			acc.mu.Lock()
			if acc.pausedRemainingSec > 0 {
				acc.expiresAt = now.Add(time.Duration(acc.pausedRemainingSec) * time.Second)
				acc.pausedRemainingSec = 0
			}
			acc.mu.Unlock()
			acc.enabled.Store(true)
			updated++
		}
		m.allPaused.Store(false)
	}

	if err := m.Save(); err != nil {
		return updated, kicked, err
	}
	return updated, kicked, nil
}

func (m *AccountManager) KickByIdentifier(identifier string) (int, error) {
	m.mu.RLock()
	acc := m.findLocked(identifier)
	m.mu.RUnlock()
	if acc == nil {
		return 0, ErrAccountNotFound
	}
	return m.KickAccount(acc.uuid), nil
}

func (m *AccountManager) Save() error {
	if m.filePath == "" {
		return nil
	}
	m.saveMu.Lock()
	defer m.saveMu.Unlock()

	m.mu.RLock()
	records := make([]AccountRecord, 0, len(m.byUUID))
	for _, acc := range m.byUUID {
		acc.mu.RLock()
		rec := AccountRecord{
			UUID:               acc.uuid,
			Name:               acc.name,
			CreatedAt:          acc.createdAt,
			ExpiresAt:          acc.expiresAt,
			PausedRemainingSec: acc.pausedRemainingSec,
			MaxIP:              acc.maxIP,
			QuotaBytes:         acc.quotaBytes.Load(),
			UsedBytes:          acc.usedBytes.Load(),
			Enabled:            acc.enabled.Load(),
		}
		acc.mu.RUnlock()
		records = append(records, rec)
	}
	m.mu.RUnlock()

	sort.Slice(records, func(i, j int) bool {
		return records[i].CreatedAt.Before(records[j].CreatedAt)
	})

	data, err := json.MarshalIndent(accountFilePayload{AllPaused: m.allPaused.Load(), Accounts: records}, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	dir := filepath.Dir(m.filePath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".accounts-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o640); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, m.filePath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ExportRecords returns a sorted snapshot of all account records for backup.
func (m *AccountManager) ExportRecords() []AccountRecord {
	m.mu.RLock()
	records := make([]AccountRecord, 0, len(m.byUUID))
	for _, acc := range m.byUUID {
		acc.mu.RLock()
		rec := AccountRecord{
			UUID:               acc.uuid,
			Name:               acc.name,
			CreatedAt:          acc.createdAt,
			ExpiresAt:          acc.expiresAt,
			PausedRemainingSec: acc.pausedRemainingSec,
			MaxIP:              acc.maxIP,
			QuotaBytes:         acc.quotaBytes.Load(),
			UsedBytes:          acc.usedBytes.Load(),
			Enabled:            acc.enabled.Load(),
		}
		acc.mu.RUnlock()
		records = append(records, rec)
	}
	m.mu.RUnlock()

	sort.Slice(records, func(i, j int) bool {
		return records[i].CreatedAt.Before(records[j].CreatedAt)
	})
	return records
}

// RestoreRecords validates all provided records first, then atomically replaces
// all in-memory accounts, kicks old sessions, and persists to accounts.json.
func (m *AccountManager) RestoreRecords(records []AccountRecord) (int, error) {
	newByRaw := make(map[[16]byte]*liveAccount, len(records))
	newByUUID := make(map[string]*liveAccount, len(records))
	newByName := make(map[string]*liveAccount, len(records))

	for i, rec := range records {
		raw, err := parseUUIDBytes(rec.UUID)
		if err != nil {
			return 0, fmt.Errorf("record #%d: %w", i+1, err)
		}
		uuidStr := strings.ToLower(strings.TrimSpace(rec.UUID))
		name := strings.TrimSpace(rec.Name)
		if name == "" {
			name = "user-" + uuidStr[:8]
		}
		if strings.ContainsAny(name, " /\t\r\n") {
			return 0, fmt.Errorf("record #%d (%s): account name cannot contain spaces or slashes", i+1, name)
		}
		nameKey := strings.ToLower(name)
		if _, exists := newByUUID[uuidStr]; exists {
			return 0, fmt.Errorf("record #%d: duplicate uuid %s", i+1, uuidStr)
		}
		if _, exists := newByName[nameKey]; exists {
			return 0, fmt.Errorf("record #%d: duplicate name %s", i+1, name)
		}
		createdAt := rec.CreatedAt.UTC()
		if createdAt.IsZero() {
			createdAt = time.Now().UTC()
		}
		maxIP := rec.MaxIP
		if maxIP < 0 {
			maxIP = 0
		}
		quotaBytes := rec.QuotaBytes
		if quotaBytes < 0 {
			quotaBytes = 0
		}
		usedBytes := rec.UsedBytes
		if usedBytes < 0 {
			usedBytes = 0
		}

		pausedSec := rec.PausedRemainingSec
		if pausedSec < 0 {
			pausedSec = 0
		}
		acc := &liveAccount{
			rawUUID:            raw,
			uuid:               uuidStr,
			name:               name,
			createdAt:          createdAt,
			expiresAt:          rec.ExpiresAt.UTC(),
			pausedRemainingSec: pausedSec,
			maxIP:              maxIP,
		}
		acc.quotaBytes.Store(quotaBytes)
		acc.usedBytes.Store(usedBytes)
		acc.enabled.Store(rec.Enabled)

		newByRaw[raw] = acc
		newByUUID[uuidStr] = acc
		newByName[nameKey] = acc
	}

	m.mu.Lock()
	oldUUIDs := make([]string, 0, len(m.byUUID))
	for u := range m.byUUID {
		oldUUIDs = append(oldUUIDs, u)
	}
	allDisabledWithPause := len(newByUUID) > 0
	anyPaused := false
	for _, acc := range newByUUID {
		if acc.enabled.Load() {
			allDisabledWithPause = false
		}
		if acc.pausedRemainingSec > 0 {
			anyPaused = true
		}
	}
	m.byRaw = newByRaw
	m.byUUID = newByUUID
	m.byName = newByName
	m.allPaused.Store(allDisabledWithPause && anyPaused)
	m.mu.Unlock()

	for _, u := range oldUUIDs {
		m.KickAccount(u)
	}
	if err := m.Save(); err != nil {
		return len(newByUUID), err
	}
	return len(newByUUID), nil
}
