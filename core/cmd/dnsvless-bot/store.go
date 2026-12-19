package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type ForceJoinChannel struct {
	ID      string    `json:"id"`
	ChatID  string    `json:"chatId"`
	Title   string    `json:"title"`
	URL     string    `json:"url"`
	AddedAt time.Time `json:"addedAt"`
}

type GlobalSettings struct {
	MaxIP             int                `json:"maxIP"`
	QuotaGB           float64            `json:"quotaGB"`
	Days              int                `json:"days"`
	DefaultUserSlots  int                `json:"defaultUserSlots"`
	PublicAccess      *bool              `json:"publicAccess,omitempty"`
	ForceJoinEnabled  bool               `json:"forceJoinEnabled"`
	ForceJoinChannels []ForceJoinChannel `json:"forceJoinChannels,omitempty"`
	AdminContactURL   string             `json:"adminContactUrl,omitempty"`
}

func boolPtr(v bool) *bool { return &v }

func (g GlobalSettings) IsPublicAccess() bool {
	if g.PublicAccess == nil {
		return true
	}
	return *g.PublicAccess
}

// IsForceJoinEffective mengembalikan true hanya jika Wajib Join ON
// DAN minimal ada 1 channel/grup yang ditambahkan admin.
// Jika ON tetapi daftar channel/grup kosong, otomatis dianggap OFF.
func (g GlobalSettings) IsForceJoinEffective() bool {
	return g.ForceJoinEnabled && len(g.ForceJoinChannels) > 0
}

type BotUser struct {
	ID        int64     `json:"id"`
	Username  string    `json:"username"`
	FirstName string    `json:"firstName"`
	SlotLimit int       `json:"slotLimit"`
	SlotUsed  int       `json:"slotUsed"`
	CreatedAt time.Time `json:"createdAt"`
	LastSeen  time.Time `json:"lastSeen"`
}

func (u BotUser) RemainingSlots() int {
	rem := u.SlotLimit - u.SlotUsed
	if rem < 0 {
		return 0
	}
	return rem
}

type AccountOwner struct {
	UUID           string    `json:"uuid"`
	AccountName    string    `json:"accountName"`
	OwnerID        int64     `json:"ownerId"`
	OwnerUsername  string    `json:"ownerUsername"`
	OwnerFirstName string    `json:"ownerFirstName"`
	CreatedAt      time.Time `json:"createdAt"`
}

type BotState struct {
	Settings GlobalSettings          `json:"settings"`
	Users    map[int64]*BotUser      `json:"users"`
	Owners   map[string]AccountOwner `json:"owners"`
}

type BotStore struct {
	mu       sync.RWMutex
	saveMu   sync.Mutex
	filePath string
	state    BotState
}

func defaultGlobalSettings() GlobalSettings {
	return GlobalSettings{
		MaxIP:            2,
		QuotaGB:          10,
		Days:             30,
		DefaultUserSlots: 1,
		PublicAccess:     boolPtr(true),
		ForceJoinEnabled: false,
	}
}

func randomShortID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("%x", time.Now().UnixNano()&0xffffffff)
}

func NewBotStore(filePath string) (*BotStore, error) {
	s := &BotStore{
		filePath: strings.TrimSpace(filePath),
		state: BotState{
			Settings: defaultGlobalSettings(),
			Users:    make(map[int64]*BotUser),
			Owners:   make(map[string]AccountOwner),
		},
	}

	if s.filePath != "" {
		raw, err := os.ReadFile(s.filePath)
		if err == nil {
			var loaded BotState
			if err := json.Unmarshal(raw, &loaded); err != nil {
				return nil, fmt.Errorf("parse bot state: %w", err)
			}
			if loaded.Users == nil {
				loaded.Users = make(map[int64]*BotUser)
			}
			if loaded.Owners == nil {
				loaded.Owners = make(map[string]AccountOwner)
			}
			if loaded.Settings.DefaultUserSlots <= 0 {
				loaded.Settings.DefaultUserSlots = 1
			}
			if loaded.Settings.PublicAccess == nil {
				loaded.Settings.PublicAccess = boolPtr(true)
			}
			for i := range loaded.Settings.ForceJoinChannels {
				if strings.TrimSpace(loaded.Settings.ForceJoinChannels[i].ID) == "" {
					loaded.Settings.ForceJoinChannels[i].ID = randomShortID()
				}
			}
			s.state = loaded
		} else if os.IsNotExist(err) {
			if err := s.persist(s.saveSnapshotLocked()); err != nil {
				return nil, fmt.Errorf("init bot state file: %w", err)
			}
		} else {
			return nil, fmt.Errorf("read bot state: %w", err)
		}
	}

	return s, nil
}

func cloneGlobalSettings(g GlobalSettings) GlobalSettings {
	cp := g
	cp.PublicAccess = boolPtr(g.IsPublicAccess())
	if len(g.ForceJoinChannels) > 0 {
		cp.ForceJoinChannels = make([]ForceJoinChannel, len(g.ForceJoinChannels))
		copy(cp.ForceJoinChannels, g.ForceJoinChannels)
	} else {
		cp.ForceJoinChannels = nil
	}
	return cp
}

func (s *BotStore) saveSnapshotLocked() BotState {
	usersCopy := make(map[int64]*BotUser, len(s.state.Users))
	for id, u := range s.state.Users {
		cp := *u
		usersCopy[id] = &cp
	}
	ownersCopy := make(map[string]AccountOwner, len(s.state.Owners))
	for k, v := range s.state.Owners {
		ownersCopy[k] = v
	}
	return BotState{
		Settings: cloneGlobalSettings(s.state.Settings),
		Users:    usersCopy,
		Owners:   ownersCopy,
	}
}

func (s *BotStore) persist(snap BotState) error {
	if s.filePath == "" {
		return nil
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()

	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	dir := filepath.Dir(s.filePath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".bot-state-*.tmp")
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
	if err := os.Rename(tmpName, s.filePath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (s *BotStore) TouchUser(id int64, username, firstName string) BotUser {
	now := time.Now().UTC()
	username = strings.TrimPrefix(strings.TrimSpace(username), "@")
	firstName = strings.TrimSpace(firstName)

	s.mu.Lock()
	u, exists := s.state.Users[id]
	changed := false
	if !exists {
		limit := s.state.Settings.DefaultUserSlots
		if limit <= 0 {
			limit = 1
		}
		u = &BotUser{
			ID:        id,
			Username:  username,
			FirstName: firstName,
			SlotLimit: limit,
			SlotUsed:  0,
			CreatedAt: now,
			LastSeen:  now,
		}
		s.state.Users[id] = u
		changed = true
	} else {
		if u.Username != username || u.FirstName != firstName {
			u.Username = username
			u.FirstName = firstName
			for uuid, ow := range s.state.Owners {
				if ow.OwnerID == id {
					ow.OwnerUsername = username
					ow.OwnerFirstName = firstName
					s.state.Owners[uuid] = ow
				}
			}
			changed = true
		}
		if now.Sub(u.LastSeen) > 5*time.Minute {
			u.LastSeen = now
			changed = true
		}
	}
	out := *u
	var snap BotState
	if changed {
		snap = s.saveSnapshotLocked()
	}
	s.mu.Unlock()

	if changed {
		if err := s.persist(snap); err != nil {
			log.Printf("persist bot state error: %v", err)
		}
	}
	return out
}

func (s *BotStore) Settings() GlobalSettings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneGlobalSettings(s.state.Settings)
}

func (s *BotStore) UpdateGlobalMaxIP(maxIP int) error {
	s.mu.Lock()
	s.state.Settings.MaxIP = maxIP
	snap := s.saveSnapshotLocked()
	s.mu.Unlock()
	return s.persist(snap)
}

func (s *BotStore) UpdateGlobalQuotaGB(quotaGB float64) error {
	s.mu.Lock()
	s.state.Settings.QuotaGB = quotaGB
	snap := s.saveSnapshotLocked()
	s.mu.Unlock()
	return s.persist(snap)
}

func (s *BotStore) UpdateGlobalDays(days int) error {
	s.mu.Lock()
	s.state.Settings.Days = days
	snap := s.saveSnapshotLocked()
	s.mu.Unlock()
	return s.persist(snap)
}

func (s *BotStore) UpdateAdminContactURL(contactURL string) error {
	s.mu.Lock()
	s.state.Settings.AdminContactURL = strings.TrimSpace(contactURL)
	snap := s.saveSnapshotLocked()
	s.mu.Unlock()
	return s.persist(snap)
}

func (s *BotStore) SetPublicAccess(enabled bool) error {
	s.mu.Lock()
	s.state.Settings.PublicAccess = boolPtr(enabled)
	snap := s.saveSnapshotLocked()
	s.mu.Unlock()
	return s.persist(snap)
}

func (s *BotStore) SetForceJoinEnabled(enabled bool) error {
	s.mu.Lock()
	s.state.Settings.ForceJoinEnabled = enabled
	snap := s.saveSnapshotLocked()
	s.mu.Unlock()
	return s.persist(snap)
}

func (s *BotStore) AddForceJoinChannel(ch ForceJoinChannel) (ForceJoinChannel, error) {
	ch.ChatID = strings.TrimSpace(ch.ChatID)
	ch.Title = strings.TrimSpace(ch.Title)
	ch.URL = strings.TrimSpace(ch.URL)
	if ch.ChatID == "" || ch.URL == "" {
		return ForceJoinChannel{}, fmt.Errorf("chatId dan URL wajib diisi")
	}
	if ch.Title == "" {
		ch.Title = ch.ChatID
	}
	if ch.ID == "" {
		ch.ID = randomShortID()
	}
	if ch.AddedAt.IsZero() {
		ch.AddedAt = time.Now().UTC()
	}

	s.mu.Lock()
	for _, existing := range s.state.Settings.ForceJoinChannels {
		if strings.EqualFold(existing.ChatID, ch.ChatID) {
			s.mu.Unlock()
			return ForceJoinChannel{}, fmt.Errorf("channel/grup %s sudah ada di daftar", ch.ChatID)
		}
	}
	s.state.Settings.ForceJoinChannels = append(s.state.Settings.ForceJoinChannels, ch)
	snap := s.saveSnapshotLocked()
	s.mu.Unlock()
	return ch, s.persist(snap)
}

func (s *BotStore) RemoveForceJoinChannel(id string) error {
	id = strings.TrimSpace(id)
	s.mu.Lock()
	idx := -1
	for i, ch := range s.state.Settings.ForceJoinChannels {
		if ch.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		s.mu.Unlock()
		return fmt.Errorf("channel/grup tidak ditemukan")
	}
	s.state.Settings.ForceJoinChannels = append(
		s.state.Settings.ForceJoinChannels[:idx],
		s.state.Settings.ForceJoinChannels[idx+1:]...,
	)
	snap := s.saveSnapshotLocked()
	s.mu.Unlock()
	return s.persist(snap)
}

func (s *BotStore) ClearForceJoinChannels() (int, error) {
	s.mu.Lock()
	n := len(s.state.Settings.ForceJoinChannels)
	s.state.Settings.ForceJoinChannels = nil
	snap := s.saveSnapshotLocked()
	s.mu.Unlock()
	return n, s.persist(snap)
}

func (s *BotStore) GetUser(id int64) (BotUser, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.state.Users[id]
	if !ok {
		return BotUser{}, false
	}
	return *u, true
}

func (s *BotStore) ListUsers(excludeAdmins map[int64]bool) []BotUser {
	s.mu.RLock()
	out := make([]BotUser, 0, len(s.state.Users))
	for id, u := range s.state.Users {
		if excludeAdmins != nil && excludeAdmins[id] {
			continue
		}
		out = append(out, *u)
	}
	s.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

func (s *BotStore) TotalUsers(excludeAdmins map[int64]bool) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	count := 0
	for id := range s.state.Users {
		if excludeAdmins != nil && excludeAdmins[id] {
			continue
		}
		count++
	}
	return count
}

func (s *BotStore) CanUserCreate(id int64) (bool, BotUser) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.state.Users[id]
	if !ok {
		return false, BotUser{}
	}
	cp := *u
	return cp.SlotUsed < cp.SlotLimit, cp
}

func (s *BotStore) RecordAccountCreated(uuid, accName string, owner BotUser, consumeSlot bool) error {
	s.mu.Lock()
	s.state.Owners[strings.ToLower(uuid)] = AccountOwner{
		UUID:           strings.ToLower(uuid),
		AccountName:    accName,
		OwnerID:        owner.ID,
		OwnerUsername:  owner.Username,
		OwnerFirstName: owner.FirstName,
		CreatedAt:      time.Now().UTC(),
	}
	if consumeSlot {
		if u, ok := s.state.Users[owner.ID]; ok {
			u.SlotUsed++
		}
	}
	snap := s.saveSnapshotLocked()
	s.mu.Unlock()
	return s.persist(snap)
}

func (s *BotStore) RemoveOwner(uuid string) error {
	key := strings.ToLower(strings.TrimSpace(uuid))
	s.mu.Lock()
	if _, ok := s.state.Owners[key]; !ok {
		s.mu.Unlock()
		return nil
	}
	delete(s.state.Owners, key)
	snap := s.saveSnapshotLocked()
	s.mu.Unlock()
	return s.persist(snap)
}

func (s *BotStore) ClearAllOwners() error {
	s.mu.Lock()
	s.state.Owners = make(map[string]AccountOwner)
	snap := s.saveSnapshotLocked()
	s.mu.Unlock()
	return s.persist(snap)
}

func (s *BotStore) GetOwner(uuid string) (AccountOwner, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ow, ok := s.state.Owners[strings.ToLower(strings.TrimSpace(uuid))]
	return ow, ok
}

func (s *BotStore) OwnerUUIDSet(userID int64) map[string]bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	res := make(map[string]bool)
	for uuid, ow := range s.state.Owners {
		if ow.OwnerID == userID {
			res[uuid] = true
		}
	}
	return res
}

func (s *BotStore) ResetUserQuota(userID int64) (BotUser, error) {
	s.mu.Lock()
	u, ok := s.state.Users[userID]
	if !ok {
		s.mu.Unlock()
		return BotUser{}, fmt.Errorf("user %d tidak ditemukan", userID)
	}
	u.SlotUsed = 0
	if u.SlotLimit < s.state.Settings.DefaultUserSlots {
		u.SlotLimit = s.state.Settings.DefaultUserSlots
	}
	if u.SlotLimit <= 0 {
		u.SlotLimit = 1
	}
	out := *u
	snap := s.saveSnapshotLocked()
	s.mu.Unlock()
	return out, s.persist(snap)
}

func (s *BotStore) AddUserQuota(userID int64, addSlots int) (BotUser, error) {
	if addSlots <= 0 {
		return BotUser{}, fmt.Errorf("jumlah tambahan kuota harus > 0")
	}
	s.mu.Lock()
	u, ok := s.state.Users[userID]
	if !ok {
		s.mu.Unlock()
		return BotUser{}, fmt.Errorf("user %d tidak ditemukan", userID)
	}
	u.SlotLimit += addSlots
	out := *u
	snap := s.saveSnapshotLocked()
	s.mu.Unlock()
	return out, s.persist(snap)
}

func (s *BotStore) AddAllUsersQuota(addSlots int, excludeAdmins map[int64]bool) (int, error) {
	if addSlots <= 0 {
		return 0, fmt.Errorf("jumlah tambahan kuota harus > 0")
	}
	s.mu.Lock()
	count := 0
	for id, u := range s.state.Users {
		if excludeAdmins != nil && excludeAdmins[id] {
			continue
		}
		u.SlotLimit += addSlots
		count++
	}
	snap := s.saveSnapshotLocked()
	s.mu.Unlock()
	return count, s.persist(snap)
}

func (s *BotStore) ResetAllUsersQuota(excludeAdmins map[int64]bool) (int, error) {
	s.mu.Lock()
	count := 0
	for id, u := range s.state.Users {
		if excludeAdmins != nil && excludeAdmins[id] {
			continue
		}
		u.SlotUsed = 0
		if u.SlotLimit < s.state.Settings.DefaultUserSlots {
			u.SlotLimit = s.state.Settings.DefaultUserSlots
		}
		if u.SlotLimit <= 0 {
			u.SlotLimit = 1
		}
		count++
	}
	snap := s.saveSnapshotLocked()
	s.mu.Unlock()
	return count, s.persist(snap)
}

func (s *BotStore) ExportState() BotState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.saveSnapshotLocked()
}

func (s *BotStore) RestoreState(loaded BotState) error {
	if loaded.Users == nil {
		loaded.Users = make(map[int64]*BotUser)
	}
	if loaded.Owners == nil {
		loaded.Owners = make(map[string]AccountOwner)
	}
	if loaded.Settings.DefaultUserSlots <= 0 {
		loaded.Settings.DefaultUserSlots = 1
	}
	if loaded.Settings.PublicAccess == nil {
		loaded.Settings.PublicAccess = boolPtr(true)
	}
	for i := range loaded.Settings.ForceJoinChannels {
		if strings.TrimSpace(loaded.Settings.ForceJoinChannels[i].ID) == "" {
			loaded.Settings.ForceJoinChannels[i].ID = randomShortID()
		}
	}

	usersCopy := make(map[int64]*BotUser, len(loaded.Users))
	for id, u := range loaded.Users {
		if u == nil {
			continue
		}
		cp := *u
		if cp.ID == 0 {
			cp.ID = id
		}
		if cp.SlotLimit <= 0 {
			cp.SlotLimit = loaded.Settings.DefaultUserSlots
		}
		if cp.SlotUsed < 0 {
			cp.SlotUsed = 0
		}
		usersCopy[id] = &cp
	}

	ownersCopy := make(map[string]AccountOwner, len(loaded.Owners))
	for k, v := range loaded.Owners {
		key := strings.ToLower(strings.TrimSpace(k))
		if key == "" {
			key = strings.ToLower(strings.TrimSpace(v.UUID))
		}
		if key == "" {
			continue
		}
		v.UUID = key
		ownersCopy[key] = v
	}

	s.mu.Lock()
	s.state = BotState{
		Settings: cloneGlobalSettings(loaded.Settings),
		Users:    usersCopy,
		Owners:   ownersCopy,
	}
	snap := s.saveSnapshotLocked()
	s.mu.Unlock()
	return s.persist(snap)
}
