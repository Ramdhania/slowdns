package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultUDPCap          = 1024
	DefaultKCPWindow       = 128
	DefaultPiggybackAckMs  = 10
	DefaultKCPIntervalMs   = 20
	DefaultKCPNoCongestion = true
	DefaultSmuxFrameSize   = 2048
	DefaultHCMTU           = 1232

	MinUDPCap         = 512
	MaxUDPCap         = 1232
	MinKCPWindow      = 32
	MaxKCPWindow      = 256
	MinPiggybackAckMs = 0
	MaxPiggybackAckMs = 20
	MinKCPIntervalMs  = 10
	MaxKCPIntervalMs  = 40
	MinSmuxFrameSize  = 1024
	MaxSmuxFrameSize  = 8192
	MinHCMTU          = 512
	MaxHCMTU          = 1400
)

// RuntimeTuning holds live performance tuning parameters for the primary server
// (MaxDNS, 1FTunnel, DeemXray, DNSVless Lite) and HTTP Custom (-mtu).
// Defaults match v5.0 (Balanced).
type RuntimeTuning struct {
	Preset          string `json:"preset"`
	UDPCap          int    `json:"udpCap"`
	KCPWindow       int    `json:"kcpWindow"`
	PiggybackAckMs  int    `json:"piggybackAckMs"`
	KCPIntervalMs   int    `json:"kcpIntervalMs"`
	KCPNoCongestion bool   `json:"kcpNoCongestion"`
	SmuxFrameSize   int    `json:"smuxFrameSize"`
	HCMTU           int    `json:"hcMTU"`
}

// TuningPatch specifies optional reset, preset, and/or individual overrides.
type TuningPatch struct {
	Reset           bool   `json:"reset,omitempty"`
	Preset          string `json:"preset,omitempty"`
	UDPCap          *int   `json:"udpCap,omitempty"`
	KCPWindow       *int   `json:"kcpWindow,omitempty"`
	PiggybackAckMs  *int   `json:"piggybackAckMs,omitempty"`
	KCPIntervalMs   *int   `json:"kcpIntervalMs,omitempty"`
	KCPNoCongestion *bool  `json:"kcpNoCongestion,omitempty"`
	SmuxFrameSize   *int   `json:"smuxFrameSize,omitempty"`
	HCMTU           *int   `json:"hcMTU,omitempty"`
}

// DefaultRuntimeTuning returns the exact v5.0 Balanced baseline (including HC MTU 1232).
func DefaultRuntimeTuning() RuntimeTuning {
	return RuntimeTuning{
		Preset:          "balanced",
		UDPCap:          DefaultUDPCap,
		KCPWindow:       DefaultKCPWindow,
		PiggybackAckMs:  DefaultPiggybackAckMs,
		KCPIntervalMs:   DefaultKCPIntervalMs,
		KCPNoCongestion: DefaultKCPNoCongestion,
		SmuxFrameSize:   DefaultSmuxFrameSize,
		HCMTU:           DefaultHCMTU,
	}
}

// PresetRuntimeTuning applies a named main-server preset while keeping hcMTU intact.
func PresetRuntimeTuning(name string, currentHCMTU int) (RuntimeTuning, error) {
	if currentHCMTU < MinHCMTU || currentHCMTU > MaxHCMTU {
		currentHCMTU = DefaultHCMTU
	}
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "lowping", "ultra-low-ping":
		return RuntimeTuning{
			Preset:          "lowping",
			UDPCap:          950,
			KCPWindow:       64,
			PiggybackAckMs:  12,
			KCPIntervalMs:   20,
			KCPNoCongestion: true,
			SmuxFrameSize:   2048,
			HCMTU:           currentHCMTU,
		}, nil
	case "balanced", "default", "v5.0":
		t := DefaultRuntimeTuning()
		t.HCMTU = currentHCMTU
		return t, nil
	case "maxspeed", "max-speed", "fast":
		return RuntimeTuning{
			Preset:          "maxspeed",
			UDPCap:          1232,
			KCPWindow:       256,
			PiggybackAckMs:  5,
			KCPIntervalMs:   20,
			KCPNoCongestion: true,
			SmuxFrameSize:   4096,
			HCMTU:           currentHCMTU,
		}, nil
	default:
		return RuntimeTuning{}, fmt.Errorf("unknown preset %q (use: lowping, balanced, maxspeed)", name)
	}
}

func detectTuningPreset(t RuntimeTuning) string {
	for _, p := range []string{"balanced", "lowping", "maxspeed"} {
		ref, err := PresetRuntimeTuning(p, t.HCMTU)
		if err != nil {
			continue
		}
		if t.UDPCap == ref.UDPCap &&
			t.KCPWindow == ref.KCPWindow &&
			t.PiggybackAckMs == ref.PiggybackAckMs &&
			t.KCPIntervalMs == ref.KCPIntervalMs &&
			t.KCPNoCongestion == ref.KCPNoCongestion &&
			t.SmuxFrameSize == ref.SmuxFrameSize {
			return p
		}
	}
	return "custom"
}

func (t RuntimeTuning) Validate() error {
	if t.UDPCap < MinUDPCap || t.UDPCap > MaxUDPCap {
		return fmt.Errorf("udpCap must be between %d and %d", MinUDPCap, MaxUDPCap)
	}
	if t.KCPWindow < MinKCPWindow || t.KCPWindow > MaxKCPWindow {
		return fmt.Errorf("kcpWindow must be between %d and %d", MinKCPWindow, MaxKCPWindow)
	}
	if t.PiggybackAckMs < MinPiggybackAckMs || t.PiggybackAckMs > MaxPiggybackAckMs {
		return fmt.Errorf("piggybackAckMs must be between %d and %d", MinPiggybackAckMs, MaxPiggybackAckMs)
	}
	if t.KCPIntervalMs < MinKCPIntervalMs || t.KCPIntervalMs > MaxKCPIntervalMs {
		return fmt.Errorf("kcpIntervalMs must be between %d and %d", MinKCPIntervalMs, MaxKCPIntervalMs)
	}
	if t.SmuxFrameSize < MinSmuxFrameSize || t.SmuxFrameSize > MaxSmuxFrameSize {
		return fmt.Errorf("smuxFrameSize must be between %d and %d", MinSmuxFrameSize, MaxSmuxFrameSize)
	}
	if t.HCMTU < MinHCMTU || t.HCMTU > MaxHCMTU {
		return fmt.Errorf("hcMTU must be between %d and %d", MinHCMTU, MaxHCMTU)
	}
	return nil
}

// TuningManager manages lock-free reads and atomic persistence of RuntimeTuning
// (tuning.json) and the HTTP Custom environment file (hc.env).
type TuningManager struct {
	mu        sync.Mutex
	filePath  string
	hcEnvPath string
	val       atomic.Value // stores RuntimeTuning
}

func NewTuningManager(filePath, hcEnvPath string) *TuningManager {
	m := &TuningManager{
		filePath:  strings.TrimSpace(filePath),
		hcEnvPath: strings.TrimSpace(hcEnvPath),
	}
	cur := DefaultRuntimeTuning()

	// Seed HC_MTU from existing hc.env if present.
	if m.hcEnvPath != "" {
		if v, ok := readHCEnvMTU(m.hcEnvPath); ok {
			cur.HCMTU = v
		}
	}

	// Overlay persisted tuning.json if present.
	if m.filePath != "" {
		if raw, err := os.ReadFile(m.filePath); err == nil {
			var p TuningPatch
			if err := json.Unmarshal(raw, &p); err == nil {
				if merged, err := applyTuningPatch(cur, p); err == nil {
					cur = merged
				}
			}
		}
	}

	cur.Preset = detectTuningPreset(cur)
	m.val.Store(cur)
	return m
}

func (m *TuningManager) Current() RuntimeTuning {
	if m == nil {
		return DefaultRuntimeTuning()
	}
	if v, ok := m.val.Load().(RuntimeTuning); ok {
		return v
	}
	return DefaultRuntimeTuning()
}

func (m *TuningManager) Update(patch TuningPatch) (updated RuntimeTuning, hcMTUChanged bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cur := m.Current()
	next, err := applyTuningPatch(cur, patch)
	if err != nil {
		return cur, false, err
	}

	if m.filePath != "" {
		data, err := json.MarshalIndent(next, "", "  ")
		if err != nil {
			return cur, false, err
		}
		data = append(data, '\n')
		if err := writeFileAtomic(m.filePath, data, 0o640); err != nil {
			return cur, false, fmt.Errorf("save tuning.json: %w", err)
		}
	}

	hcMTUChanged = next.HCMTU != cur.HCMTU
	if m.hcEnvPath != "" && (hcMTUChanged || !fileExists(m.hcEnvPath)) {
		envContent := fmt.Sprintf("HC_MTU=%d\n", next.HCMTU)
		if err := writeFileAtomic(m.hcEnvPath, []byte(envContent), 0o640); err != nil {
			return cur, false, fmt.Errorf("save hc.env: %w", err)
		}
	}

	m.val.Store(next)
	return next, hcMTUChanged, nil
}

// RequestVPSReboot writes a timestamped trigger file watched by dns-vless-vps-reboot.path.
// The systemd helper immediately deletes the trigger file before rebooting to prevent boot loops.
func (m *TuningManager) RequestVPSReboot() (string, error) {
	baseDir := "/etc/dns-vless-server"
	if m != nil && m.filePath != "" {
		baseDir = filepath.Dir(m.filePath)
	}
	triggerPath := filepath.Join(baseDir, ".reboot-request")
	payload := fmt.Sprintf("%d\n", time.Now().Unix())
	if err := writeFileAtomic(triggerPath, []byte(payload), 0o640); err != nil {
		return "", fmt.Errorf("write reboot trigger: %w", err)
	}
	return triggerPath, nil
}

func applyTuningPatch(base RuntimeTuning, patch TuningPatch) (RuntimeTuning, error) {
	next := base
	hasChange := false

	if patch.Reset {
		next = DefaultRuntimeTuning()
		hasChange = true
	}
	if strings.TrimSpace(patch.Preset) != "" && strings.ToLower(strings.TrimSpace(patch.Preset)) != "custom" {
		p, err := PresetRuntimeTuning(patch.Preset, next.HCMTU)
		if err != nil {
			return base, err
		}
		next = p
		hasChange = true
	}
	if patch.UDPCap != nil {
		next.UDPCap = *patch.UDPCap
		hasChange = true
	}
	if patch.KCPWindow != nil {
		next.KCPWindow = *patch.KCPWindow
		hasChange = true
	}
	if patch.PiggybackAckMs != nil {
		next.PiggybackAckMs = *patch.PiggybackAckMs
		hasChange = true
	}
	if patch.KCPIntervalMs != nil {
		next.KCPIntervalMs = *patch.KCPIntervalMs
		hasChange = true
	}
	if patch.KCPNoCongestion != nil {
		next.KCPNoCongestion = *patch.KCPNoCongestion
		hasChange = true
	}
	if patch.SmuxFrameSize != nil {
		next.SmuxFrameSize = *patch.SmuxFrameSize
		hasChange = true
	}
	if patch.HCMTU != nil {
		next.HCMTU = *patch.HCMTU
		hasChange = true
	}
	if !hasChange {
		return base, errors.New("no tuning fields provided")
	}
	if err := next.Validate(); err != nil {
		return base, err
	}
	next.Preset = detectTuningPreset(next)
	return next, nil
}

func readHCEnvMTU(path string) (int, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "HC_MTU=") {
			valStr := strings.TrimSpace(strings.Trim(strings.TrimPrefix(line, "HC_MTU="), `"'`))
			if v, err := strconv.Atoi(valStr); err == nil && v >= MinHCMTU && v <= MaxHCMTU {
				return v, true
			}
		}
	}
	return 0, false
}

func readKernelBBRStatus() string {
	raw, err := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control")
	if err != nil {
		return "unknown"
	}
	val := strings.TrimSpace(string(raw))
	if val == "" {
		return "unknown"
	}
	return val
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tuning-*.tmp")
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
	if err := tmp.Chmod(perm); err != nil {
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
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
