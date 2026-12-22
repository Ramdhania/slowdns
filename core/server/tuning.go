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
	TuningSchemaVersion = 3 // v6.2.1 anti-bufferbloat (window=512, nc=0, 15ms/20ms, 450B MTU)

	DefaultUDPCap          = 1232
	DefaultKCPWindow       = 512
	DefaultPiggybackAckMs  = 0 // 0 = exact v4.2-strict 200us fast check (zero worker stall)
	DefaultKCPIntervalMs   = 15
	DefaultKCPNoCongestion = false // nc=0: KCP congestion control active (prevents queueDrops & high ping)
	DefaultSmuxFrameSize   = 2048

	HCMTUModePlain  = "plain"
	HCMTUModeCustom = "custom"
	DefaultHCMTU    = 1232

	MinUDPCap         = 512
	MaxUDPCap         = 1232
	MinKCPWindow      = 32
	MaxKCPWindow      = 8192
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
// (MaxDNS, 1FTunnel, DeemXray, DNSVless Lite) and isolated HC launcher mode.
// By default HC runs in "plain" mode (no -mtu flag, 100% identical to v4.7),
// and primary-server changes never touch hc.env or restart dns-vless-hc.
type RuntimeTuning struct {
	SchemaVersion   int    `json:"schemaVersion,omitempty"`
	Preset          string `json:"preset"`
	UDPCap          int    `json:"udpCap"`
	KCPWindow       int    `json:"kcpWindow"`
	PiggybackAckMs  int    `json:"piggybackAckMs"`
	KCPIntervalMs   int    `json:"kcpIntervalMs"`
	KCPNoCongestion bool   `json:"kcpNoCongestion"`
	SmuxFrameSize   int    `json:"smuxFrameSize"`
	HCMTUMode       string `json:"hcMTUMode"`
	HCMTU           int    `json:"hcMTU"`
}

// TuningPatch specifies optional reset, preset, and/or individual overrides.
// Reset resets primary-server parameters only and leaves HC untouched so HC is
// never restarted unexpectedly; HC has its own explicit plain/custom controls.
type TuningPatch struct {
	SchemaVersion   int    `json:"schemaVersion,omitempty"`
	Reset           bool   `json:"reset,omitempty"`
	Preset          string `json:"preset,omitempty"`
	UDPCap          *int   `json:"udpCap,omitempty"`
	KCPWindow       *int   `json:"kcpWindow,omitempty"`
	PiggybackAckMs  *int   `json:"piggybackAckMs,omitempty"`
	KCPIntervalMs   *int   `json:"kcpIntervalMs,omitempty"`
	KCPNoCongestion *bool  `json:"kcpNoCongestion,omitempty"`
	SmuxFrameSize   *int   `json:"smuxFrameSize,omitempty"`
	HCMTUMode       string `json:"hcMTUMode,omitempty"`
	HCMTU           *int   `json:"hcMTU,omitempty"`
}

// DefaultRuntimeTuning returns the exact v4.2-strict primary baseline + Plain v4.7 HC mode.
func DefaultRuntimeTuning() RuntimeTuning {
	return RuntimeTuning{
		SchemaVersion:   TuningSchemaVersion,
		Preset:          "balanced",
		UDPCap:          DefaultUDPCap,
		KCPWindow:       DefaultKCPWindow,
		PiggybackAckMs:  DefaultPiggybackAckMs,
		KCPIntervalMs:   DefaultKCPIntervalMs,
		KCPNoCongestion: DefaultKCPNoCongestion,
		SmuxFrameSize:   DefaultSmuxFrameSize,
		HCMTUMode:       HCMTUModePlain,
		HCMTU:           DefaultHCMTU,
	}
}

// PresetRuntimeTuning returns a named main-server preset while keeping HC untouched.
func PresetRuntimeTuning(name string, currentHCMTUMode string, currentHCMTU int) (RuntimeTuning, error) {
	mode := normalizeHCMTUMode(currentHCMTUMode)
	if currentHCMTU < MinHCMTU || currentHCMTU > MaxHCMTU {
		currentHCMTU = DefaultHCMTU
	}
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "lowping", "ultra-low-ping":
		return RuntimeTuning{
			SchemaVersion:   TuningSchemaVersion,
			Preset:          "lowping",
			UDPCap:          1024,
			KCPWindow:       256,
			PiggybackAckMs:  0,
			KCPIntervalMs:   15,
			KCPNoCongestion: false,
			SmuxFrameSize:   2048,
			HCMTUMode:       mode,
			HCMTU:           currentHCMTU,
		}, nil
	case "balanced", "default", "v4.2", "v5.0":
		t := DefaultRuntimeTuning()
		t.HCMTUMode = mode
		t.HCMTU = currentHCMTU
		return t, nil
	case "maxspeed", "max-speed", "fast":
		return RuntimeTuning{
			SchemaVersion:   TuningSchemaVersion,
			Preset:          "maxspeed",
			UDPCap:          1232,
			KCPWindow:       1024,
			PiggybackAckMs:  0,
			KCPIntervalMs:   10,
			KCPNoCongestion: true,
			SmuxFrameSize:   4096,
			HCMTUMode:       mode,
			HCMTU:           currentHCMTU,
		}, nil
	default:
		return RuntimeTuning{}, fmt.Errorf("unknown preset %q (use: lowping, balanced, maxspeed)", name)
	}
}

func normalizeHCMTUMode(mode string) string {
	if strings.EqualFold(strings.TrimSpace(mode), HCMTUModeCustom) {
		return HCMTUModeCustom
	}
	return HCMTUModePlain
}

func detectTuningPreset(t RuntimeTuning) string {
	for _, p := range []string{"balanced", "lowping", "maxspeed"} {
		ref, err := PresetRuntimeTuning(p, t.HCMTUMode, t.HCMTU)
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
	if t.HCMTUMode != HCMTUModePlain && t.HCMTUMode != HCMTUModeCustom {
		return fmt.Errorf("hcMTUMode must be %q or %q", HCMTUModePlain, HCMTUModeCustom)
	}
	if t.HCMTU < MinHCMTU || t.HCMTU > MaxHCMTU {
		return fmt.Errorf("hcMTU must be between %d and %d", MinHCMTU, MaxHCMTU)
	}
	return nil
}

// TuningManager manages lock-free reads and atomic persistence of RuntimeTuning
// (tuning.json) and isolated HTTP Custom environment file (hc.env).
type TuningManager struct {
	mu            sync.Mutex
	filePath      string
	hcEnvPath     string
	kernelEnvPath string
	val           atomic.Value // stores RuntimeTuning
}

func NewTuningManager(filePath, hcEnvPath string) *TuningManager {
	kernelEnvPath := ""
	if strings.TrimSpace(filePath) != "" {
		kernelEnvPath = filepath.Join(filepath.Dir(strings.TrimSpace(filePath)), "kernel.env")
	}
	m := &TuningManager{
		filePath:      strings.TrimSpace(filePath),
		hcEnvPath:     strings.TrimSpace(hcEnvPath),
		kernelEnvPath: kernelEnvPath,
	}
	cur := DefaultRuntimeTuning()

	// Overlay persisted tuning.json first (primary server parameters).
	// Legacy tuning.json files from v5.x/v6.1 (schemaVersion < 2, which used 10ms piggyback &
	// 128 KCP window) are automatically upgraded to the fast v4.2-strict primary baseline while
	// preserving hcMTUMode/hcMTU completely untouched.
	migratedLegacy := false
	if m.filePath != "" {
		if raw, err := os.ReadFile(m.filePath); err == nil {
			var p TuningPatch
			if err := json.Unmarshal(raw, &p); err == nil {
				if p.SchemaVersion >= TuningSchemaVersion {
					if merged, err := applyTuningPatch(cur, p, true); err == nil {
						cur = merged
					}
				} else {
					// Preserve only HC settings from legacy file, upgrade primary to v4.2-strict
					if strings.TrimSpace(p.HCMTUMode) != "" {
						cur.HCMTUMode = normalizeHCMTUMode(p.HCMTUMode)
					}
					if p.HCMTU != nil && *p.HCMTU >= MinHCMTU && *p.HCMTU <= MaxHCMTU {
						cur.HCMTU = *p.HCMTU
					}
					migratedLegacy = true
				}
			}
		}
	}

	// Overlay hc.env LAST so the actual launcher environment file always stays
	// the authoritative source of truth for HC mode/MTU on startup.
	if m.hcEnvPath != "" {
		if mode, mtu, ok := readHCEnv(m.hcEnvPath); ok {
			cur.HCMTUMode = mode
			cur.HCMTU = mtu
		}
	}

	cur.SchemaVersion = TuningSchemaVersion
	cur.HCMTUMode = normalizeHCMTUMode(cur.HCMTUMode)
	cur.Preset = detectTuningPreset(cur)
	m.val.Store(cur)
	if migratedLegacy && m.filePath != "" {
		if data, err := json.MarshalIndent(cur, "", "  "); err == nil {
			_ = writeFileAtomic(m.filePath, append(data, '\n'), 0o640)
		}
	}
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

// Update persists tuning changes and returns hcReloadTriggered=true ONLY when
// HC's effective launch parameters actually changed (plain <-> custom, or custom MTU value).
// Pure primary-server updates NEVER write hc.env or trigger an HC restart.
func (m *TuningManager) Update(patch TuningPatch) (updated RuntimeTuning, hcReloadTriggered bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cur := m.Current()
	next, err := applyTuningPatch(cur, patch, false)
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

	hcReloadTriggered = (next.HCMTUMode != cur.HCMTUMode) ||
		(next.HCMTUMode == HCMTUModeCustom && next.HCMTU != cur.HCMTU)

	if m.hcEnvPath != "" && hcReloadTriggered {
		envContent := fmt.Sprintf("HC_MTU_MODE=%s\nHC_MTU=%d\n", next.HCMTUMode, next.HCMTU)
		if err := writeFileAtomic(m.hcEnvPath, []byte(envContent), 0o640); err != nil {
			return cur, false, fmt.Errorf("save hc.env: %w", err)
		}
	}

	m.val.Store(next)
	return next, hcReloadTriggered, nil
}

// RequestServiceRestart writes a timestamped trigger file watched by
// dns-vless-service-restart.path to restart dns-vless-server and dns-vless-hc
// (exact equivalent of `sudo dns-vlessctl restart && sudo systemctl restart dns-vless-hc`).
func (m *TuningManager) RequestServiceRestart() (string, error) {
	baseDir := "/etc/dns-vless-server"
	if m != nil && m.filePath != "" {
		baseDir = filepath.Dir(m.filePath)
	}
	triggerPath := filepath.Join(baseDir, ".restart-services-request")
	payload := fmt.Sprintf("%d\n", time.Now().Unix())
	if err := writeFileAtomic(triggerPath, []byte(payload), 0o640); err != nil {
		return "", fmt.Errorf("write service restart trigger: %w", err)
	}
	return triggerPath, nil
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

func applyTuningPatch(base RuntimeTuning, patch TuningPatch, loadingFromDisk bool) (RuntimeTuning, error) {
	next := base
	hasChange := false

	if patch.Reset {
		// Reset primary server parameters only; keep HC mode/MTU untouched.
		def := DefaultRuntimeTuning()
		def.HCMTUMode = base.HCMTUMode
		def.HCMTU = base.HCMTU
		next = def
		hasChange = true
	}
	if strings.TrimSpace(patch.Preset) != "" && strings.ToLower(strings.TrimSpace(patch.Preset)) != "custom" {
		p, err := PresetRuntimeTuning(patch.Preset, next.HCMTUMode, next.HCMTU)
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
		// When updating hcMTU via API without explicit hcMTUMode, activate custom mode.
		if !loadingFromDisk && strings.TrimSpace(patch.HCMTUMode) == "" {
			next.HCMTUMode = HCMTUModeCustom
		}
	}
	if strings.TrimSpace(patch.HCMTUMode) != "" {
		mode := strings.ToLower(strings.TrimSpace(patch.HCMTUMode))
		if mode != HCMTUModePlain && mode != HCMTUModeCustom {
			return base, fmt.Errorf("hcMTUMode must be %q or %q", HCMTUModePlain, HCMTUModeCustom)
		}
		next.HCMTUMode = mode
		hasChange = true
	}
	if !hasChange {
		return base, errors.New("no tuning fields provided")
	}
	if err := next.Validate(); err != nil {
		return base, err
	}
	next.SchemaVersion = TuningSchemaVersion
	next.Preset = detectTuningPreset(next)
	return next, nil
}

func readHCEnv(path string) (mode string, mtu int, ok bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", 0, false
	}
	mode = HCMTUModePlain
	mtu = DefaultHCMTU
	foundAny := false
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "HC_MTU_MODE=") {
			val := strings.ToLower(strings.TrimSpace(strings.Trim(strings.TrimPrefix(line, "HC_MTU_MODE="), `"'`)))
			if val == HCMTUModePlain || val == HCMTUModeCustom {
				mode = val
				foundAny = true
			}
		} else if strings.HasPrefix(line, "HC_MTU=") {
			valStr := strings.TrimSpace(strings.Trim(strings.TrimPrefix(line, "HC_MTU="), `"'`))
			if v, err := strconv.Atoi(valStr); err == nil && v >= MinHCMTU && v <= MaxHCMTU {
				mtu = v
				foundAny = true
			}
		}
	}
	return mode, mtu, foundAny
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
