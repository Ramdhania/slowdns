package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	KernelProfileDefault = "default" // Default Ubuntu (Tanpa File sysctl): cubic, fq_codel, buffer 208 KB
	KernelProfileIdeal   = "ideal"   // Setelan Ideal (Sweet Spot): bbr, fq, default 208 KB / max 8 MB
	KernelProfileHard    = "hard"    // Setelan Hard (Tuning Lama v5.2): bbr, fq, default 4 MB / max 16 MB
)

// KernelStatus reports the real-time Linux kernel networking parameters read
// directly from /proc/sys/net/* and classifies the active profile.
type KernelStatus struct {
	Profile         string `json:"profile"`
	DesiredProfile  string `json:"desiredProfile,omitempty"`
	TCPCC           string `json:"tcpCC"`
	Qdisc           string `json:"qdisc"`
	RmemDefault     int64  `json:"rmemDefault"`
	RmemMax         int64  `json:"rmemMax"`
	WmemDefault     int64  `json:"wmemDefault"`
	WmemMax         int64  `json:"wmemMax"`
	SysctlFileFound bool   `json:"sysctlFileFound"`
}

// NormalizeKernelProfile validates and canonicalizes a requested kernel profile name.
func NormalizeKernelProfile(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "default", "ubuntu", "cubic", "clean":
		return KernelProfileDefault, nil
	case "ideal", "sweetspot", "sweet-spot", "safe":
		return KernelProfileIdeal, nil
	case "hard", "v5.2", "v52", "aggressive":
		return KernelProfileHard, nil
	default:
		return "", fmt.Errorf("unknown kernel profile %q (use: default, ideal, hard)", raw)
	}
}

// DetectKernelProfile maps live kernel sysctl values into default / ideal / hard / custom.
func DetectKernelProfile(tcpCC, qdisc string, rmemDef, rmemMax, wmemDef, wmemMax int64) string {
	cc := strings.ToLower(strings.TrimSpace(tcpCC))
	switch {
	case cc == "cubic" && rmemDef <= 262144 && wmemDef <= 262144 && rmemMax <= 262144 && wmemMax <= 262144:
		return KernelProfileDefault
	case cc == "bbr" && rmemDef <= 262144 && wmemDef <= 262144 && rmemMax >= 4194304 && wmemMax >= 4194304:
		return KernelProfileIdeal
	case cc == "bbr" && rmemDef >= 2097152 && wmemDef >= 2097152 && rmemMax >= 8388608 && wmemMax >= 8388608:
		return KernelProfileHard
	default:
		return "custom"
	}
}

func readSysctlString(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func readSysctlInt64(path string) int64 {
	s := readSysctlString(path)
	v, _ := strconv.ParseInt(s, 10, 64)
	return v
}

func readKernelEnvProfile(path string) string {
	if strings.TrimSpace(path) == "" {
		return ""
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "KERNEL_PROFILE=") {
			val := strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "KERNEL_PROFILE=")), `"'`)
			if norm, err := NormalizeKernelProfile(val); err == nil {
				return norm
			}
		}
	}
	return ""
}

// ReadKernelStatus reads live kernel parameters from /proc/sys/net/*.
func ReadKernelStatus(kernelEnvPath string) KernelStatus {
	st := KernelStatus{
		DesiredProfile: readKernelEnvProfile(kernelEnvPath),
		TCPCC:          readSysctlString("/proc/sys/net/ipv4/tcp_congestion_control"),
		Qdisc:          readSysctlString("/proc/sys/net/core/default_qdisc"),
		RmemDefault:    readSysctlInt64("/proc/sys/net/core/rmem_default"),
		RmemMax:        readSysctlInt64("/proc/sys/net/core/rmem_max"),
		WmemDefault:    readSysctlInt64("/proc/sys/net/core/wmem_default"),
		WmemMax:        readSysctlInt64("/proc/sys/net/core/wmem_max"),
	}
	st.Profile = DetectKernelProfile(st.TCPCC, st.Qdisc, st.RmemDefault, st.RmemMax, st.WmemDefault, st.WmemMax)
	for _, f := range []string{"/etc/sysctl.d/99-slowdns-kernel.conf", "/etc/sysctl.d/99-slowdns-tuning.conf", "/etc/sysctl.d/99-slowdns-safe.conf"} {
		if _, err := os.Stat(f); err == nil {
			st.SysctlFileFound = true
			break
		}
	}
	return st
}

func (m *TuningManager) KernelEnvPath() string {
	if m == nil {
		return ""
	}
	if strings.TrimSpace(m.kernelEnvPath) != "" {
		return strings.TrimSpace(m.kernelEnvPath)
	}
	if strings.TrimSpace(m.filePath) != "" {
		return filepath.Join(filepath.Dir(strings.TrimSpace(m.filePath)), "kernel.env")
	}
	return ""
}

// CurrentKernelStatus returns the live kernel networking parameters on the VPS.
func (s *Server) CurrentKernelStatus() KernelStatus {
	envPath := ""
	if s != nil && s.tuning != nil {
		envPath = s.tuning.KernelEnvPath()
	}
	return ReadKernelStatus(envPath)
}

// RequestKernelProfile atomically writes kernel.env so the passive systemd path
// unit (dns-vless-kernel-apply.path) applies the selected profile live without
// restarting dns-vless-server or dns-vless-hc.
func (m *TuningManager) RequestKernelProfile(profile string) (KernelStatus, error) {
	norm, err := NormalizeKernelProfile(profile)
	if err != nil {
		return KernelStatus{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	envPath := m.KernelEnvPath()
	if envPath == "" {
		envPath = "/etc/dns-vless-server/kernel.env"
	}
	content := fmt.Sprintf("KERNEL_PROFILE=%s\n# updated=%d\n", norm, time.Now().UnixNano())
	if err := writeFileAtomic(envPath, []byte(content), 0o640); err != nil {
		return KernelStatus{}, fmt.Errorf("save kernel.env: %w", err)
	}

	// On production VPS path, wait briefly (<=600ms) for the systemd oneshot
	// helper to finish applying sysctl so the API response immediately shows
	// verified live values from /proc/sys/net/*.
	if envPath == "/etc/dns-vless-server/kernel.env" {
		deadline := time.Now().Add(600 * time.Millisecond)
		for time.Now().Before(deadline) {
			st := ReadKernelStatus(envPath)
			if st.Profile == norm {
				return st, nil
			}
			time.Sleep(75 * time.Millisecond)
		}
	}
	return ReadKernelStatus(envPath), nil
}
