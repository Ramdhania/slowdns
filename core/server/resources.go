package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ResourceProfileDefault    = "default"    // Default v6.4 (VPS 1-2 vCPU / 1-2 GB RAM)
	ResourceProfileBal2G      = "bal2g"      // 5 App Seimbang (VPS 2 vCPU / 2 GB RAM)
	ResourceProfileHC1FT2G    = "hc1ft2g"    // Fokus HC+1FT + 3x15 App Utama (VPS 2 vCPU / 2 GB RAM)
	ResourceProfileHC1FTMax2G = "hc1ftmax2g" // Fokus HC+1FT Max (VPS 2 vCPU / 2 GB RAM)
	ResourceProfileMax        = "max"        // Max CpRm (Target 150-250+ User / VPS 4 vCPU / 4 GB RAM)
	ResourceProfileCustom     = "custom"     // Custom bebas diatur Admin

	DefaultSrvGoMemLimitMB = 384
	DefaultSrvMemoryMaxMB  = 512
	DefaultFTGoMemLimitMB  = 192
	DefaultCfgMaxSessions  = 256
	DefaultCfgMaxStreams   = 2048
	DefaultCfgMaxQPS       = 50000

	Bal2GSrvGoMemLimitMB = 768
	Bal2GSrvMemoryMaxMB  = 1024
	Bal2GFTGoMemLimitMB  = 448
	Bal2GCfgMaxSessions  = 384
	Bal2GCfgMaxStreams   = 4096
	Bal2GCfgMaxQPS       = 80000

	HC1FT2GSrvGoMemLimitMB = 704
	HC1FT2GSrvMemoryMaxMB  = 960
	HC1FT2GFTGoMemLimitMB  = 448
	HC1FT2GCfgMaxSessions  = 320
	HC1FT2GCfgMaxStreams   = 4096
	HC1FT2GCfgMaxQPS       = 80000

	HC1FTMax2GSrvGoMemLimitMB = 640
	HC1FTMax2GSrvMemoryMaxMB  = 896
	HC1FTMax2GFTGoMemLimitMB  = 512
	HC1FTMax2GCfgMaxSessions  = 256
	HC1FTMax2GCfgMaxStreams   = 4096
	HC1FTMax2GCfgMaxQPS       = 80000

	MaxCpRmSrvGoMemLimitMB = 1536
	MaxCpRmSrvMemoryMaxMB  = 2048
	MaxCpRmFTGoMemLimitMB  = 768
	MaxCpRmCfgMaxSessions  = 512
	MaxCpRmCfgMaxStreams   = 4096
	MaxCpRmCfgMaxQPS       = 80000
)

// ResourceStatus holds the active RAM & CPU capacity limits for dns-vless-server,
// dns-vless-1ft, and config.json, plus live VPS hardware specs for admin guidance.
type ResourceStatus struct {
	Profile         string `json:"profile"`
	SrvGoMemLimitMB int    `json:"srvGoMemLimitMB"`
	SrvMemoryMaxMB  int    `json:"srvMemoryMaxMB"`
	FTGoMemLimitMB  int    `json:"ftGoMemLimitMB"`
	MaxSessions     int    `json:"maxSessions"`
	MaxStreams      int    `json:"maxStreams"`
	MaxQPS          int    `json:"maxQPS"`
	VPSCores        int    `json:"vpsCores"`
	VPSMemTotalMB   int64  `json:"vpsMemTotalMB"`
	DropInFound     bool   `json:"dropInFound"`
}

// ResourcePatch specifies a preset profile switch and/or custom overrides.
type ResourcePatch struct {
	Profile         string `json:"profile,omitempty"`
	SrvGoMemLimitMB *int   `json:"srvGoMemLimitMB,omitempty"`
	SrvMemoryMaxMB  *int   `json:"srvMemoryMaxMB,omitempty"`
	FTGoMemLimitMB  *int   `json:"ftGoMemLimitMB,omitempty"`
	MaxSessions     *int   `json:"maxSessions,omitempty"`
	MaxStreams      *int   `json:"maxStreams,omitempty"`
	MaxQPS          *int   `json:"maxQPS,omitempty"`
}

func DefaultResourceConfig() ResourceStatus {
	return ResourceStatus{
		Profile:         ResourceProfileDefault,
		SrvGoMemLimitMB: DefaultSrvGoMemLimitMB,
		SrvMemoryMaxMB:  DefaultSrvMemoryMaxMB,
		FTGoMemLimitMB:  DefaultFTGoMemLimitMB,
		MaxSessions:     DefaultCfgMaxSessions,
		MaxStreams:      DefaultCfgMaxStreams,
		MaxQPS:          DefaultCfgMaxQPS,
	}
}

func PresetResourceConfig(name string) (ResourceStatus, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "default", "std", "standard", "v6.4":
		return DefaultResourceConfig(), nil
	case "bal2g", "5app2g", "5app-2g", "balanced2g":
		return ResourceStatus{
			Profile:         ResourceProfileBal2G,
			SrvGoMemLimitMB: Bal2GSrvGoMemLimitMB,
			SrvMemoryMaxMB:  Bal2GSrvMemoryMaxMB,
			FTGoMemLimitMB:  Bal2GFTGoMemLimitMB,
			MaxSessions:     Bal2GCfgMaxSessions,
			MaxStreams:      Bal2GCfgMaxStreams,
			MaxQPS:          Bal2GCfgMaxQPS,
		}, nil
	case "hc1ft2g", "hc-1ft-2g", "hc1ft":
		return ResourceStatus{
			Profile:         ResourceProfileHC1FT2G,
			SrvGoMemLimitMB: HC1FT2GSrvGoMemLimitMB,
			SrvMemoryMaxMB:  HC1FT2GSrvMemoryMaxMB,
			FTGoMemLimitMB:  HC1FT2GFTGoMemLimitMB,
			MaxSessions:     HC1FT2GCfgMaxSessions,
			MaxStreams:      HC1FT2GCfgMaxStreams,
			MaxQPS:          HC1FT2GCfgMaxQPS,
		}, nil
	case "hc1ftmax2g", "hc1ftmax", "hc-1ft-max-2g":
		return ResourceStatus{
			Profile:         ResourceProfileHC1FTMax2G,
			SrvGoMemLimitMB: HC1FTMax2GSrvGoMemLimitMB,
			SrvMemoryMaxMB:  HC1FTMax2GSrvMemoryMaxMB,
			FTGoMemLimitMB:  HC1FTMax2GFTGoMemLimitMB,
			MaxSessions:     HC1FTMax2GCfgMaxSessions,
			MaxStreams:      HC1FTMax2GCfgMaxStreams,
			MaxQPS:          HC1FTMax2GCfgMaxQPS,
		}, nil
	case "max", "maxcprm", "max-cprm", "high", "100":
		return ResourceStatus{
			Profile:         ResourceProfileMax,
			SrvGoMemLimitMB: MaxCpRmSrvGoMemLimitMB,
			SrvMemoryMaxMB:  MaxCpRmSrvMemoryMaxMB,
			FTGoMemLimitMB:  MaxCpRmFTGoMemLimitMB,
			MaxSessions:     MaxCpRmCfgMaxSessions,
			MaxStreams:      MaxCpRmCfgMaxStreams,
			MaxQPS:          MaxCpRmCfgMaxQPS,
		}, nil
	default:
		return ResourceStatus{}, fmt.Errorf("unknown resource profile %q (use: default, bal2g, hc1ft2g, hc1ftmax2g, max)", name)
	}
}

func resourceMatches(a, b ResourceStatus) bool {
	return a.SrvGoMemLimitMB == b.SrvGoMemLimitMB &&
		a.SrvMemoryMaxMB == b.SrvMemoryMaxMB &&
		a.FTGoMemLimitMB == b.FTGoMemLimitMB &&
		a.MaxSessions == b.MaxSessions &&
		a.MaxStreams == b.MaxStreams &&
		a.MaxQPS == b.MaxQPS
}

func detectResourceProfile(r ResourceStatus) string {
	for _, name := range []string{
		ResourceProfileDefault,
		ResourceProfileBal2G,
		ResourceProfileHC1FT2G,
		ResourceProfileHC1FTMax2G,
		ResourceProfileMax,
	} {
		if p, err := PresetResourceConfig(name); err == nil && resourceMatches(r, p) {
			return name
		}
	}
	return ResourceProfileCustom
}

func (r ResourceStatus) Validate() error {
	if r.SrvGoMemLimitMB < 1 {
		return errors.New("srvGoMemLimitMB must be >= 1")
	}
	if r.SrvMemoryMaxMB < 0 {
		return errors.New("srvMemoryMaxMB must be >= 0 (0 = unlimited)")
	}
	if r.FTGoMemLimitMB < 1 {
		return errors.New("ftGoMemLimitMB must be >= 1")
	}
	if r.MaxSessions < 1 || r.MaxSessions > 1000000 {
		return errors.New("maxSessions must be between 1 and 1000000")
	}
	if r.MaxStreams < 1 || r.MaxStreams > 1000000 {
		return errors.New("maxStreams must be between 1 and 1000000")
	}
	if r.MaxQPS < 100 || r.MaxQPS > 100000000 {
		return errors.New("maxQPS must be between 100 and 100000000")
	}
	return nil
}

// ResourceManager persists /etc/dns-vless-server/resources.env so the passive
// systemd path unit (dns-vless-resources-apply.path) applies systemd drop-in
// RAM limits, 1FT GOMEMLIMIT, and config.json session/stream/QPS bounds safely.
type ResourceManager struct {
	mu      sync.Mutex
	envPath string
}

func NewResourceManager(envPath string) *ResourceManager {
	return &ResourceManager{envPath: strings.TrimSpace(envPath)}
}

func readResourcesEnv(path string, fallback ResourceStatus) (ResourceStatus, bool) {
	if strings.TrimSpace(path) == "" {
		return fallback, false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return fallback, false
	}
	r := fallback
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
		case "SRV_GOMEMLIMIT_MB":
			if n, err := strconv.Atoi(v); err == nil && n >= 1 {
				r.SrvGoMemLimitMB = n
				foundAny = true
			}
		case "SRV_MEMORYMAX_MB":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				r.SrvMemoryMaxMB = n
				foundAny = true
			}
		case "FT_GOMEMLIMIT_MB":
			if n, err := strconv.Atoi(v); err == nil && n >= 1 {
				r.FTGoMemLimitMB = n
				foundAny = true
			}
		case "CFG_MAX_SESSIONS":
			if n, err := strconv.Atoi(v); err == nil && n >= 1 {
				r.MaxSessions = n
				foundAny = true
			}
		case "CFG_MAX_STREAMS":
			if n, err := strconv.Atoi(v); err == nil && n >= 1 {
				r.MaxStreams = n
				foundAny = true
			}
		case "CFG_MAX_QPS":
			if n, err := strconv.Atoi(v); err == nil && n >= 100 {
				r.MaxQPS = n
				foundAny = true
			}
		}
	}
	r.Profile = detectResourceProfile(r)
	return r, foundAny
}

func (s *Server) CurrentResourceStatus() ResourceStatus {
	base := DefaultResourceConfig()
	if s != nil {
		if s.cfg.MaxSessions > 0 {
			base.MaxSessions = s.cfg.MaxSessions
		}
		if s.cfg.MaxStreams > 0 {
			base.MaxStreams = s.cfg.MaxStreams
		}
		if s.cfg.MaxQPS > 0 {
			base.MaxQPS = s.cfg.MaxQPS
		}
	}
	envPath := ""
	if s != nil && s.resources != nil {
		envPath = s.resources.envPath
	}
	st, _ := readResourcesEnv(envPath, base)
	st.Profile = detectResourceProfile(st)
	st.VPSCores = runtime.NumCPU()
	memTotal, _, _, _, _ := readProcMemInfo()
	st.VPSMemTotalMB = int64(memTotal / (1024 * 1024))
	if _, err := os.Stat("/etc/systemd/system/dns-vless-server.service.d/99-resources.conf"); err == nil {
		st.DropInFound = true
	}
	return st
}

func (m *ResourceManager) Update(current ResourceStatus, patch ResourcePatch) (ResourceStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	next := current
	hasChange := false

	if strings.TrimSpace(patch.Profile) != "" && !strings.EqualFold(strings.TrimSpace(patch.Profile), ResourceProfileCustom) {
		p, err := PresetResourceConfig(patch.Profile)
		if err != nil {
			return current, err
		}
		p.VPSCores = current.VPSCores
		p.VPSMemTotalMB = current.VPSMemTotalMB
		p.DropInFound = current.DropInFound
		next = p
		hasChange = true
	}
	if patch.SrvGoMemLimitMB != nil {
		next.SrvGoMemLimitMB = *patch.SrvGoMemLimitMB
		hasChange = true
	}
	if patch.SrvMemoryMaxMB != nil {
		next.SrvMemoryMaxMB = *patch.SrvMemoryMaxMB
		hasChange = true
	}
	if patch.FTGoMemLimitMB != nil {
		next.FTGoMemLimitMB = *patch.FTGoMemLimitMB
		hasChange = true
	}
	if patch.MaxSessions != nil {
		next.MaxSessions = *patch.MaxSessions
		hasChange = true
	}
	if patch.MaxStreams != nil {
		next.MaxStreams = *patch.MaxStreams
		hasChange = true
	}
	if patch.MaxQPS != nil {
		next.MaxQPS = *patch.MaxQPS
		hasChange = true
	}
	if !hasChange {
		return current, errors.New("no resource fields provided")
	}
	if err := next.Validate(); err != nil {
		return current, err
	}
	next.Profile = detectResourceProfile(next)

	envPath := m.envPath
	if envPath == "" {
		envPath = filepath.Join("/etc/dns-vless-server", "resources.env")
	}
	content := fmt.Sprintf(
		"RES_PROFILE=%s\nSRV_GOMEMLIMIT_MB=%d\nSRV_MEMORYMAX_MB=%d\nFT_GOMEMLIMIT_MB=%d\nCFG_MAX_SESSIONS=%d\nCFG_MAX_STREAMS=%d\nCFG_MAX_QPS=%d\n# updated=%d\n",
		next.Profile,
		next.SrvGoMemLimitMB,
		next.SrvMemoryMaxMB,
		next.FTGoMemLimitMB,
		next.MaxSessions,
		next.MaxStreams,
		next.MaxQPS,
		time.Now().UnixNano(),
	)
	if err := writeFileAtomic(envPath, []byte(content), 0o640); err != nil {
		return current, fmt.Errorf("save resources.env: %w", err)
	}
	return next, nil
}
