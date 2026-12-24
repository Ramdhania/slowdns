package server

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// TrafficBucket represents a single RX/TX traffic summary row (daily, weekly, monthly, yearly, or total).
type TrafficBucket struct {
	Label      string `json:"label"`
	SubLabel   string `json:"subLabel,omitempty"`
	RXBytes    uint64 `json:"rxBytes"`
	TXBytes    uint64 `json:"txBytes"`
	TotalBytes uint64 `json:"totalBytes"`
}

// VPSTraffic holds vnStat traffic history (daily, weekly, monthly, all-time) plus kernel live & since-boot counters.
type VPSTraffic struct {
	Interface       string          `json:"interface"`
	VnstatAvailable bool            `json:"vnstatAvailable"`
	VnstatVersion   string          `json:"vnstatVersion,omitempty"`
	VnstatNote      string          `json:"vnstatNote,omitempty"`
	CreatedDate     string          `json:"createdDate,omitempty"`
	UpdatedAt       string          `json:"updatedAt,omitempty"`
	Today           TrafficBucket   `json:"today"`
	Week7Days       TrafficBucket   `json:"week7Days"`
	ThisMonth       TrafficBucket   `json:"thisMonth"`
	AllTime         TrafficBucket   `json:"allTime"`
	Daily           []TrafficBucket `json:"daily"`
	Weekly          []TrafficBucket `json:"weekly"`
	Monthly         []TrafficBucket `json:"monthly"`
	Yearly          []TrafficBucket `json:"yearly"`
	BootRXBytes     uint64          `json:"bootRxBytes"`
	BootTXBytes     uint64          `json:"bootTxBytes"`
	LiveRXBps       float64         `json:"liveRxBps"`
	LiveTXBps       float64         `json:"liveTxBps"`
}

// VPSProcess represents a single process snapshot with real-time htop-style CPU% and memory usage.
type VPSProcess struct {
	PID        int     `json:"pid"`
	User       string  `json:"user"`
	State      string  `json:"state"`
	CPUPercent float64 `json:"cpuPercent"`
	MemPercent float64 `json:"memPercent"`
	RSSBytes   uint64  `json:"rssBytes"`
	Threads    int     `json:"threads"`
	Command    string  `json:"command"`
}

// VPSStats is the complete real-time htop + vnStat payload returned by GET /api/system/vps.
type VPSStats struct {
	Hostname        string       `json:"hostname"`
	OS              string       `json:"os"`
	Kernel          string       `json:"kernel"`
	UptimeSec       uint64       `json:"uptimeSec"`
	Load1           float64      `json:"load1"`
	Load5           float64      `json:"load5"`
	Load15          float64      `json:"load15"`
	TasksTotal      int          `json:"tasksTotal"`
	ThreadsTotal    int          `json:"threadsTotal"`
	TasksRunning    int          `json:"tasksRunning"`
	CPUCores        int          `json:"cpuCores"`
	CPUTotalPercent float64      `json:"cpuTotalPercent"`
	CoreCPUPercents []float64    `json:"coreCpuPercents"`
	MemTotalBytes   uint64       `json:"memTotalBytes"`
	MemUsedBytes    uint64       `json:"memUsedBytes"`
	MemAvailBytes   uint64       `json:"memAvailBytes"`
	MemPercent      float64      `json:"memPercent"`
	SwapTotalBytes  uint64       `json:"swapTotalBytes"`
	SwapUsedBytes   uint64       `json:"swapUsedBytes"`
	SwapPercent     float64      `json:"swapPercent"`
	DiskTotalBytes  uint64       `json:"diskTotalBytes"`
	DiskUsedBytes   uint64       `json:"diskUsedBytes"`
	DiskAvailBytes  uint64       `json:"diskAvailBytes"`
	DiskPercent     float64      `json:"diskPercent"`
	TopProcesses    []VPSProcess `json:"topProcesses"`
	TopMemProcesses []VPSProcess `json:"topMemProcesses"`
	Traffic         VPSTraffic   `json:"traffic"`
	SampledAt       string       `json:"sampledAt"`
}

type cpuTickSample struct {
	total uint64
	idle  uint64
}

type procTickSample struct {
	ticks   uint64
	rss     uint64
	threads int
	state   string
	comm    string
}

// CollectVPSStats gathers real-time htop-style CPU/RAM/Swap/Disk/Process metrics
// over a 350ms sampling window together with vnStat daily/weekly/monthly/all-time traffic.
func CollectVPSStats(ctx context.Context) VPSStats {
	st := VPSStats{
		SampledAt: time.Now().UTC().Format(time.RFC3339),
	}
	if h, err := os.Hostname(); err == nil {
		st.Hostname = h
	}
	st.OS = readOSPrettyName()
	st.Kernel = readKernelRelease()

	primaryIface := detectPrimaryInterface()

	// Sample 1: CPU, network bytes, and per-process ticks
	cpuAgg1, cpuCores1 := readProcStatCPU()
	net1 := readProcNetDev()
	procs1 := readProcTicks()
	t1 := time.Now()

	// Short sampling window (350ms) for accurate real-time htop CPU% and live net speed
	timer := time.NewTimer(350 * time.Millisecond)
	select {
	case <-timer.C:
	case <-ctx.Done():
		timer.Stop()
	}

	// Sample 2
	t2 := time.Now()
	dt := t2.Sub(t1).Seconds()
	if dt <= 0.01 {
		dt = 0.35
	}
	cpuAgg2, cpuCores2 := readProcStatCPU()
	net2 := readProcNetDev()
	procs2 := readProcTicks()

	// Total & per-core CPU%
	st.CPUTotalPercent = round1(calcCPUPercent(cpuAgg1, cpuAgg2))
	numCores := len(cpuCores2)
	if numCores == 0 {
		numCores = 1
	}
	st.CPUCores = numCores
	st.CoreCPUPercents = make([]float64, 0, len(cpuCores2))
	for i := range cpuCores2 {
		var prev cpuTickSample
		if i < len(cpuCores1) {
			prev = cpuCores1[i]
		}
		st.CoreCPUPercents = append(st.CoreCPUPercents, round1(calcCPUPercent(prev, cpuCores2[i])))
	}

	// Memory & Swap
	memTotal, memUsed, memAvail, swapTotal, swapUsed := readProcMemInfo()
	st.MemTotalBytes = memTotal
	st.MemUsedBytes = memUsed
	st.MemAvailBytes = memAvail
	if memTotal > 0 {
		st.MemPercent = round1(float64(memUsed) * 100.0 / float64(memTotal))
	}
	st.SwapTotalBytes = swapTotal
	st.SwapUsedBytes = swapUsed
	if swapTotal > 0 {
		st.SwapPercent = round1(float64(swapUsed) * 100.0 / float64(swapTotal))
	}

	// Disk usage on root filesystem
	var sfs syscall.Statfs_t
	if err := syscall.Statfs("/", &sfs); err == nil && sfs.Blocks > 0 {
		bsize := uint64(sfs.Bsize)
		st.DiskTotalBytes = sfs.Blocks * bsize
		st.DiskAvailBytes = sfs.Bavail * bsize
		free := sfs.Bfree * bsize
		if st.DiskTotalBytes >= free {
			st.DiskUsedBytes = st.DiskTotalBytes - free
		}
		if st.DiskTotalBytes > 0 {
			st.DiskPercent = round1(float64(st.DiskUsedBytes) * 100.0 / float64(st.DiskTotalBytes))
		}
	}

	// Uptime & Load Average
	st.UptimeSec = readProcUptime()
	st.Load1, st.Load5, st.Load15 = readProcLoadAvg()

	// Process list (real-time CPU% like htop: 100% = 1 full core)
	deltaAggTotal := uint64(0)
	if cpuAgg2.total > cpuAgg1.total {
		deltaAggTotal = cpuAgg2.total - cpuAgg1.total
	}
	uidMap := readPasswdUsers()
	allProcs := make([]VPSProcess, 0, len(procs2))
	tasksRunning := 0
	threadsTotal := 0
	for pid, p2 := range procs2 {
		threadsTotal += p2.threads
		if p2.state == "R" {
			tasksRunning++
		}
		var cpuPct float64
		if p1, ok := procs1[pid]; ok && deltaAggTotal > 0 && p2.ticks >= p1.ticks {
			dProc := p2.ticks - p1.ticks
			cpuPct = float64(dProc) * float64(numCores) * 100.0 / float64(deltaAggTotal)
			maxPct := float64(numCores) * 100.0
			if cpuPct > maxPct {
				cpuPct = maxPct
			}
		}
		var memPct float64
		if memTotal > 0 && p2.rss > 0 {
			memPct = float64(p2.rss) * 100.0 / float64(memTotal)
		}
		allProcs = append(allProcs, VPSProcess{
			PID:        pid,
			User:       readProcUser(pid, uidMap),
			State:      p2.state,
			CPUPercent: round1(cpuPct),
			MemPercent: round1(memPct),
			RSSBytes:   p2.rss,
			Threads:    p2.threads,
			Command:    readProcCommand(pid, p2.comm),
		})
	}
	st.TasksTotal = len(procs2)
	st.ThreadsTotal = threadsTotal
	st.TasksRunning = tasksRunning

	// Top 12 by real-time CPU%
	byCPU := make([]VPSProcess, len(allProcs))
	copy(byCPU, allProcs)
	sort.Slice(byCPU, func(i, j int) bool {
		if byCPU[i].CPUPercent != byCPU[j].CPUPercent {
			return byCPU[i].CPUPercent > byCPU[j].CPUPercent
		}
		if byCPU[i].RSSBytes != byCPU[j].RSSBytes {
			return byCPU[i].RSSBytes > byCPU[j].RSSBytes
		}
		return byCPU[i].PID < byCPU[j].PID
	})
	if len(byCPU) > 12 {
		byCPU = byCPU[:12]
	}
	st.TopProcesses = byCPU

	// Top 12 by RAM usage
	byMem := make([]VPSProcess, len(allProcs))
	copy(byMem, allProcs)
	sort.Slice(byMem, func(i, j int) bool {
		if byMem[i].RSSBytes != byMem[j].RSSBytes {
			return byMem[i].RSSBytes > byMem[j].RSSBytes
		}
		if byMem[i].CPUPercent != byMem[j].CPUPercent {
			return byMem[i].CPUPercent > byMem[j].CPUPercent
		}
		return byMem[i].PID < byMem[j].PID
	})
	if len(byMem) > 12 {
		byMem = byMem[:12]
	}
	st.TopMemProcesses = byMem

	// Pick best network interface if default-route lookup didn't match /proc/net/dev
	if primaryIface == "" || !hasNetIface(net2, primaryIface) {
		primaryIface = pickBusiestNetIface(net2)
	}
	var bootRX, bootTX uint64
	var liveRXBps, liveTXBps float64
	if cur, ok := net2[primaryIface]; ok {
		bootRX = cur[0]
		bootTX = cur[1]
		if prev, ok2 := net1[primaryIface]; ok2 {
			if cur[0] >= prev[0] {
				liveRXBps = float64(cur[0]-prev[0]) / dt
			}
			if cur[1] >= prev[1] {
				liveTXBps = float64(cur[1]-prev[1]) / dt
			}
		}
	}

	// vnStat daily / weekly / monthly / all-time traffic
	tr := collectVnstatTraffic(ctx, primaryIface, time.Now())
	tr.BootRXBytes = bootRX
	tr.BootTXBytes = bootTX
	tr.LiveRXBps = round1(liveRXBps)
	tr.LiveTXBps = round1(liveTXBps)
	if tr.Interface == "" {
		tr.Interface = primaryIface
	}
	st.Traffic = tr
	return st
}

func round1(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return math.Round(v*10) / 10
}

func calcCPUPercent(a, b cpuTickSample) float64 {
	if b.total <= a.total {
		return 0
	}
	dt := float64(b.total - a.total)
	di := float64(0)
	if b.idle >= a.idle {
		di = float64(b.idle - a.idle)
	}
	busy := dt - di
	if busy < 0 {
		return 0
	}
	pct := (busy / dt) * 100.0
	if pct > 100 {
		pct = 100
	}
	return pct
}

func readProcStatCPU() (agg cpuTickSample, cores []cpuTickSample) {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return agg, nil
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "cpu") {
			if len(cores) > 0 {
				break
			}
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		var sum, idle uint64
		for i := 1; i < len(fields); i++ {
			v, _ := strconv.ParseUint(fields[i], 10, 64)
			sum += v
			if i == 4 || i == 5 { // idle + iowait
				idle += v
			}
		}
		sample := cpuTickSample{total: sum, idle: idle}
		if fields[0] == "cpu" {
			agg = sample
		} else {
			cores = append(cores, sample)
		}
	}
	return agg, cores
}

func readProcMemInfo() (memTotal, memUsed, memAvail, swapTotal, swapUsed uint64) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}
	var memFree, buffers, cached, swapFree uint64
	hasAvail := false
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		valKB, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		valB := valKB * 1024
		switch fields[0] {
		case "MemTotal:":
			memTotal = valB
		case "MemAvailable:":
			memAvail = valB
			hasAvail = true
		case "MemFree:":
			memFree = valB
		case "Buffers:":
			buffers = valB
		case "Cached:":
			cached = valB
		case "SwapTotal:":
			swapTotal = valB
		case "SwapFree:":
			swapFree = valB
		}
	}
	if !hasAvail {
		memAvail = memFree + buffers + cached
	}
	if memTotal >= memAvail {
		memUsed = memTotal - memAvail
	}
	if swapTotal >= swapFree {
		swapUsed = swapTotal - swapFree
	}
	return
}

func readProcUptime() uint64 {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0
	}
	f, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || f < 0 {
		return 0
	}
	return uint64(f)
}

func readProcLoadAvg() (l1, l5, l15 float64) {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return
	}
	fields := strings.Fields(string(raw))
	if len(fields) >= 3 {
		l1, _ = strconv.ParseFloat(fields[0], 64)
		l5, _ = strconv.ParseFloat(fields[1], 64)
		l15, _ = strconv.ParseFloat(fields[2], 64)
	}
	return
}

func readOSPrettyName() string {
	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "Linux"
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"'`)
		}
	}
	return "Linux"
}

func readKernelRelease() string {
	raw, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func readPasswdUsers() map[int]string {
	out := make(map[int]string, 32)
	raw, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		parts := strings.Split(line, ":")
		if len(parts) < 3 {
			continue
		}
		if uid, err := strconv.Atoi(parts[2]); err == nil {
			out[uid] = parts[0]
		}
	}
	return out
}

func readProcTicks() map[int]procTickSample {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	pageSize := uint64(os.Getpagesize())
	out := make(map[int]procTickSample, 128)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if err != nil {
			continue
		}
		s := string(raw)
		lp := strings.IndexByte(s, '(')
		rp := strings.LastIndexByte(s, ')')
		if lp < 0 || rp <= lp || rp+2 >= len(s) {
			continue
		}
		comm := s[lp+1 : rp]
		rest := strings.Fields(s[rp+2:])
		if len(rest) < 22 {
			continue
		}
		utime, _ := strconv.ParseUint(rest[11], 10, 64)
		stime, _ := strconv.ParseUint(rest[12], 10, 64)
		threads, _ := strconv.Atoi(rest[17])
		if threads < 1 {
			threads = 1
		}
		rssPages, _ := strconv.ParseInt(rest[21], 10, 64)
		var rssBytes uint64
		if rssPages > 0 {
			rssBytes = uint64(rssPages) * pageSize
		}
		out[pid] = procTickSample{
			ticks:   utime + stime,
			rss:     rssBytes,
			threads: threads,
			state:   rest[0],
			comm:    comm,
		}
	}
	return out
}

func readProcUser(pid int, uidMap map[int]string) string {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return "?"
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if uid, err := strconv.Atoi(fields[1]); err == nil {
					if name, ok := uidMap[uid]; ok {
						return name
					}
					return strconv.Itoa(uid)
				}
			}
			break
		}
	}
	return "?"
}

func readProcCommand(pid int, comm string) string {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err == nil && len(raw) > 0 {
		parts := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
		clean := make([]string, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				clean = append(clean, p)
			}
		}
		if len(clean) > 0 {
			cmd := strings.Join(clean, " ")
			if len(cmd) > 80 {
				cmd = cmd[:77] + "..."
			}
			return cmd
		}
	}
	return comm
}

func detectPrimaryInterface() string {
	raw, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == "00000000" && fields[0] != "lo" {
			return fields[0]
		}
	}
	return ""
}

func readProcNetDev() map[string][2]uint64 {
	out := make(map[string][2]uint64)
	raw, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		iface := strings.TrimSpace(line[:idx])
		fields := strings.Fields(line[idx+1:])
		if len(fields) < 9 {
			continue
		}
		rx, _ := strconv.ParseUint(fields[0], 10, 64)
		tx, _ := strconv.ParseUint(fields[8], 10, 64)
		out[iface] = [2]uint64{rx, tx}
	}
	return out
}

func hasNetIface(m map[string][2]uint64, name string) bool {
	_, ok := m[name]
	return ok
}

func pickBusiestNetIface(m map[string][2]uint64) string {
	bestName := ""
	var bestTotal uint64
	for name, vals := range m {
		if name == "lo" || strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "br-") {
			continue
		}
		tot := vals[0] + vals[1]
		if bestName == "" || tot > bestTotal {
			bestName = name
			bestTotal = tot
		}
	}
	return bestName
}

// ==============================================================================
// vnStat JSON Parser (supports both vnStat 2.x bytes and vnStat 1.x KiB)
// ==============================================================================

func collectVnstatTraffic(ctx context.Context, preferredIface string, now time.Time) VPSTraffic {
	tr := VPSTraffic{Interface: preferredIface}
	vnBin, err := exec.LookPath("vnstat")
	if err != nil {
		tr.VnstatNote = "vnstat belum terpasang (jalankan: sudo apt install -y vnstat && sudo systemctl enable --now vnstat)"
		return tr
	}
	vctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(vctx, vnBin, "--json").Output()
	if err != nil {
		tr.VnstatNote = "vnstat sedang menginisialisasi database (tunggu ±5 menit setelah instalasi)"
		return tr
	}
	parsed, err := parseVnstatJSON(out, preferredIface, now)
	if err != nil {
		tr.VnstatNote = "data vnstat belum tersedia (" + err.Error() + ")"
		return tr
	}
	return parsed
}

type vnstatDate struct {
	Year  int `json:"year"`
	Month int `json:"month"`
	Day   int `json:"day"`
}

type vnstatTime struct {
	Hour   int `json:"hour"`
	Minute int `json:"minute"`
}

type vnstatStamp struct {
	Date vnstatDate `json:"date"`
	Time vnstatTime `json:"time"`
}

type vnstatEntry struct {
	Date vnstatDate `json:"date"`
	RX   uint64     `json:"rx"`
	TX   uint64     `json:"tx"`
}

type vnstatTrafficJSON struct {
	Total  vnstatEntry   `json:"total"`
	Day    []vnstatEntry `json:"day"`
	Days   []vnstatEntry `json:"days"` // v1
	Month  []vnstatEntry `json:"month"`
	Months []vnstatEntry `json:"months"` // v1
	Year   []vnstatEntry `json:"year"`
}

type vnstatIfaceJSON struct {
	Name    string            `json:"name"`
	ID      string            `json:"id"` // v1
	Created vnstatStamp       `json:"created"`
	Updated vnstatStamp       `json:"updated"`
	Traffic vnstatTrafficJSON `json:"traffic"`
}

type vnstatRootJSON struct {
	VnstatVersion string            `json:"vnstatversion"`
	JSONVersion   string            `json:"jsonversion"`
	Interfaces    []vnstatIfaceJSON `json:"interfaces"`
}

var idMonthShort = [...]string{"", "Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des"}

func monthShortID(m int) string {
	if m >= 1 && m <= 12 {
		return idMonthShort[m]
	}
	return fmt.Sprintf("%02d", m)
}

func parseVnstatJSON(raw []byte, preferredIface string, now time.Time) (VPSTraffic, error) {
	var root vnstatRootJSON
	if err := json.Unmarshal(raw, &root); err != nil {
		return VPSTraffic{}, fmt.Errorf("invalid vnstat json: %w", err)
	}
	if len(root.Interfaces) == 0 {
		return VPSTraffic{}, fmt.Errorf("no interfaces in vnstat db")
	}

	// Pick matching interface, else non-lo interface with highest all-time traffic
	var sel *vnstatIfaceJSON
	for i := range root.Interfaces {
		name := root.Interfaces[i].Name
		if name == "" {
			name = root.Interfaces[i].ID
		}
		if preferredIface != "" && name == preferredIface {
			sel = &root.Interfaces[i]
			break
		}
	}
	if sel == nil {
		var bestTot uint64
		for i := range root.Interfaces {
			name := root.Interfaces[i].Name
			if name == "" {
				name = root.Interfaces[i].ID
			}
			if name == "lo" {
				continue
			}
			tot := root.Interfaces[i].Traffic.Total.RX + root.Interfaces[i].Traffic.Total.TX
			if sel == nil || tot > bestTot {
				sel = &root.Interfaces[i]
				bestTot = tot
			}
		}
	}
	if sel == nil {
		sel = &root.Interfaces[0]
	}

	ifaceName := sel.Name
	if ifaceName == "" {
		ifaceName = sel.ID
	}
	mult := uint64(1)
	if strings.TrimSpace(root.JSONVersion) == "1" {
		mult = 1024 // vnStat JSON v1 reports KiB
	}

	tr := VPSTraffic{
		Interface:       ifaceName,
		VnstatAvailable: true,
		VnstatVersion:   root.VnstatVersion,
	}
	if sel.Created.Date.Year > 0 {
		tr.CreatedDate = fmt.Sprintf("%02d %s %04d", sel.Created.Date.Day, monthShortID(sel.Created.Date.Month), sel.Created.Date.Year)
	}
	if sel.Updated.Date.Year > 0 {
		tr.UpdatedAt = fmt.Sprintf("%02d %s %04d %02d:%02d",
			sel.Updated.Date.Day, monthShortID(sel.Updated.Date.Month), sel.Updated.Date.Year,
			sel.Updated.Time.Hour, sel.Updated.Time.Minute)
	}

	// All-time total
	allRX := sel.Traffic.Total.RX * mult
	allTX := sel.Traffic.Total.TX * mult
	tr.AllTime = TrafficBucket{
		Label:      "All-Time",
		SubLabel:   tr.CreatedDate,
		RXBytes:    allRX,
		TXBytes:    allTX,
		TotalBytes: allRX + allTX,
	}

	// Daily entries (support both v2 .Day and v1 .Days)
	daysRaw := sel.Traffic.Day
	if len(daysRaw) == 0 {
		daysRaw = sel.Traffic.Days
	}
	type datedDay struct {
		t  time.Time
		rx uint64
		tx uint64
	}
	days := make([]datedDay, 0, len(daysRaw))
	for _, d := range daysRaw {
		if d.Date.Year <= 0 || d.Date.Month <= 0 || d.Date.Day <= 0 {
			continue
		}
		dt := time.Date(d.Date.Year, time.Month(d.Date.Month), d.Date.Day, 0, 0, 0, 0, time.UTC)
		days = append(days, datedDay{t: dt, rx: d.RX * mult, tx: d.TX * mult})
	}
	sort.Slice(days, func(i, j int) bool { return days[i].t.After(days[j].t) })

	todayDate := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	cutoff7d := todayDate.AddDate(0, 0, -6)

	type weekAgg struct {
		isoYear int
		isoWeek int
		minDate time.Time
		maxDate time.Time
		rx      uint64
		tx      uint64
	}
	weekMap := make(map[int]*weekAgg)

	var w7RX, w7TX uint64
	for i, d := range days {
		if i < 14 {
			tr.Daily = append(tr.Daily, TrafficBucket{
				Label:      fmt.Sprintf("%02d %s %04d", d.t.Day(), monthShortID(int(d.t.Month())), d.t.Year()),
				RXBytes:    d.rx,
				TXBytes:    d.tx,
				TotalBytes: d.rx + d.tx,
			})
		}
		if d.t.Equal(todayDate) {
			tr.Today = TrafficBucket{
				Label:      fmt.Sprintf("%02d %s %04d", d.t.Day(), monthShortID(int(d.t.Month())), d.t.Year()),
				RXBytes:    d.rx,
				TXBytes:    d.tx,
				TotalBytes: d.rx + d.tx,
			}
		}
		if !d.t.Before(cutoff7d) && !d.t.After(todayDate.AddDate(0, 0, 1)) {
			w7RX += d.rx
			w7TX += d.tx
		}
		iy, iw := d.t.ISOWeek()
		key := iy*100 + iw
		wa, ok := weekMap[key]
		if !ok {
			wa = &weekAgg{isoYear: iy, isoWeek: iw, minDate: d.t, maxDate: d.t}
			weekMap[key] = wa
		}
		if d.t.Before(wa.minDate) {
			wa.minDate = d.t
		}
		if d.t.After(wa.maxDate) {
			wa.maxDate = d.t
		}
		wa.rx += d.rx
		wa.tx += d.tx
	}
	// If today's entry isn't in UTC match (timezone offset), fall back to latest day if within 24h
	if tr.Today.Label == "" && len(days) > 0 {
		diff := todayDate.Sub(days[0].t)
		if diff >= -24*time.Hour && diff <= 24*time.Hour {
			tr.Today = TrafficBucket{
				Label:      fmt.Sprintf("%02d %s %04d", days[0].t.Day(), monthShortID(int(days[0].t.Month())), days[0].t.Year()),
				RXBytes:    days[0].rx,
				TXBytes:    days[0].tx,
				TotalBytes: days[0].rx + days[0].tx,
			}
		}
	}

	tr.Week7Days = TrafficBucket{
		Label:      "7 Hari Terakhir",
		RXBytes:    w7RX,
		TXBytes:    w7TX,
		TotalBytes: w7RX + w7TX,
	}

	// Build sorted Weekly list (newest ISO week first, max 8 weeks)
	weeks := make([]*weekAgg, 0, len(weekMap))
	for _, wa := range weekMap {
		weeks = append(weeks, wa)
	}
	sort.Slice(weeks, func(i, j int) bool {
		if weeks[i].isoYear != weeks[j].isoYear {
			return weeks[i].isoYear > weeks[j].isoYear
		}
		return weeks[i].isoWeek > weeks[j].isoWeek
	})
	for i, wa := range weeks {
		if i >= 8 {
			break
		}
		sub := fmt.Sprintf("%02d %s–%02d %s",
			wa.minDate.Day(), monthShortID(int(wa.minDate.Month())),
			wa.maxDate.Day(), monthShortID(int(wa.maxDate.Month())))
		if wa.minDate.Equal(wa.maxDate) {
			sub = fmt.Sprintf("%02d %s", wa.minDate.Day(), monthShortID(int(wa.minDate.Month())))
		}
		tr.Weekly = append(tr.Weekly, TrafficBucket{
			Label:      fmt.Sprintf("W%02d %d", wa.isoWeek, wa.isoYear),
			SubLabel:   sub,
			RXBytes:    wa.rx,
			TXBytes:    wa.tx,
			TotalBytes: wa.rx + wa.tx,
		})
	}

	// Monthly entries (support both v2 .Month and v1 .Months)
	monthsRaw := sel.Traffic.Month
	if len(monthsRaw) == 0 {
		monthsRaw = sel.Traffic.Months
	}
	type datedMonth struct {
		y  int
		m  int
		rx uint64
		tx uint64
	}
	months := make([]datedMonth, 0, len(monthsRaw))
	for _, mo := range monthsRaw {
		if mo.Date.Year <= 0 || mo.Date.Month <= 0 {
			continue
		}
		months = append(months, datedMonth{y: mo.Date.Year, m: mo.Date.Month, rx: mo.RX * mult, tx: mo.TX * mult})
	}
	sort.Slice(months, func(i, j int) bool {
		if months[i].y != months[j].y {
			return months[i].y > months[j].y
		}
		return months[i].m > months[j].m
	})
	for i, mo := range months {
		lbl := fmt.Sprintf("%s %04d", monthShortID(mo.m), mo.y)
		if i < 12 {
			tr.Monthly = append(tr.Monthly, TrafficBucket{
				Label:      lbl,
				RXBytes:    mo.rx,
				TXBytes:    mo.tx,
				TotalBytes: mo.rx + mo.tx,
			})
		}
		if mo.y == now.Year() && mo.m == int(now.Month()) {
			tr.ThisMonth = TrafficBucket{
				Label:      lbl,
				RXBytes:    mo.rx,
				TXBytes:    mo.tx,
				TotalBytes: mo.rx + mo.tx,
			}
		}
	}
	if tr.ThisMonth.Label == "" && len(months) > 0 {
		tr.ThisMonth = TrafficBucket{
			Label:      fmt.Sprintf("%s %04d", monthShortID(months[0].m), months[0].y),
			RXBytes:    months[0].rx,
			TXBytes:    months[0].tx,
			TotalBytes: months[0].rx + months[0].tx,
		}
	}

	// Yearly entries
	yearsRaw := append([]vnstatEntry(nil), sel.Traffic.Year...)
	sort.Slice(yearsRaw, func(i, j int) bool { return yearsRaw[i].Date.Year > yearsRaw[j].Date.Year })
	for i, yr := range yearsRaw {
		if i >= 5 || yr.Date.Year <= 0 {
			break
		}
		rx := yr.RX * mult
		tx := yr.TX * mult
		tr.Yearly = append(tr.Yearly, TrafficBucket{
			Label:      strconv.Itoa(yr.Date.Year),
			RXBytes:    rx,
			TXBytes:    tx,
			TotalBytes: rx + tx,
		})
	}

	return tr, nil
}
