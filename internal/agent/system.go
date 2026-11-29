package agent

import (
	"bufio"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"vpnpanel/internal/protocol"
)

var cpuState struct {
	sync.Mutex
	lastTotal uint64
	lastIdle  uint64
	lastAt    time.Time
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return h
}

// osName читает PRETTY_NAME из /etc/os-release (в контейнере агента — /host/os-release).
func osName() string {
	for _, path := range []string{"/host/os-release", "/etc/os-release"} {
		if name := osPrettyName(path); name != "" {
			return name
		}
	}
	return runtime.GOOS
}

func osPrettyName(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			v := strings.TrimPrefix(line, "PRETTY_NAME=")
			return strings.Trim(v, `"`)
		}
	}
	return ""
}

func archName() string { return runtime.GOARCH }

// resources собирает метрики узла.
func (a *Agent) resources() protocol.Resources {
	res := protocol.Resources{CPUCount: runtime.NumCPU()}
	res.CPUPercent = cpuPercent()
	res.MemTotal, res.MemUsed = memInfo()
	res.DiskTotal, res.DiskUsed = diskUsage("/")
	res.Load1 = loadAverage()
	res.Uptime = uptimeSeconds()
	res.RxBytes, res.TxBytes = netCounters()
	return res
}

// cpuPercent считает загрузку CPU между вызовами по /proc/stat.
func cpuPercent() float64 {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return 0
	}
	fields := strings.Fields(sc.Text())
	if len(fields) < 5 {
		return 0
	}
	var total, idle uint64
	for i, v := range fields[1:] {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			continue
		}
		total += n
		if i == 3 || i == 4 { // idle + iowait
			idle += n
		}
	}

	cpuState.Lock()
	defer cpuState.Unlock()
	prevTotal, prevIdle := cpuState.lastTotal, cpuState.lastIdle
	cpuState.lastTotal, cpuState.lastIdle = total, idle
	cpuState.lastAt = time.Now()

	if prevTotal == 0 || total <= prevTotal {
		return 0
	}
	dt := float64(total - prevTotal)
	di := float64(idle - prevIdle)
	if dt == 0 {
		return 0
	}
	p := (dt - di) / dt * 100
	if p < 0 {
		p = 0
	}
	if p > 100 {
		p = 100
	}
	return p
}

// memInfo читает память из /proc/meminfo (в байтах).
func memInfo() (total, used int64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	var totalKB, availKB int64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		v, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalKB = v
		case "MemAvailable:":
			availKB = v
		}
	}
	if totalKB == 0 {
		return 0, 0
	}
	return totalKB * 1024, (totalKB - availKB) * 1024
}

func loadAverage() float64 {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	return v
}

// netCounters суммирует принятые и отправленные байты по всем интерфейсам.
func netCounters() (rx, tx int64) {
	raw, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return 0, 0
	}
	lines := strings.Split(string(raw), "\n")
	for _, line := range lines {
		i := strings.IndexByte(line, ':')
		if i < 0 {
			continue
		}
		name := strings.TrimSpace(line[:i])
		if name == "lo" {
			continue
		}
		fields := strings.Fields(line[i+1:])
		if len(fields) < 9 {
			continue
		}
		r, err1 := strconv.ParseInt(fields[0], 10, 64)
		t, err2 := strconv.ParseInt(fields[8], 10, 64)
		if err1 == nil {
			rx += r
		}
		if err2 == nil {
			tx += t
		}
	}
	return rx, tx
}

func uptimeSeconds() int64 {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	return int64(v)
}
