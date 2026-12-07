package panel

import (
	"bufio"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type status struct {
	Version   string  `json:"version"`
	Domain    string  `json:"domain"`
	Uptime    int64   `json:"uptime"`     // ligend process, seconds
	SysUptime int64   `json:"sys_uptime"` // host, seconds
	Load      float64 `json:"load"`
	CPUs      int     `json:"cpus"`
	MemTotal  int64   `json:"mem_total"`
	MemUsed   int64   `json:"mem_used"`
	NetRx     int64   `json:"net_rx"`
	NetTx     int64   `json:"net_tx"`
	Clients   int     `json:"clients"`
	Online    int     `json:"online"`
	Conns     int     `json:"conns"`
	TotalUp   int64   `json:"total_up"`
	TotalDown int64   `json:"total_down"`
	Time      int64   `json:"time"`
}

func (p *Panel) status() status {
	s := status{
		Version: p.version,
		Domain:  p.st.Get("domain"),
		Uptime:  int64(time.Since(p.started).Seconds()),
		CPUs:    runtime.NumCPU(),
		Time:    time.Now().UnixMilli(),
	}
	if clients, err := p.st.Clients(); err == nil {
		s.Clients = len(clients)
		for _, c := range clients {
			s.TotalUp += c.Up
			s.TotalDown += c.Down
		}
	}
	for _, d := range p.srv.Registry.Pending() {
		s.TotalUp += d[0]
		s.TotalDown += d[1]
	}
	for _, n := range p.srv.Registry.Online() {
		s.Online++
		s.Conns += n
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		s.Load, _ = strconv.ParseFloat(strings.Fields(string(b))[0], 64)
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		f, _ := strconv.ParseFloat(strings.Fields(string(b))[0], 64)
		s.SysUptime = int64(f)
	}
	if f, err := os.Open("/proc/meminfo"); err == nil {
		var avail int64
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fs := strings.Fields(sc.Text())
			if len(fs) < 2 {
				continue
			}
			v, _ := strconv.ParseInt(fs[1], 10, 64)
			switch fs[0] {
			case "MemTotal:":
				s.MemTotal = v * 1024
			case "MemAvailable:":
				avail = v * 1024
			}
		}
		f.Close()
		s.MemUsed = s.MemTotal - avail
	}
	if f, err := os.Open("/proc/net/dev"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			name, rest, ok := strings.Cut(sc.Text(), ":")
			if !ok || strings.TrimSpace(name) == "lo" {
				continue
			}
			fs := strings.Fields(rest)
			if len(fs) < 9 {
				continue
			}
			rx, _ := strconv.ParseInt(fs[0], 10, 64)
			tx, _ := strconv.ParseInt(fs[8], 10, 64)
			s.NetRx += rx
			s.NetTx += tx
		}
		f.Close()
	}
	return s
}
