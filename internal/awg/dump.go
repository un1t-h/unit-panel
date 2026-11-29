package awg

import (
	"bufio"
	"strconv"
	"strings"
)

// PeerStat — состояние пира по выводу `awg show <if> dump`.
type PeerStat struct {
	PublicKey     string
	PresharedKey  string
	Endpoint      string
	AllowedIPs    []string
	LastHandshake int64 // unix, 0 — рукопожатия не было
	RxBytes       int64
	TxBytes       int64
	Keepalive     int
}

// ParseDump разбирает `awg show <if> dump`.
//
// Формат: первая строка — интерфейс (private, public, port, fwmark),
// далее по строке на пира: public, psk, endpoint, allowed_ips, handshake, rx, tx, keepalive.
func ParseDump(out string) []PeerStat {
	var peers []PeerStat
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if first {
			first = false
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 8 {
			continue
		}
		psk := fields[1]
		if psk == "(none)" {
			psk = ""
		}
		endpoint := fields[2]
		if endpoint == "(none)" {
			endpoint = ""
		}
		var allowed []string
		if a := strings.TrimSpace(fields[3]); a != "" && a != "(none)" {
			allowed = strings.Split(a, ",")
			for i := range allowed {
				allowed[i] = strings.TrimSpace(allowed[i])
			}
		}
		peers = append(peers, PeerStat{
			PublicKey:     fields[0],
			PresharedKey:  psk,
			Endpoint:      endpoint,
			AllowedIPs:    allowed,
			LastHandshake: atoi64(fields[4]),
			RxBytes:       atoi64(fields[5]),
			TxBytes:       atoi64(fields[6]),
			Keepalive:     int(atoi64(fields[7])),
		})
	}
	return peers
}

func atoi64(s string) int64 {
	v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0
	}
	return v
}
