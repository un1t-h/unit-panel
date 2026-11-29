// Package routing принимает решение «напрямую или через цепочку»
// для домена и IP (ТЗ §8).
package routing

import (
	"net"
	"sort"
	"strings"
)

// Действия.
const (
	Direct = "direct"
	Proxy  = "proxy"
)

// Режимы цепочки.
const (
	ModeBlockedOnly = "blocked-only"
	ModeRUDirect    = "ru-direct"
)

// Engine — правило принятия решения.
type Engine struct {
	Mode          string
	TLDs          []string // например .ru, .рф, .su
	DirectRanges  *Ranges
	ProxyRanges   *Ranges
	DirectDomains *Domains
	ProxyDomains  *Domains
	// Ручные правила (имеют приоритет над списками и режимом).
	ManualDirectDomains *Domains
	ManualProxyDomains  *Domains
	ManualDirectRanges  *Ranges
	ManualProxyRanges   *Ranges
}

// NewEngine создаёт движок с заданным режимом.
func NewEngine(mode string) *Engine {
	if mode != ModeRUDirect {
		mode = ModeBlockedOnly
	}
	return &Engine{
		Mode:                mode,
		DirectRanges:        NewRanges(),
		ProxyRanges:         NewRanges(),
		DirectDomains:       NewDomains(),
		ProxyDomains:        NewDomains(),
		ManualDirectDomains: NewDomains(),
		ManualProxyDomains:  NewDomains(),
		ManualDirectRanges:  NewRanges(),
		ManualProxyRanges:   NewRanges(),
	}
}

// DecideDomain решает по домену.
func (e *Engine) DecideDomain(domain string) string {
	d := normalizeDomain(domain)
	if d == "" {
		return e.defaultAction()
	}
	if e.ManualProxyDomains.Has(d) {
		return Proxy
	}
	if e.ManualDirectDomains.Has(d) {
		return Direct
	}
	if e.ProxyDomains.Has(d) {
		return Proxy
	}
	if e.DirectDomains.Has(d) {
		return Direct
	}
	if e.MatchTLD(d) {
		return Direct
	}
	return e.defaultAction()
}

// DecideIP решает по IP-адресу.
func (e *Engine) DecideIP(ip net.IP) string {
	if ip == nil {
		return e.defaultAction()
	}
	if e.ManualProxyRanges.Contains(ip) {
		return Proxy
	}
	if e.ManualDirectRanges.Contains(ip) {
		return Direct
	}
	if e.ProxyRanges.Contains(ip) {
		return Proxy
	}
	if e.DirectRanges.Contains(ip) {
		return Direct
	}
	return e.defaultAction()
}

// MatchTLD проверяет, попадает ли домен под «национальные» зоны.
func (e *Engine) MatchTLD(d string) bool {
	for _, tld := range e.TLDs {
		t := strings.TrimPrefix(strings.ToLower(tld), ".")
		if t == "" {
			continue
		}
		if d == t || strings.HasSuffix(d, "."+t) {
			return true
		}
	}
	return false
}

// defaultAction — что делать, если ни одно правило не сработало.
func (e *Engine) defaultAction() string {
	if e.Mode == ModeRUDirect {
		return Proxy
	}
	return Direct
}

func normalizeDomain(d string) string {
	d = strings.TrimSpace(strings.ToLower(d))
	d = strings.TrimSuffix(d, ".")
	if strings.HasPrefix(d, "*.") {
		d = d[2:]
	}
	return d
}

// Domains — множество доменов с матчингом по суффиксу.
type Domains struct {
	set map[string]struct{}
}

// NewDomains создаёт пустое множество.
func NewDomains() *Domains { return &Domains{set: map[string]struct{}{}} }

// Add добавляет домен (и поддомены матчатся автоматически).
func (d *Domains) Add(domain string) {
	name := normalizeDomain(domain)
	if name == "" {
		return
	}
	d.set[name] = struct{}{}
}

// AddAll добавляет несколько доменов.
func (d *Domains) AddAll(domains []string) {
	for _, v := range domains {
		d.Add(v)
	}
}

// Len возвращает число записей.
func (d *Domains) Len() int { return len(d.set) }

// Has проверяет домен и все его родительские зоны.
func (d *Domains) Has(domain string) bool {
	if len(d.set) == 0 {
		return false
	}
	name := normalizeDomain(domain)
	for {
		if _, ok := d.set[name]; ok {
			return true
		}
		i := strings.IndexByte(name, '.')
		if i < 0 {
			return false
		}
		name = name[i+1:]
	}
}

// Ranges — множество IPv4/IPv6 диапазонов.
type Ranges struct {
	v4 []interval
	v6 []interval6
}

type interval struct{ from, to uint32 }

type interval6 struct{ from, to [16]byte }

// NewRanges создаёт пустое множество.
func NewRanges() *Ranges { return &Ranges{} }

// AddCIDR добавляет подсеть.
func (r *Ranges) AddCIDR(cidr string) {
	_, ipnet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		if ip := net.ParseIP(strings.TrimSpace(cidr)); ip != nil {
			r.addSingle(ip)
		}
		return
	}
	r.addSingle(ipnet.IP)
	// Маска уже учтена: используем префикс из ipnet.
	if v4 := ipnet.IP.To4(); v4 != nil {
		ones, _ := ipnet.Mask.Size()
		if ones < 0 || ones > 32 {
			return
		}
		from := be32(v4)
		size := uint32(0)
		if ones == 0 {
			size = ^uint32(0)
		} else {
			size = (uint32(1) << (32 - ones)) - 1
		}
		to := from | size
		if ones == 0 {
			to = ^uint32(0)
		}
		r.insert(interval{from: from, to: to})
		return
	}
	ones, bits := ipnet.Mask.Size()
	if bits != 128 {
		return
	}
	var from [16]byte
	copy(from[:], ipnet.IP.To16())
	to := from
	for i := 0; i < 16; i++ {
		bit := i * 8
		if bit >= ones {
			to[i] = 0xff
			continue
		}
		rem := ones - bit
		if rem < 8 {
			to[i] = from[i] | byte(0xff>>uint(rem))
		}
	}
	r.v6 = append(r.v6, interval6{from: from, to: to})
}

func (r *Ranges) addSingle(ip net.IP) {
	if v4 := ip.To4(); v4 != nil {
		v := be32(v4)
		r.insert(interval{from: v, to: v})
	}
}

func (r *Ranges) insert(i interval) {
	if i.to < i.from {
		return
	}
	r.v4 = append(r.v4, i)
}

// Build сортирует и сливает диапазоны (вызывать после добавления).
func (r *Ranges) Build() {
	sort.Slice(r.v4, func(i, j int) bool { return r.v4[i].from < r.v4[j].from })
	merged := r.v4[:0]
	for _, cur := range r.v4 {
		if len(merged) == 0 {
			merged = append(merged, cur)
			continue
		}
		last := &merged[len(merged)-1]
		if cur.from <= last.to || (last.to != ^uint32(0) && cur.from == last.to+1) {
			if cur.to > last.to {
				last.to = cur.to
			}
			continue
		}
		merged = append(merged, cur)
	}
	r.v4 = merged
	sort.Slice(r.v6, func(i, j int) bool {
		return bytesLess(r.v6[i].from, r.v6[j].from)
	})
}

// Len возвращает число диапазонов.
func (r *Ranges) Len() int { return len(r.v4) + len(r.v6) }

// Contains проверяет попадание IP.
func (r *Ranges) Contains(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		v := be32(v4)
		lo, hi := 0, len(r.v4)-1
		for lo <= hi {
			mid := (lo + hi) / 2
			switch {
			case v < r.v4[mid].from:
				hi = mid - 1
			case v > r.v4[mid].to:
				lo = mid + 1
			default:
				return true
			}
		}
		return false
	}
	v16 := ip.To16()
	if v16 == nil {
		return false
	}
	var v [16]byte
	copy(v[:], v16)
	for _, i := range r.v6 {
		if !bytesLess(v, i.from) && !bytesLess(i.to, v) {
			return true
		}
	}
	return false
}

func be32(b []byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func bytesLess(a, b [16]byte) bool {
	for i := 0; i < 16; i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}
