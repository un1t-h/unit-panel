package agent

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// routingConf — секция маршрутизации в документе ревизии.
//
// Клиентский трафик получает одну из меток:
//   - mark 2 (direct): пакет уходит в main;
//   - mark выхода (0x10 + linkID): пакет уходит в таблицу этого выхода
//     (default via контейнер TT-клиента в отдельной Docker-сети);
//   - mark 0: локальный/return-трафик (панель, агент, AWG, DNS).
//
// Старые поля (TTContainer/TTTable/Mark) сохранены как запасной вариант
// для конфигураций без списка exits.
type routingConf struct {
	Enabled   bool   `json:"enabled"`
	Mode      string `json:"mode"`
	FailMode  string `json:"fail_mode"`
	DNSListen string `json:"dns_listen"`
	VPNSubnet string `json:"vpn_subnet"`
	// Exits — выходные звенья активной цепочки.
	Exits []exitConf `json:"exits"`
	// Assignments — закрепление клиентских адресов за метками выходов.
	Assignments []assignmentConf `json:"assignments"`
	// DefaultMark — метка для клиентов без закрепления.
	DefaultMark int `json:"default_mark"`

	TTContainer  string      `json:"tt_container"`
	TTIface      string      `json:"tt_iface"`
	TTTable      int         `json:"tt_table"`
	Mark         int         `json:"mark"`
	EndpointAddr string      `json:"endpoint_addr"`
	TLDs         []string    `json:"tld_direct"`
	Lists        []listRef   `json:"lists"`
	Rules        []ruleEntry `json:"rules"`
	// LocalPorts — порты панели: их ответы идут напрямую, мимо туннеля.
	LocalPorts []string `json:"local_ports"`
	// AWGPort — UDP-порт AmneziaWG: служебные пакеты клиентам идут напрямую.
	AWGPort int `json:"awg_port"`
}

// exitConf — один выход на входном узле.
type exitConf struct {
	LinkID       int64  `json:"link_id"`
	Container    string `json:"container"`
	Network      string `json:"network"`
	NetworkIP    string `json:"network_ip"`
	Table        int    `json:"table"`
	Mark         int    `json:"mark"`
	EndpointAddr string `json:"endpoint_addr"`
}

// assignmentConf — клиентский адрес и метка его выхода.
type assignmentConf struct {
	IP   string `json:"ip"`
	Mark int    `json:"mark"`
}

// listRef — ссылка на список, который агент скачивает у панели.
type listRef struct {
	Key    string `json:"key"`
	SHA    string `json:"sha"`
	Kind   string `json:"kind"`
	Target string `json:"target"`
}

// ruleEntry — ручное правило.
type ruleEntry struct {
	Action string `json:"action"`
	Kind   string `json:"kind"`
	Value  string `json:"value"`
}

const (
	nftTable = "vpnpanel"
	listsDir = "/opt/vpnpanel/lists"

	// Приоритеты ip rule. Меньше — раньше.
	rulePrefFailOpen = 30688 // legacy: fwmark proxy -> main (fail-open)
	rulePrefUnmarked = 30689 // fwmark 0 -> main (локальный/return-трафик)
	rulePrefDirect   = 30690 // fwmark direct -> main
	rulePrefProxy    = 30691 // legacy: fwmark proxy -> таблица TT

	// Per-exit правила лежат выше и не пересекаются с правилами TT-клиента
	// (30797–30801) и портами панели (30700).
	rulePrefExitFailOpenBase = 30900
	rulePrefExitBase         = 31000

	defaultVPNSubnet = "10.66.0.0/16"
)

const (
	defaultMarkProxy  = 1
	defaultMarkDirect = 2
	defaultTTTable    = 880
	baseMarkExit      = 0x10
	baseTableExit     = 880
)

// exitMark возвращает метку выхода.
func (e exitConf) exitMark() int {
	if e.Mark != 0 {
		return e.Mark
	}
	if e.LinkID > 0 {
		return baseMarkExit + int(e.LinkID)
	}
	return defaultMarkProxy
}

// exitTable возвращает таблицу маршрутизации выхода.
func (e exitConf) exitTable() int {
	if e.Table != 0 {
		return e.Table
	}
	if e.LinkID > 0 {
		return baseTableExit + int(e.LinkID)
	}
	return defaultTTTable
}

// effectiveExits возвращает exits или старую одиночную конфигурацию.
func (cfg *routingConf) effectiveExits() []exitConf {
	if len(cfg.Exits) > 0 {
		return cfg.Exits
	}
	if cfg.Mark != 0 || cfg.TTTable != 0 {
		return []exitConf{{
			Container:    cfg.TTContainer,
			Table:        cfg.TTTable,
			Mark:         cfg.Mark,
			EndpointAddr: cfg.EndpointAddr,
		}}
	}
	return nil
}

// defaultExitMark возвращает метку выхода по умолчанию.
func (cfg *routingConf) defaultExitMark() int {
	if cfg.DefaultMark != 0 {
		return cfg.DefaultMark
	}
	exits := cfg.effectiveExits()
	if len(exits) > 0 {
		return exits[0].exitMark()
	}
	if cfg.Mark != 0 {
		return cfg.Mark
	}
	return defaultMarkProxy
}

// applyRouting приводит маршрутизацию узла к желаемому виду.
func (a *Agent) applyRouting(ctx context.Context, cfg *routingConf) error {
	// Останавливаем проверки до пересборки nft/маршрутов: старый health-check
	// не должен трогать удалённую таблицу.
	a.stopHealth()
	a.stopDNS()
	if cfg == nil || !cfg.Enabled {
		a.stopDNS()
		a.stopHealth()
		a.clearExitRoutes(ctx, a.cfgRouting)
		_ = a.nftRun(ctx, "delete table inet "+nftTable+"\n")
		a.clearManagedRules(ctx)
		a.cleanupLegacyHostTunnel(ctx)
		a.clearExitNATExemption(ctx)
		// Даже без активной цепочки не даём TT-клиенту (если он ещё запущен)
		// утащить весь немаркированный трафик в `from all lookup 880`.
		_ = a.addRule(ctx, rulePrefUnmarked, "0x0/0xffffffff", "main")
		a.setLocalPortExemptions(ctx, a.cfgRouting, false)
		a.cfgRouting = nil
		return nil
	}
	exits := cfg.effectiveExits()
	if len(exits) == 0 {
		return fmt.Errorf("маршрутизация включена, но выходных звеньев нет")
	}
	// Нормализуем метки и таблицы до проверок и рендеринга.
	for i := range exits {
		exits[i].Table = exits[i].exitTable()
		exits[i].Mark = exits[i].exitMark()
	}
	cfg.Exits = exits
	if cfg.DefaultMark == 0 {
		cfg.DefaultMark = exits[0].exitMark()
	}
	cfg.Mark = cfg.DefaultMark
	if cfg.TTTable == 0 {
		cfg.TTTable = exits[0].Table
	}
	a.cfgRouting = cfg

	// Старый одиночный клиент работал в host-netns и оставлял tt0,
	// правила 30797–30801 и таблицу 880. Новые клиенты — в отдельных netns.
	a.cleanupLegacyHostTunnel(ctx)

	if err := os.MkdirAll(listsDir, 0o700); err != nil {
		return err
	}
	directDomains, proxyDomains, directCIDR, proxyCIDR, err := a.loadRoutingLists(ctx, cfg)
	if err != nil {
		return err
	}
	// Ручные CIDR-правила обязаны попадать в наборы, иначе они действуют только
	// на уровне DNS-решений (домены), но не на маркировку пакетов.
	for _, rule := range cfg.Rules {
		if rule.Kind != "cidr" {
			continue
		}
		if rule.Action == "direct" {
			directCIDR = append(directCIDR, rule.Value)
		} else {
			proxyCIDR = append(proxyCIDR, rule.Value)
		}
	}

	// Таблицу нужно удалить перед созданием: объявление существующей таблицы
	// в nft добавляет правила к ней, а не заменяет их.
	_, _ = a.exec(ctx, "nft", "delete", "table", "inet", nftTable)
	if err := a.nftRun(ctx, renderRouting(cfg)); err != nil {
		return fmt.Errorf("nftables: %w", err)
	}
	// Наборы наполняются одним файлом: `nft add element` по частям ломается
	// на пересекающихся интервалах (nft 1.0.6/1.1.3).
	if err := a.populateSet(ctx, "direct4", directCIDR); err != nil {
		return fmt.Errorf("набор direct4: %w", err)
	}
	if err := a.populateSet(ctx, "proxy4", proxyCIDR); err != nil {
		return fmt.Errorf("набор proxy4: %w", err)
	}

	// Правила политики: unmarked — в main, direct — в main,
	// каждая метка выхода — в свою таблицу с default via контейнер.
	a.applyPolicyRules(ctx, cfg)

	// Клиентский трафик, уходящий в exit-мост, нельзя маскировать на входе:
	// иначе exit вернёт пакет на bridge-IP, а не на адрес клиента, и обратный
	// путь через NAT сломает порты. NAT делает сам выход.
	a.syncExitNATExemption(ctx, cfg)

	// Ответы панели и AWG не должны уходить в туннель.
	a.setLocalPortExemptions(ctx, cfg, true)

	// Сбрасываем fail-open/fail-closed от прошлой ревизии: health-check
	// применит политику заново после первой проверки.
	a.clearExitPolicy(ctx)

	a.setEngine(buildEngine(cfg, directDomains, proxyDomains), cfg)
	a.startDNS(ctx, cfg)
	a.startHealth(ctx, cfg)
	return nil
}

// localRulePref — приоритет правила-исключения. Обязан быть раньше и правила
// метки (fwmark → таблица туннеля), и общего «from all lookup 880»: клиент
// TrustTunnel добавляет свои правила в диапазоне 30797–30801.
const localRulePref = 30700

// setLocalPortExemptions добавляет (или снимает) правила, по которым ответы панели
// идут по основной таблице маршрутов, а не в туннель.
func (a *Agent) setLocalPortExemptions(ctx context.Context, cfg *routingConf, add bool) {
	if cfg == nil {
		return
	}
	seen := map[string]bool{}
	ports := append([]string{}, cfg.LocalPorts...)
	if cfg.AWGPort > 0 {
		ports = append(ports, strconv.Itoa(cfg.AWGPort))
	}
	for _, port := range ports {
		port = strings.TrimSpace(port)
		if !validPort(port) || seen[port] {
			continue
		}
		seen[port] = true
		// Удаляем все прежние копии правила: они могли остаться с другим приоритетом.
		for i := 0; i < 4; i++ {
			if _, err := a.exec(ctx, "ip", "rule", "del", "sport", port, "lookup", "main"); err != nil {
				break
			}
		}
		if !add {
			continue
		}
		if out, err := a.exec(ctx, "ip", "rule", "add", "sport", port, "lookup", "main",
			"pref", strconv.Itoa(localRulePref)); err != nil {
			a.log.Warn("не удалось исключить порт панели из туннеля", "port", port, "error", err, "output", out)
		}
	}
}

// validPort проверяет, что строка — числовой TCP/UDP-порт. Порты приходят
// из конфигурации панели, но попадают в текст nft-правил, поэтому мусор
// (и потенциальная инъекция) должен отсекаться здесь.
func validPort(port string) bool {
	n, err := strconv.Atoi(port)
	return err == nil && n > 0 && n <= 65535
}

// applyPolicyRules пересоздаёт наши правила политики. Повторный запуск
// идемпотентен: старые копии с теми же pref удаляются.
func (a *Agent) applyPolicyRules(ctx context.Context, cfg *routingConf) {
	a.clearManagedRules(ctx)

	// unmarked -> main. Это ключевое правило: TT-клиент добавляет
	// `from all lookup 880`, и без него любой немаркированный пакет
	// (return-трафик, панель, агент, SSH, outer-трафик TT) уходит в туннель.
	_ = a.addRule(ctx, rulePrefUnmarked, "0x0/0xffffffff", "main")
	_ = a.addRule(ctx, rulePrefDirect, fmt.Sprintf("%#x", defaultMarkDirect), "main")

	for _, e := range cfg.Exits {
		table := e.exitTable()
		// Таблица выхода принадлежит нам: старые маршруты (в т.ч. на удалённый
		// контейнер) должны исчезнуть, иначе трафик уйдёт в никуда.
		if e.LinkID > 0 {
			_, _ = a.exec(ctx, "ip", "route", "flush", "table", strconv.Itoa(table))
			if out, err := a.exec(ctx, "ip", "route", "replace", "default",
				"via", e.NetworkIP, "table", strconv.Itoa(table)); err != nil {
				a.log.Warn("не удалось добавить маршрут выхода", "link", e.LinkID,
					"table", table, "via", e.NetworkIP, "error", err, "output", out)
			}
		}
		pref := rulePrefProxy
		if e.LinkID > 0 {
			pref = rulePrefExitBase + int(e.LinkID)
		}
		_ = a.addRule(ctx, pref, fmt.Sprintf("%#x", e.exitMark()), strconv.Itoa(table))
	}
}

func (a *Agent) addRule(ctx context.Context, pref int, fwmark, table string) error {
	out, err := a.exec(ctx, "ip", "rule", "add", "pref", strconv.Itoa(pref),
		"fwmark", fwmark, "lookup", table)
	if err != nil {
		a.log.Warn("не удалось добавить ip rule", "pref", pref, "fwmark", fwmark, "table", table,
			"error", err, "output", out)
	}
	return err
}

// clearManagedRules удаляет все наши правила: глобальные, per-exit и
// устаревшие правила прежнего одиночного клиента.
func (a *Agent) clearManagedRules(ctx context.Context) {
	out, err := a.exec(ctx, "ip", "rule", "show")
	if err != nil {
		return
	}
	prefs := map[int]bool{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		pref, err := strconv.Atoi(strings.TrimSuffix(fields[0], ":"))
		if err != nil {
			continue
		}
		if isManagedPref(pref) {
			prefs[pref] = true
		}
	}
	for pref := range prefs {
		for i := 0; i < 4; i++ {
			if _, err := a.exec(ctx, "ip", "rule", "del", "pref", strconv.Itoa(pref)); err != nil {
				break
			}
		}
	}
}

func isManagedPref(pref int) bool {
	if pref >= rulePrefFailOpen && pref <= rulePrefProxy {
		return true
	}
	if pref >= rulePrefExitFailOpenBase && pref < rulePrefExitBase+250 {
		return true
	}
	return pref == 30699
}

// clearFailOpenRules снимает только правила fail-open по меткам выходов.
func (a *Agent) clearFailOpenRules(ctx context.Context) {
	out, err := a.exec(ctx, "ip", "rule", "show")
	if err != nil {
		return
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		pref, err := strconv.Atoi(strings.TrimSuffix(fields[0], ":"))
		if err != nil || pref < rulePrefExitFailOpenBase || pref >= rulePrefExitBase {
			continue
		}
		for i := 0; i < 4; i++ {
			if _, err := a.exec(ctx, "ip", "rule", "del", "pref", strconv.Itoa(pref)); err != nil {
				break
			}
		}
	}
}

// clearExitPolicy снимает блокировки и fail-open правила всех выходов.
func (a *Agent) clearExitPolicy(ctx context.Context) {
	for _, chain := range []string{"vpn_block_forward", "vpn_block_output"} {
		_, _ = a.exec(ctx, "nft", "flush", "chain", "inet", nftTable, chain)
	}
	a.clearFailOpenRules(ctx)
}

// clearExitRoutes удаляет таблицы маршрутов прежней конфигурации.
func (a *Agent) clearExitRoutes(ctx context.Context, cfg *routingConf) {
	if cfg == nil {
		return
	}
	for _, e := range cfg.effectiveExits() {
		if e.LinkID > 0 {
			_, _ = a.exec(ctx, "ip", "route", "flush", "table", strconv.Itoa(e.exitTable()))
		}
	}
}

// cleanupLegacyHostTunnel убирает следы старого одиночного TT-клиента,
// который работал в сетевом namespace хоста.
func (a *Agent) cleanupLegacyHostTunnel(ctx context.Context) {
	hostTT := false
	if a.cfgRouting != nil {
		for _, e := range a.cfgRouting.effectiveExits() {
			if e.LinkID <= 0 {
				hostTT = true
			}
		}
	}
	if hostTT {
		return
	}
	for _, pref := range []int{30699, 30797, 30798, 30799, 30800, 30801} {
		for i := 0; i < 4; i++ {
			if _, err := a.exec(ctx, "ip", "rule", "del", "pref", strconv.Itoa(pref)); err != nil {
				break
			}
		}
	}
	if _, err := a.exec(ctx, "ip", "link", "show", "tt0"); err == nil {
		_, _ = a.exec(ctx, "ip", "link", "del", "tt0")
		a.log.Info("удалён устаревший host-интерфейс tt0")
	}
	_, _ = a.exec(ctx, "ip", "route", "flush", "table", strconv.Itoa(defaultTTTable))
}

// renderRouting собирает полный текст правил nftables.
//
// Отдельная таблица inet vpnpanel: чужие правила не затрагиваются, при снятии
// маршрутизации таблица удаляется целиком.
func renderRouting(cfg *routingConf) string {
	markDirect := fmt.Sprintf("%#x", defaultMarkDirect)
	markDefault := fmt.Sprintf("%#x", cfg.defaultExitMark())

	subnet := strings.TrimSpace(cfg.VPNSubnet)
	if _, _, err := net.ParseCIDR(subnet); err != nil {
		subnet = defaultVPNSubnet
	}

	var b strings.Builder
	b.WriteString("table inet " + nftTable + " {\n")
	b.WriteString("  set direct4 { type ipv4_addr; flags interval; auto-merge; }\n")
	b.WriteString("  set proxy4 { type ipv4_addr; flags interval; auto-merge; }\n")
	b.WriteString("  set dyn_direct4 { type ipv4_addr; flags timeout; timeout 1h; }\n")
	b.WriteString("  set dyn_proxy4 { type ipv4_addr; flags timeout; timeout 1h; }\n\n")

	writeMarkChain := func(name string) {
		fmt.Fprintf(&b, "  chain %s {\n", name)
		b.WriteString("    type filter hook prerouting priority mangle; policy accept;\n")
		// Порты панели обрабатываем первыми: их ответы не должны уходить в туннель.
		for _, port := range cfg.LocalPorts {
			port = strings.TrimSpace(port)
			if !validPort(port) {
				continue
			}
			fmt.Fprintf(&b, "    tcp sport %s meta mark set 0 return\n", port)
			fmt.Fprintf(&b, "    tcp dport %s return\n", port)
		}
		// Пакеты AmneziaWG: рукопожатие и сам туннель до клиента.
		if cfg.AWGPort > 0 {
			fmt.Fprintf(&b, "    udp sport %d meta mark set 0 return\n", cfg.AWGPort)
			fmt.Fprintf(&b, "    udp dport %d return\n", cfg.AWGPort)
		}
		// Всё, что адресовано клиентам VPN (return из туннеля, DNS,
		// client-to-client), обязано идти в main, а не в туннель.
		fmt.Fprintf(&b, "    ip daddr %s meta mark set %s return\n", subnet, markDirect)
		// Уже помеченные пакеты (SO_MARK, docker и т.п.) не трогаем.
		b.WriteString("    meta mark != 0 return\n")
		// Классифицируем только трафик самих VPN-клиентов. Return-трафик
		// из интернета (в т.ч. ответы direct-сайтов) не должен попадать
		// под default-proxy: иначе прямой ответ уйдёт в туннель.
		client := "ip saddr " + subnet + " "
		// Явные direct-сети имеют приоритет над выбором выхода.
		b.WriteString("    " + client + "ip daddr @direct4 meta mark set " + markDirect + " return\n")
		b.WriteString("    " + client + "ip daddr @dyn_direct4 meta mark set " + markDirect + " return\n")

		// В режиме ru-direct всё, что не direct, — proxy. Закрепление клиента
		// за выходом должно сработать раньше общей proxy-метки.
		if cfg.Mode == "ru-direct" {
			for _, a := range cfg.Assignments {
				if net.ParseIP(a.IP) == nil || a.Mark == 0 {
					continue
				}
				fmt.Fprintf(&b, "    ip saddr %s meta mark set %#x return\n", a.IP, a.Mark)
			}
		}
		// В blocked-only неизвестное идёт напрямую: закрепление применяется
		// только к адресам из proxy-наборов.
		for _, a := range cfg.Assignments {
			if net.ParseIP(a.IP) == nil || a.Mark == 0 {
				continue
			}
			fmt.Fprintf(&b, "    ip saddr %s ip daddr @proxy4 meta mark set %#x return\n", a.IP, a.Mark)
			fmt.Fprintf(&b, "    ip saddr %s ip daddr @dyn_proxy4 meta mark set %#x return\n", a.IP, a.Mark)
		}
		b.WriteString("    " + client + "ip daddr @proxy4 meta mark set " + markDefault + " return\n")
		b.WriteString("    " + client + "ip daddr @dyn_proxy4 meta mark set " + markDefault + " return\n")
		if cfg.Mode == "ru-direct" {
			b.WriteString("    " + client + "meta mark set " + markDefault + "\n")
		} else {
			b.WriteString("    " + client + "meta mark set " + markDirect + "\n")
		}
		b.WriteString("  }\n\n")
	}

	writeMarkChain("vpn_mark")

	// Host-originated traffic (панель, агент, SSH, TT endpoint, DNS, обновления)
	// всегда идёт напрямую. Ненулевая метка (SO_MARK probe) сохраняется.
	b.WriteString("  chain vpn_out {\n")
	b.WriteString("    type filter hook output priority mangle; policy accept;\n")
	b.WriteString("    meta mark != 0 return\n")
	b.WriteString("    meta mark set " + markDirect + " return\n")
	b.WriteString("  }\n\n")

	// Цепочки блокировки пусты; health-check наполняет их при обрыве выхода.
	b.WriteString("  chain vpn_block_forward {\n")
	b.WriteString("    type filter hook forward priority filter; policy accept;\n")
	b.WriteString("  }\n")
	b.WriteString("  chain vpn_block_output {\n")
	b.WriteString("    type filter hook output priority filter; policy accept;\n")
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String()
}

// setExitPolicy применяет fail-политику для упавших выходов (ТЗ §9).
//
// fail-closed: reject для метки упавшего выхода; direct и локальный трафик
// не страдают. fail-open: временное правило «метка -> main», чтобы трафик
// этого выхода выпускался напрямую, пока туннель лежит.
func (a *Agent) setExitPolicy(ctx context.Context, cfg *routingConf, down map[int64]bool) error {
	if cfg == nil {
		return nil
	}
	for _, chain := range []string{"vpn_block_forward", "vpn_block_output"} {
		if _, err := a.exec(ctx, "nft", "flush", "chain", "inet", nftTable, chain); err != nil {
			return err
		}
	}
	a.clearFailOpenRules(ctx)

	for _, e := range cfg.Exits {
		if !down[e.LinkID] {
			continue
		}
		mark := fmt.Sprintf("%#x", e.exitMark())
		if cfg.FailMode == "fail-open" {
			pref := rulePrefExitFailOpenBase + int(e.LinkID)
			if e.LinkID <= 0 {
				pref = rulePrefFailOpen
			}
			_ = a.addRule(ctx, pref, mark, "main")
			continue
		}
		for _, chain := range []string{"vpn_block_forward", "vpn_block_output"} {
			if out, err := a.exec(ctx, "nft", "add", "rule", "inet", nftTable, chain,
				"meta", "mark", mark, "reject"); err != nil {
				return fmt.Errorf("%s: %w (%s)", chain, err, out)
			}
		}
	}
	return nil
}

// exitNATComment — метка нашего правила исключения NAT.
const exitNATComment = "vpnpanel-exit-nat"

// syncExitNATExemption не даёт host-NAT маскировать клиентский трафик,
// который уходит в exit-мост. NAT обязан делать выходной узел, иначе
// обратный пакет приходит на bridge-IP и ломается по портам.
func (a *Agent) syncExitNATExemption(ctx context.Context, cfg *routingConf) {
	bridgeMode := false
	for _, e := range cfg.Exits {
		if e.LinkID > 0 {
			bridgeMode = true
			break
		}
	}
	if !bridgeMode {
		a.clearExitNATExemption(ctx)
		return
	}
	subnet := strings.TrimSpace(cfg.VPNSubnet)
	if _, _, err := net.ParseCIDR(subnet); err != nil {
		return
	}
	if len(a.exitNATHandles(ctx)) > 0 {
		return
	}
	if out, err := a.exec(ctx, "nft", "insert", "rule", "ip", "nat", "POSTROUTING",
		"ip", "saddr", subnet, "oifname", "br-*", "counter", "return",
		"comment", exitNATComment); err != nil {
		a.log.Debug("не удалось добавить исключение NAT для exit-мостов",
			"error", err, "output", out)
	}
}

// clearExitNATExemption удаляет наше правило исключения NAT.
func (a *Agent) clearExitNATExemption(ctx context.Context) {
	for _, handle := range a.exitNATHandles(ctx) {
		if _, err := a.exec(ctx, "nft", "delete", "rule", "ip", "nat", "POSTROUTING",
			"handle", handle); err != nil {
			a.log.Debug("не удалось удалить исключение NAT", "handle", handle, "error", err)
		}
	}
}

// exitNATHandles возвращает handles нашего правила в nat POSTROUTING.
func (a *Agent) exitNATHandles(ctx context.Context) []string {
	out, err := a.exec(ctx, "nft", "-a", "list", "chain", "ip", "nat", "POSTROUTING")
	if err != nil {
		return nil
	}
	var handles []string
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, exitNATComment) {
			continue
		}
		idx := strings.LastIndex(line, "# handle ")
		if idx < 0 {
			continue
		}
		handle := strings.TrimSpace(line[idx+len("# handle "):])
		if handle != "" {
			handles = append(handles, handle)
		}
	}
	return handles
}

// nftRun применяет текстовый набор правил целиком.
//
// Правила пишутся во временный файл: `nft -f -` в контейнере агента падает
// (проверено на nftables 1.0.6), а файл заодно остаётся для аудита.
func (a *Agent) nftRun(ctx context.Context, ruleset string) error {
	f, err := os.CreateTemp("/opt/vpnpanel", "nft-*.rules")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err := f.WriteString(ruleset); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "nft", "-f", name)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// populateSet наполняет набор одним `nft -f`: раздельные `nft add element`
// по 1000 записей ломаются на пересекающихся интервалах (nft 1.1.3,
// auto-merge), а один файл из тех же чанков применяется корректно.
func (a *Agent) populateSet(ctx context.Context, set string, values []string) error {
	if len(values) == 0 {
		return nil
	}
	const chunk = 1000
	var b strings.Builder
	for i := 0; i < len(values); i += chunk {
		end := i + chunk
		if end > len(values) {
			end = len(values)
		}
		fmt.Fprintf(&b, "add element inet %s %s { %s }\n",
			nftTable, set, strings.Join(values[i:end], ", "))
	}
	return a.nftRun(ctx, b.String())
}

// nftAddElements добавляет адреса в динамический набор.
func (a *Agent) nftAddElements(ctx context.Context, set string, addrs []string) error {
	if len(addrs) == 0 {
		return nil
	}
	if _, err := a.exec(ctx, "nft", "add", "element", "inet", nftTable, set,
		"{ "+strings.Join(addrs, ", ")+" }"); err != nil {
		return err
	}
	return nil
}

// exec запускает команду и возвращает объединённый вывод.
func (a *Agent) exec(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// listPath возвращает путь к локальной копии списка.
func listPath(key, sha string) string {
	return filepath.Join(listsDir, key+"-"+sha+".txt")
}
