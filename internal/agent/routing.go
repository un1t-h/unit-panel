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
// Два независимых решения:
//   - mark 1 (proxy): пакет уходит в таблицу TT-клиента (TTTable, обычно 880);
//   - mark 2 (direct): пакет уходит в main;
//   - mark 0: локальный/return-трафик (панель, агент, AWG, DNS, ответы из туннеля).
//
// Явная direct-метка нужна потому, что TT-клиент добавляет правило
// `from all lookup 880`: без своей метки и правила с меньшим pref весь
// трафик, включая direct, уходит в туннель.
type routingConf struct {
	Enabled      bool        `json:"enabled"`
	Mode         string      `json:"mode"`
	FailMode     string      `json:"fail_mode"`
	DNSListen    string      `json:"dns_listen"`
	VPNSubnet    string      `json:"vpn_subnet"`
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

	// Приоритеты ip rule. Меньше — раньше. Значения выбраны ниже правил
	// TT-клиента 30797–30801 и выше/рядом с нашими sport-исключениями.
	rulePrefFailOpen = 30688 // fwmark proxy -> main, пока туннель лежит (fail-open)
	rulePrefUnmarked = 30689 // fwmark 0 -> main (локальный/return-трафик)
	rulePrefDirect   = 30690 // fwmark direct -> main
	rulePrefProxy    = 30691 // fwmark proxy -> таблица TT

	defaultVPNSubnet = "10.66.0.0/16"
)

const (
	defaultMarkProxy = 1
	defaultTTTable   = 880
)

// applyRouting приводит маршрутизацию узла к желаемому виду.
func (a *Agent) applyRouting(ctx context.Context, cfg *routingConf) error {
	if cfg == nil || !cfg.Enabled {
		a.stopDNS()
		a.stopHealth()
		_ = a.nftRun(ctx, "delete table inet "+nftTable+"\n")
		a.clearPolicyRules(ctx)
		// Даже без активной цепочки не даём TT-клиенту (если он ещё запущен)
		// утащить весь немаркированный трафик в `from all lookup 880`.
		_ = a.addRule(ctx, rulePrefUnmarked, "0x0/0xffffffff", "main")
		a.setLocalPortExemptions(ctx, a.cfgRouting, false)
		return nil
	}
	if cfg.Mark == 0 {
		cfg.Mark = defaultMarkProxy
	}
	if cfg.TTTable == 0 {
		cfg.TTTable = defaultTTTable
	}
	a.cfgRouting = cfg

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
	// Наборы наполняются порциями: один файл с десятками тысяч элементов
	// валит nft 1.0.6 (проверено), поэтому sets создаются пустыми.
	if err := a.populateSet(ctx, "direct4", directCIDR); err != nil {
		return fmt.Errorf("набор direct4: %w", err)
	}
	if err := a.populateSet(ctx, "proxy4", proxyCIDR); err != nil {
		return fmt.Errorf("набор proxy4: %w", err)
	}

	// Правила политики: direct и unmarked — в main, proxy — в таблицу TT.
	// Это перекрывает `from all lookup 880`, который добавляет TT-клиент.
	a.applyPolicyRules(ctx, cfg)

	// Клиент TrustTunnel в режиме TUN заводит всё в туннель («from all lookup 880»).
	// Ответы панели при этом уходят в туннель, и внешние соединения к ней рвутся —
	// поэтому порты панели принудительно отправляем в основную таблицу.
	a.setLocalPortExemptions(ctx, cfg, true)

	// Сбрасываем возможный fail-open override от прошлой ревизии: health-check
	// добавит его заново, если туннель действительно лёг.
	a.clearFailOpenRule(ctx)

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
	proxy := cfg.Mark
	if proxy == 0 {
		proxy = defaultMarkProxy
	}
	direct := proxy + 1
	table := cfg.TTTable
	if table == 0 {
		table = defaultTTTable
	}

	a.clearPolicyRules(ctx)

	// unmarked -> main. Это ключевое правило: TT-клиент добавляет
	// `from all lookup 880`, и без него любой немаркированный пакет
	// (return-трафик, панель, агент, SSH, outer-трафик TT) уходит в туннель.
	_ = a.addRule(ctx, rulePrefUnmarked, "0x0/0xffffffff", "main")
	_ = a.addRule(ctx, rulePrefDirect, fmt.Sprintf("%#x", direct), "main")
	_ = a.addRule(ctx, rulePrefProxy, fmt.Sprintf("%#x", proxy), strconv.Itoa(table))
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

// clearPolicyRules удаляет все наши правила (сколько бы копий ни осталось).
func (a *Agent) clearPolicyRules(ctx context.Context) {
	for _, pref := range []int{rulePrefFailOpen, rulePrefUnmarked, rulePrefDirect, rulePrefProxy} {
		for i := 0; i < 4; i++ {
			if _, err := a.exec(ctx, "ip", "rule", "del", "pref", strconv.Itoa(pref)); err != nil {
				break
			}
		}
	}
}

// setFailOpenOverride включает/снимает правило «proxy-трафик идёт в main»,
// пока туннель недоступен и выбран fail-open.
func (a *Agent) setFailOpenOverride(ctx context.Context, cfg *routingConf, add bool) {
	a.clearFailOpenRule(ctx)
	if !add || cfg == nil {
		return
	}
	proxy := cfg.Mark
	if proxy == 0 {
		proxy = defaultMarkProxy
	}
	_ = a.addRule(ctx, rulePrefFailOpen, fmt.Sprintf("%#x", proxy), "main")
}

func (a *Agent) clearFailOpenRule(ctx context.Context) {
	for i := 0; i < 4; i++ {
		if _, err := a.exec(ctx, "ip", "rule", "del", "pref", strconv.Itoa(rulePrefFailOpen)); err != nil {
			break
		}
	}
}

// renderRouting собирает полный текст правил nftables.
//
// Отдельная таблица inet vpnpanel: чужие правила не затрагиваются, при снятии
// маршрутизации таблица удаляется целиком.
func renderRouting(cfg *routingConf) string {
	proxy := cfg.Mark
	if proxy == 0 {
		proxy = defaultMarkProxy
	}
	direct := proxy + 1
	markProxy := fmt.Sprintf("%#x", proxy)
	markDirect := fmt.Sprintf("%#x", direct)

	ttIface := strings.TrimSpace(cfg.TTIface)
	if ttIface == "" {
		ttIface = "tt0"
	}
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
		// Return-трафик из туннеля и всё, что адресовано клиентам VPN
		// (return, DNS, client-to-client), обязано идти в main, а не в туннель.
		// Ставим direct-метку явно: пакет мог прийти с чужой меткой.
		fmt.Fprintf(&b, "    iifname %q meta mark set %s return\n", ttIface, markDirect)
		fmt.Fprintf(&b, "    ip daddr %s meta mark set %s return\n", subnet, markDirect)
		// Уже помеченные пакеты (SO_MARK от TT-клиента, docker и т.п.) не трогаем.
		b.WriteString("    meta mark != 0 return\n")
		b.WriteString("    ip daddr @proxy4 meta mark set " + markProxy + " return\n")
		b.WriteString("    ip daddr @dyn_proxy4 meta mark set " + markProxy + " return\n")
		b.WriteString("    ip daddr @direct4 meta mark set " + markDirect + " return\n")
		b.WriteString("    ip daddr @dyn_direct4 meta mark set " + markDirect + " return\n")
		if cfg.Mode == "ru-direct" {
			b.WriteString("    meta mark set " + markProxy + "\n")
		} else {
			b.WriteString("    meta mark set " + markDirect + "\n")
		}
		b.WriteString("  }\n\n")
	}

	writeMarkChain("vpn_mark")

	// Host-originated traffic (панель, агент, SSH, TT endpoint, DNS, обновления)
	// всегда идёт напрямую. Клиентский трафик — forwarded, его обрабатывает
	// vpn_mark в prerouting. Так панель и агент не зависят от состояния туннеля.
	b.WriteString("  chain vpn_out {\n")
	b.WriteString("    type filter hook output priority mangle; policy accept;\n")
	b.WriteString("    meta mark set " + markDirect + " return\n")
	b.WriteString("  }\n\n")

	// Цепочки блокировки пусты; health-check наполняет их при обрыве туннеля.
	b.WriteString("  chain vpn_block_forward {\n")
	b.WriteString("    type filter hook forward priority filter; policy accept;\n")
	b.WriteString("  }\n")
	b.WriteString("  chain vpn_block_output {\n")
	b.WriteString("    type filter hook output priority filter; policy accept;\n")
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String()
}

// setTunnelDown включает или снимает блокировку proxy-трафика (ТЗ §9).
//
// fail-closed: reject для mark 1; direct (mark 2) и локальный трафик не страдают.
// fail-open: временное правило fwmark 1 -> main, чтобы proxy-трафик выпускался
// напрямую, пока туннель лежит.
func (a *Agent) setTunnelDown(ctx context.Context, down bool) error {
	cfg := a.cfgRouting
	if cfg == nil {
		return nil
	}
	proxy := cfg.Mark
	if proxy == 0 {
		proxy = defaultMarkProxy
	}
	mark := fmt.Sprintf("%#x", proxy)

	for _, chain := range []string{"vpn_block_forward", "vpn_block_output"} {
		if _, err := a.exec(ctx, "nft", "flush", "chain", "inet", nftTable, chain); err != nil {
			return err
		}
	}
	// Сначала всегда снимаем прошлый fail-open override.
	a.clearFailOpenRule(ctx)

	if cfg.FailMode == "fail-open" {
		if down {
			a.setFailOpenOverride(ctx, cfg, true)
		}
		return nil
	}
	if !down {
		return nil
	}
	for _, chain := range []string{"vpn_block_forward", "vpn_block_output"} {
		if out, err := a.exec(ctx, "nft", "add", "rule", "inet", nftTable, chain,
			"meta", "mark", mark, "reject"); err != nil {
			return fmt.Errorf("%s: %w (%s)", chain, err, out)
		}
	}
	return nil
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
