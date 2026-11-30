package agent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// routingConf — секция маршрутизации в документе ревизии.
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
)

// applyRouting приводит маршрутизацию узла к желаемому виду.
func (a *Agent) applyRouting(ctx context.Context, cfg *routingConf) error {
	if cfg == nil || !cfg.Enabled {
		a.stopDNS()
		a.stopHealth()
		_ = a.nftRun(ctx, "delete table inet "+nftTable+"\n")
		_, _ = a.exec(ctx, "ip", "rule", "del", "fwmark", "0x1", "lookup", "880")
		a.setLocalPortExemptions(ctx, a.cfgRouting, false)
		return nil
	}
	if cfg.Mark == 0 {
		cfg.Mark = 1
	}
	if cfg.TTTable == 0 {
		cfg.TTTable = 880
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
	// Помеченные пакеты уходят в таблицу маршрутов клиента TrustTunnel.
	_, _ = a.exec(ctx, "ip", "rule", "del", "fwmark", fmt.Sprintf("%#x", cfg.Mark), "lookup",
		fmt.Sprint(cfg.TTTable))
	if out, err := a.exec(ctx, "ip", "rule", "add", "fwmark", fmt.Sprintf("%#x", cfg.Mark),
		"lookup", fmt.Sprint(cfg.TTTable)); err != nil {
		a.log.Warn("не удалось добавить ip rule", "error", err, "output", out)
	}

	// Клиент TrustTunnel в режиме TUN заводит всё в туннель («from all lookup 880»).
	// Ответы панели при этом уходят в туннель, и внешние соединения к ней рвутся —
	// поэтому порты панели принудительно отправляем в основную таблицу.
	a.setLocalPortExemptions(ctx, cfg, true)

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
		if port == "" || seen[port] {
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

// renderRouting собирает полный текст правил nftables.
//
// Отдельная таблица inet vpnpanel: чужие правила не затрагиваются, при снятии
// маршрутизации таблица удаляется целиком.
func renderRouting(cfg *routingConf) string {
	mark := fmt.Sprintf("%#x", cfg.Mark)
	var b strings.Builder
	b.WriteString("table inet " + nftTable + " {\n")
	b.WriteString("  set direct4 { type ipv4_addr; flags interval; auto-merge; }\n")
	b.WriteString("  set proxy4 { type ipv4_addr; flags interval; auto-merge; }\n")
	b.WriteString("  set dyn_direct4 { type ipv4_addr; flags timeout; timeout 1h; }\n")
	b.WriteString("  set dyn_proxy4 { type ipv4_addr; flags timeout; timeout 1h; }\n\n")

	writeMarkChain := func(name, hook string) {
		fmt.Fprintf(&b, "  chain %s {\n", name)
		fmt.Fprintf(&b, "    type filter hook %s priority mangle; policy accept;\n", hook)
		// Порты панели обрабатываем первыми. Ответ наследует метку запроса
		// через conntrack, а с меткой пакет уйдёт в туннель — внешнее соединение
		// к панели оборвётся. Поэтому снимаем метку до её проверки.
		for _, port := range cfg.LocalPorts {
			port = strings.TrimSpace(port)
			if port == "" {
				continue
			}
			fmt.Fprintf(&b, "    tcp sport %s meta mark set 0 return\n", port)
			if hook == "prerouting" {
				fmt.Fprintf(&b, "    tcp dport %s return\n", port)
			}
		}
		// Пакеты AmneziaWG: рукопожатие и сам туннель до клиента. Если их
		// отправить в туннель, клиент получит ответ с чужого адреса и отбросит.
		if cfg.AWGPort > 0 {
			fmt.Fprintf(&b, "    udp sport %d meta mark set 0 return\n", cfg.AWGPort)
			if hook == "prerouting" {
				fmt.Fprintf(&b, "    udp dport %d return\n", cfg.AWGPort)
			}
		}
		b.WriteString("    meta mark " + mark + " return\n")
		if hook == "prerouting" {
			fmt.Fprintf(&b, "    iifname %q return\n", cfg.TTIface)
		} else {
			b.WriteString("    oifname \"lo\" return\n")
		}
		b.WriteString("    ip daddr @proxy4 meta mark set " + mark + " return\n")
		b.WriteString("    ip daddr @dyn_proxy4 meta mark set " + mark + " return\n")
		b.WriteString("    ip daddr @direct4 return\n")
		b.WriteString("    ip daddr @dyn_direct4 return\n")
		if cfg.Mode == "ru-direct" {
			b.WriteString("    meta mark set " + mark + "\n")
		}
		b.WriteString("  }\n\n")
	}
	writeMarkChain("vpn_mark", "prerouting")
	writeMarkChain("vpn_out", "output")

	// Цепочка блокировки пуста; health-check наполняет её при обрыве туннеля.
	b.WriteString("  chain vpn_block_forward {\n")
	b.WriteString("    type filter hook forward priority filter; policy accept;\n")
	b.WriteString("  }\n")
	b.WriteString("  chain vpn_block_output {\n")
	b.WriteString("    type filter hook output priority filter; policy accept;\n")
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String()
}

// setTunnelDown включает или снимает блокировку помеченного трафика (ТЗ §9).
func (a *Agent) setTunnelDown(ctx context.Context, down bool) error {
	cfg := a.cfgRouting
	if cfg == nil {
		return nil
	}
	mark := fmt.Sprintf("%#x", cfg.Mark)
	for _, chain := range []string{"vpn_block_forward", "vpn_block_output"} {
		if _, err := a.exec(ctx, "nft", "flush", "chain", "inet", nftTable, chain); err != nil {
			return err
		}
	}
	if !down || cfg.FailMode != "fail-closed" {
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

// populateSet наполняет набор порциями по 1000 элементов.
func (a *Agent) populateSet(ctx context.Context, set string, values []string) error {
	const chunk = 1000
	for i := 0; i < len(values); i += chunk {
		end := i + chunk
		if end > len(values) {
			end = len(values)
		}
		if _, err := a.exec(ctx, "nft", "add", "element", "inet", nftTable, set,
			"{ "+strings.Join(values[i:end], ", ")+" }"); err != nil {
			return err
		}
	}
	return nil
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
