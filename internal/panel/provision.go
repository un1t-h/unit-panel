package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"vpnpanel/images"
	"vpnpanel/internal/secret"
	"vpnpanel/internal/store"
	"vpnpanel/internal/version"
)

// precheck — результат предварительной проверки узла (ТЗ §6.2).
type precheck struct {
	OSID          string
	OSVersion     string
	Arch          string
	Root          bool
	SudoNoPass    bool
	HasDocker     bool
	DockerVersion string
	DiskFreeMB    int64
	MemMB         int64
	IPForward     int
	UFW           string
	NFTLines      int
	IPTablesRules int
	TimeSync      string
	AgentDir      bool
	AgentRunning  bool
	Port8444Busy  int
	// PanelReachable — узел видит слушатель агентов панели (TLS 8444).
	PanelReachable bool
	PanelAddr      string

	Changes  []string
	Warnings []string
	Blockers []string
}

// precheckScript печатает пары KEY=VALUE, которые разбирает панель.
const precheckScript = `set -u
. /etc/os-release 2>/dev/null || true
echo "OS_ID=${ID:-unknown}"
echo "OS_VERSION=${VERSION_ID:-unknown}"
echo "ARCH=$(uname -m)"
echo "ROOT=$([ "$(id -u)" = 0 ] && echo 1 || echo 0)"
if sudo -n true 2>/dev/null; then echo "SUDO_NOPASS=1"; else echo "SUDO_NOPASS=0"; fi
if command -v docker >/dev/null 2>&1; then
  echo "HAS_DOCKER=1"
  DV=$(docker version --format '{{.Server.Version}}' 2>/dev/null || sudo -n docker version --format '{{.Server.Version}}' 2>/dev/null || echo "")
  echo "DOCKER_VERSION=$(printf '%s' "$DV" | tr -d '\n\r')"
else
  echo "HAS_DOCKER=0"
  echo "DOCKER_VERSION="
fi
echo "DISK_FREE_MB=$(df -Pm / 2>/dev/null | awk 'NR==2{print $4}')"
echo "MEM_MB=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo 2>/dev/null)"
echo "IP_FORWARD=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo unknown)"
if command -v ufw >/dev/null 2>&1; then
  echo "UFW=$(ufw status 2>/dev/null | head -1 | awk '{print $2}')"
else
  echo "UFW=none"
fi
echo "NFT_LINES=$(nft list ruleset 2>/dev/null | grep -c '' || echo 0)"
echo "IPTABLES_RULES=$(iptables -S 2>/dev/null | grep -c '^-A' || echo 0)"
echo "TIME_SYNC=$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo unknown)"
echo "AGENT_DIR=$([ -d /opt/vpnpanel/agent ] && echo 1 || echo 0)"
if docker inspect -f '{{.State.Running}}' vpnpanel-agent >/dev/null 2>&1; then echo "AGENT_RUNNING=1"; else echo "AGENT_RUNNING=0"; fi
echo "PORT_8444_BUSY=$(ss -lntu 2>/dev/null | awk 'NR>1{print $5}' | grep -c ':8444$' || echo 0)"
if [ -n "${PANEL_HOST:-}" ] && [ -n "${PANEL_PORT:-}" ]; then
  if timeout 6 bash -c "exec 3<>/dev/tcp/$PANEL_HOST/$PANEL_PORT" 2>/dev/null; then
    echo "PANEL_REACHABLE=1"
  else
    echo "PANEL_REACHABLE=0"
  fi
fi
`

// probe выполняет предпроверки и формирует отчёт «что будет изменено».
func (p *Panel) probe(ctx context.Context, client *ssh.Client, nodeAddress string) precheck {
	agentURL := p.agentURLFor(nodeAddress)
	u, perr := url.Parse(agentURL)
	script := precheckScript
	if perr == nil && u.Hostname() != "" {
		script = fmt.Sprintf("PANEL_HOST=%s\nPANEL_PORT=%s\n", shellQuote(u.Hostname()), shellQuote(u.Port())) + script
	}
	out, _, _, err := sshRun(client, "sh -c "+shellQuote(script))
	if err != nil {
		return precheck{Blockers: []string{"не удалось выполнить предпроверки: " + err.Error()}}
	}
	kv := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if i := strings.IndexByte(line, '='); i > 0 {
			kv[line[:i]] = line[i+1:]
		}
	}
	pc := precheck{
		OSID:           kv["OS_ID"],
		OSVersion:      kv["OS_VERSION"],
		Arch:           kv["ARCH"],
		Root:           kv["ROOT"] == "1",
		SudoNoPass:     kv["SUDO_NOPASS"] == "1",
		HasDocker:      kv["HAS_DOCKER"] == "1",
		DockerVersion:  kv["DOCKER_VERSION"],
		DiskFreeMB:     parseInt(kv["DISK_FREE_MB"]),
		MemMB:          parseInt(kv["MEM_MB"]),
		IPForward:      int(parseInt(kv["IP_FORWARD"])),
		UFW:            kv["UFW"],
		NFTLines:       int(parseInt(kv["NFT_LINES"])),
		IPTablesRules:  int(parseInt(kv["IPTABLES_RULES"])),
		TimeSync:       kv["TIME_SYNC"],
		AgentDir:       kv["AGENT_DIR"] == "1",
		AgentRunning:   kv["AGENT_RUNNING"] == "1",
		Port8444Busy:   int(parseInt(kv["PORT_8444_BUSY"])),
		PanelAddr:      agentURL,
		PanelReachable: kv["PANEL_REACHABLE"] == "1",
	}

	switch pc.OSID {
	case "ubuntu", "debian":
	default:
		pc.Blockers = append(pc.Blockers, "поддерживаются только Ubuntu и Debian, обнаружено: "+pc.OSID)
	}
	switch pc.Arch {
	case "x86_64", "aarch64", "arm64", "armv7l":
	default:
		pc.Blockers = append(pc.Blockers, "неподдерживаемая архитектура: "+pc.Arch)
	}
	if !pc.Root && !pc.SudoNoPass {
		pc.Blockers = append(pc.Blockers, "нет root и нет sudo без пароля")
	}
	if !pc.PanelReachable && pc.PanelAddr != "" {
		pc.Blockers = append(pc.Blockers, fmt.Sprintf(
			"узел не видит панель на %s — агент не сможет подключиться. "+
				"Если панель в локальной сети, пробросьте порт 8444 на роутере "+
				"и запустите установщик с --public-addr <внешний IP или DDNS>:8444",
			pc.PanelAddr))
	}
	if pc.DiskFreeMB > 0 && pc.DiskFreeMB < 1024 {
		pc.Blockers = append(pc.Blockers, fmt.Sprintf("мало места на диске: %d МБ (нужно ≥1024)", pc.DiskFreeMB))
	}

	if !pc.HasDocker {
		pc.Changes = append(pc.Changes, "будет установлен Docker Engine и плагин compose из официального репозитория")
	}
	if pc.IPForward == 0 {
		pc.Changes = append(pc.Changes, "будет включена пересылка пакетов: /etc/sysctl.d/99-vpnpanel.conf")
	}
	if !pc.AgentDir {
		pc.Changes = append(pc.Changes, "будет создан каталог /opt/vpnpanel (агент и состояние)")
	}
	pc.Changes = append(pc.Changes, "будет запущен контейнер агента vpnpanel-agent (порт 8444/tcp не открывается — агент подключается сам)")

	if pc.UFW == "active" {
		pc.Warnings = append(pc.Warnings, "ufw активен: правила не меняются, но существующие ограничения могут блокировать исходящие соединения")
	}
	if pc.IPTablesRules > 0 || pc.NFTLines > 0 {
		pc.Warnings = append(pc.Warnings, fmt.Sprintf("обнаружены правила файрвола (iptables: %d, nftables: %d строк) — они не изменяются",
			pc.IPTablesRules, pc.NFTLines))
	}
	if pc.TimeSync == "no" || pc.TimeSync == "unknown" {
		pc.Warnings = append(pc.Warnings, "время не синхронизировано (важно для TLS и TOTP)")
	}
	if pc.AgentRunning {
		pc.Warnings = append(pc.Warnings, "агент уже запущен — контейнер будет пересоздан")
	}
	if pc.Port8444Busy > 0 {
		pc.Changes = append(pc.Changes, "порт 8444 уже занят на узле: агент работает в сети хоста, конфликт будет проверен перед запуском")
	}
	return pc
}

func parseInt(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0
	}
	return v
}

// installOptions — параметры установки.
type installOptions struct {
	KeepSSHSecret bool
	Roles         []string
}

// installNode выполняет установку агента на узел (ТЗ §6.3), идемпотентно.
func (p *Panel) installNode(ctx context.Context, jobID string, node *store.Node, target sshTarget, keepSecret bool, log jobLog) error {
	fail := func(err error) error {
		log.Printf("ОШИБКА: %v", err)
		return err
	}

	client, err := sshConnect(ctx, target, node.SSHHostFingerprint)
	if err != nil {
		return fail(fmt.Errorf("SSH: %w", err))
	}
	defer client.Close()
	log.Printf("SSH-соединение установлено: %s@%s", target.User, target.addr())

	pc := p.probe(ctx, client, node.Address)
	for _, b := range pc.Blockers {
		log.Printf("БЛОКЕР: %s", b)
	}
	if len(pc.Blockers) > 0 {
		return fail(fmt.Errorf("предпроверки не пройдены"))
	}
	isRoot := pc.Root

	// 1. Docker.
	if !pc.HasDocker {
		log.Printf("Устанавливаю Docker из официального репозитория")
		if err := p.installDocker(ctx, client, pc, isRoot, log); err != nil {
			return fail(err)
		}
	} else {
		log.Printf("Docker уже установлен (%s)", pc.DockerVersion)
	}

	// 2. Каталоги. Состояние агента пересоздаётся: при повторной установке
	// старый сертификат может быть отозван, а токен — одноразовым.
	log.Printf("Готовлю каталоги /opt/vpnpanel")
	cmd := "mkdir -p /opt/vpnpanel/agent && rm -rf /opt/vpnpanel/agent/state && " +
		"mkdir -p /opt/vpnpanel/agent/state && chmod 700 /opt/vpnpanel/agent/state"
	if out, _, code, err := sshRunRoot(client, cmd, isRoot); err != nil || code != 0 {
		return fail(fmt.Errorf("каталоги: %v %s", err, out))
	}

	// 3. Пересылка пакетов — только если ещё не включена.
	if pc.IPForward == 0 {
		log.Printf("Включаю net.ipv4.ip_forward отдельным файлом")
		content := "# создано панелью vpnpanel\nnet.ipv4.ip_forward = 1\nnet.ipv6.conf.all.forwarding = 0\n"
		if err := sshWriteRoot(client, "/etc/sysctl.d/99-vpnpanel.conf", []byte(content), "644", isRoot); err != nil {
			return fail(fmt.Errorf("sysctl: %w", err))
		}
		apply := `if command -v sysctl >/dev/null 2>&1; then sysctl --system >/dev/null; else echo 1 > /proc/sys/net/ipv4/ip_forward; fi`
		if out, _, code, err := sshRunRoot(client, apply, isRoot); err != nil || code != 0 {
			return fail(fmt.Errorf("применение sysctl: %v %s", err, out))
		}
	} else {
		log.Printf("Пересылка пакетов уже включена — не трогаю")
	}

	// 4. Сертификат панели.
	if err := sshWriteRoot(client, "/opt/vpnpanel/agent/ca.pem", p.ca.PEM(), "644", isRoot); err != nil {
		return fail(fmt.Errorf("сертификат панели: %w", err))
	}

	// 5. Бинарник агента и образ.
	log.Printf("Загружаю агент v%s", version.Version)
	self, err := os.Executable()
	if err != nil {
		return fail(fmt.Errorf("не удалось найти собственный бинарник: %w", err))
	}
	bin, err := os.ReadFile(self)
	if err != nil {
		return fail(fmt.Errorf("чтение бинарника: %w", err))
	}
	if err := sshWriteRoot(client, "/opt/vpnpanel/agent/vpnpanel", bin, "755", isRoot); err != nil {
		return fail(err)
	}
	if err := sshWriteRoot(client, "/opt/vpnpanel/agent/Dockerfile",
		[]byte(images.AgentDockerfile), "644", isRoot); err != nil {
		return fail(err)
	}

	imageTag := "vpnpanel-agent:" + version.Version
	log.Printf("Собираю образ агента %s", imageTag)
	buildCmd := fmt.Sprintf("docker build -q -t %s /opt/vpnpanel/agent", imageTag)
	if out, errOut, code, err := sshRunRoot(client, buildCmd, isRoot); err != nil || code != 0 {
		// Сборка требует базового образа из сети. Если узел без внешнего доступа,
		// но образ уже загружен оператором — используем его.
		if hasImage(ctx, client, imageTag, isRoot) {
			log.Printf("сборка недоступна (нет базового образа), использую загруженный %s", imageTag)
		} else {
			return fail(fmt.Errorf("сборка образа: %v %s %s", err, out, errOut))
		}
	}

	// 6. Токен регистрации.
	token, err := secret.Token(24)
	if err != nil {
		return fail(err)
	}
	if err := p.st.CreateNodeToken(ctx, node.ID, secret.HashToken(token), time.Hour); err != nil {
		return fail(fmt.Errorf("токен регистрации: %w", err))
	}

	// 7. Конфигурация и запуск.
	panelURL := p.agentURLFor(node.Address)
	cfg := map[string]any{
		"panel_url": panelURL,
		"token":     token,
		"state_dir": "/state",
		"ca_file":   "/config/ca.pem",
		"name":      node.Name,
	}
	cfgRaw, _ := json.MarshalIndent(cfg, "", "  ")
	if err := sshWriteRoot(client, "/opt/vpnpanel/agent/agent.json", cfgRaw, "600", isRoot); err != nil {
		return fail(fmt.Errorf("конфигурация агента: %w", err))
	}

	log.Printf("Запускаю контейнер агента (панель: %s)", panelURL)
	run := agentRunCommand(imageTag)
	if out, errOut, code, err := sshRunRoot(client, run, isRoot); err != nil || code != 0 {
		return fail(fmt.Errorf("запуск агента: %v %s %s", err, out, errOut))
	}

	// 8. Ждём регистрации.
	log.Printf("Ожидаю подключения агента")
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		if p.hub.online(node.ID) {
			log.Printf("Агент подключился")
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	if !p.hub.online(node.ID) {
		log.Printf("Проверяю журнал контейнера для диагностики")
		out, _, _, _ := sshRunRoot(client, "docker logs --tail 20 vpnpanel-agent 2>&1", isRoot)
		for _, line := range strings.Split(out, "\n") {
			if strings.TrimSpace(line) != "" {
				log.Printf("  агент: %s", line)
			}
		}
		_ = p.st.UpdateNodeStatus(ctx, node.ID, store.NodeError, "агент не подключился")
		return fail(fmt.Errorf("агент не подключился к панели за 90 секунд"))
	}

	// 9. SSH-секрет: по умолчанию не сохраняем (ТЗ §6.4).
	if keepSecret {
		sealed, serr := p.secrets.Seal(target.Secret)
		if serr != nil {
			log.Printf("не удалось сохранить SSH-доступ: %v", serr)
		} else if err := p.st.SetNodeSSHSecret(ctx, node.ID, sealed); err != nil {
			log.Printf("не удалось сохранить SSH-доступ: %v", err)
		} else {
			log.Printf("SSH-доступ сохранён в зашифрованном виде (для аварийного ремонта)")
		}
	} else {
		_ = p.st.SetNodeSSHSecret(ctx, node.ID, nil)
	}
	return nil
}

// hasImage проверяет наличие образа на узле.
func hasImage(ctx context.Context, client *ssh.Client, tag string, isRoot bool) bool {
	out, _, code, err := sshRunRoot(client,
		fmt.Sprintf("docker image inspect %q >/dev/null 2>&1 && echo yes", tag), isRoot)
	return err == nil && code == 0 && strings.Contains(out, "yes")
}

// agentRunCommand — команда запуска контейнера агента (одна для установки и обновления).
func agentRunCommand(imageTag string) string {
	return strings.Join([]string{
		"docker rm -f vpnpanel-agent >/dev/null 2>&1 || true;",
		"docker run -d --name vpnpanel-agent --restart unless-stopped",
		"--network host",
		"--read-only --tmpfs /tmp:size=8m",
		"--cap-drop ALL --security-opt no-new-privileges",
		"-v /opt/vpnpanel/agent:/config:ro",
		"-v /opt/vpnpanel/agent/state:/state",
		"-v /opt/vpnpanel:/opt/vpnpanel",
		"--cap-add NET_ADMIN",
		"--cap-add NET_BIND_SERVICE",
		"-v /etc/os-release:/host/os-release:ro",
		"-v /var/run/docker.sock:/var/run/docker.sock",
		imageTag,
		"-config /config/agent.json",
	}, " ")
}

// updateAgent обновляет бинарник агента на узле и пересоздаёт контейнер.
func (p *Panel) updateAgent(ctx context.Context, node *store.Node, target sshTarget, log jobLog) error {
	log.Printf("Обновляю агент на узле")
	client, err := sshConnect(ctx, target, node.SSHHostFingerprint)
	if err != nil {
		return fmt.Errorf("SSH: %w", err)
	}
	defer client.Close()

	script := "id -u; command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null && echo 1 || echo 0"
	out, _, _, _ := sshRun(client, "sh -c "+shellQuote(script))
	isRoot := strings.HasPrefix(out, "0")
	if !isRoot && !strings.Contains(out, "1") {
		return fmt.Errorf("нет root и нет sudo без пароля")
	}

	self, err := os.Executable()
	if err != nil {
		return err
	}
	bin, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	if err := sshWriteRoot(client, "/opt/vpnpanel/agent/vpnpanel", bin, "755", isRoot); err != nil {
		return err
	}
	// Сертификат панели нужен агенту для mTLS.
	if err := sshWriteRoot(client, "/opt/vpnpanel/agent/ca.pem", p.ca.PEM(), "644", isRoot); err != nil {
		return err
	}
	if err := sshWriteRoot(client, "/opt/vpnpanel/agent/Dockerfile",
		[]byte(images.AgentDockerfile), "644", isRoot); err != nil {
		return err
	}
	imageTag := "vpnpanel-agent:" + version.Version
	if out, errOut, code, err := sshRunRoot(client,
		fmt.Sprintf("docker build -q -t %s /opt/vpnpanel/agent", imageTag), isRoot); err != nil || code != 0 {
		if hasImage(ctx, client, imageTag, isRoot) {
			log.Printf("сборка недоступна, использую загруженный %s", imageTag)
		} else {
			return fmt.Errorf("сборка образа: %v %s %s", err, out, errOut)
		}
	}
	if out, errOut, code, err := sshRunRoot(client, agentRunCommand(imageTag), isRoot); err != nil || code != 0 {
		return fmt.Errorf("запуск агента: %v %s %s", err, out, errOut)
	}
	log.Printf("Агент обновлён, ожидаю подключения")
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if p.hub.online(node.ID) {
			log.Printf("Агент снова на связи")
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return fmt.Errorf("агент не подключился после обновления")
}

// installDocker ставит Docker из официального репозитория.
func (p *Panel) installDocker(ctx context.Context, client *ssh.Client, pc precheck, isRoot bool, log jobLog) error {
	codename := "bookworm"
	script := fmt.Sprintf(`set -e
. /etc/os-release
ID=${ID}
VERSION_CODENAME=${VERSION_CODENAME:-%s}
apt-get update -qq
apt-get install -y -qq ca-certificates curl gnupg >/dev/null
install -m 0755 -d /etc/apt/keyrings
if [ ! -s /etc/apt/keyrings/docker.asc ]; then
  curl -fsSL "https://download.docker.com/linux/${ID}/gpg" -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
fi
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${ID} ${VERSION_CODENAME} stable" \
  > /etc/apt/sources.list.d/docker.list
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
systemctl enable --now docker >/dev/null 2>&1 || true
docker version --format '{{.Server.Version}}'
`, codename)

	out, errOut, code, err := sshRunRoot(client, script, isRoot)
	if err != nil || code != 0 {
		return fmt.Errorf("установка Docker: %v %s %s", err, strings.TrimSpace(out), strings.TrimSpace(errOut))
	}
	log.Printf("Docker установлен: %s", strings.TrimSpace(out))
	return nil
}

// agentURLFor определяет адрес панели для агента узла.
//
// Публичный адрес используется только для узлов вне локальной сети: внутри
// сети агент идёт по адресу публикации портов. Иначе домашний узел упёрся бы
// в отсутствие hairpin-NAT на роутере.
func (p *Panel) agentURLFor(nodeAddress string) string {
	host, port := "", ""
	if p.cfg.PublicAddr != "" && isExternalAddress(nodeAddress) {
		if h, pp, err := net.SplitHostPort(p.cfg.PublicAddr); err == nil {
			host, port = h, pp
		} else {
			host = p.cfg.PublicAddr
		}
	}
	if host == "" {
		host = p.publishedHost()
	}
	if host == "" {
		host = p.localAddressFor(nodeAddress)
	}
	if port == "" {
		if _, pp, err := net.SplitHostPort(p.agentListen); err == nil && pp != "" {
			port = pp
		} else {
			port = "8444"
		}
	}
	return "https://" + net.JoinHostPort(host, port)
}

// isExternalAddress сообщает, что узел находится вне локальной сети панели.
// Имя хоста считаем внешним: его разрешение может дать публичный адрес.
func isExternalAddress(address string) bool {
	ip := net.ParseIP(strings.Trim(address, "[]"))
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return !(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast())
}

// publishedHost возвращает хост, по которому панель доступна извне контейнера.
func (p *Panel) publishedHost() string {
	if p.cfg.Published == "" {
		return ""
	}
	host, _, err := net.SplitHostPort(p.cfg.Published)
	if err != nil {
		return p.cfg.Published
	}
	if host == "0.0.0.0" || host == "::" || host == "" {
		return ""
	}
	return host
}

// localAddressFor выбирает локальный адрес, которым панель видит узел.
func (p *Panel) localAddressFor(nodeAddress string) string {
	conn, err := net.Dial("udp", net.JoinHostPort(nodeAddress, "22"))
	if err != nil {
		return "127.0.0.1"
	}
	defer conn.Close()
	if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok && addr.IP != nil {
		return addr.IP.String()
	}
	return "127.0.0.1"
}
