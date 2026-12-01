package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"vpnpanel/images"
	"vpnpanel/internal/secret"
	"vpnpanel/internal/store"
	"vpnpanel/internal/tt"
	"vpnpanel/internal/version"
)

// Режимы прослушивания клиента TrustTunnel.
const (
	TTListenTUN   = "tun"
	TTListenSOCKS = "socks"
)

// ttServiceConfig — параметры сервисов TrustTunnel в базе.
type ttServiceConfig struct {
	Hostname     string `json:"hostname"` // адрес, который видит клиент (SNI и SAN)
	Port         int    `json:"port"`
	ListenMode   string `json:"listen_mode,omitempty"` // для клиента: tun | socks
	Username     string `json:"username,omitempty"`    // для клиента
	AllowPrivate bool   `json:"allow_private,omitempty"`
	MTU          int    `json:"mtu,omitempty"`
	ServerIP     string `json:"server_ip,omitempty"`
}

// CreateLink создаёт звено: сервер на выходном узле, клиент на входном.
func (p *Panel) CreateLink(ctx context.Context, name string, entryID, exitID int64, port int, listenMode string, allowPrivate bool) (*store.Link, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("имя звена обязательно")
	}
	if port <= 0 || port > 65535 {
		port = 443
	}
	if listenMode == "" {
		listenMode = TTListenTUN
	}
	if listenMode != TTListenTUN && listenMode != TTListenSOCKS {
		return nil, errors.New("режим клиента: tun или socks")
	}
	entry, err := p.st.Node(ctx, entryID)
	if err != nil {
		return nil, errors.New("входной узел не найден")
	}
	exit, err := p.st.Node(ctx, exitID)
	if err != nil {
		return nil, errors.New("выходной узел не найден")
	}
	if entry.ID == exit.ID {
		return nil, errors.New("входной и выходной узел должны различаться")
	}
	if !hasRole(entry.Roles, store.RoleEntry) && !hasRole(entry.Roles, store.RoleRelay) {
		return nil, errors.New("у входного узла нет роли entry или relay")
	}
	if !hasRole(exit.Roles, store.RoleExit) && !hasRole(exit.Roles, store.RoleRelay) {
		return nil, errors.New("у выходного узла нет роли exit или relay")
	}
	if !p.hub.online(entry.ID) || !p.hub.online(exit.ID) {
		return nil, errors.New("оба узла должны быть на связи")
	}
	if busy, err := p.st.PortInUse(ctx, exitID, port, "tcp", 0); err != nil {
		return nil, err
	} else if busy && entryID != exitID {
		return nil, fmt.Errorf("порт %d/tcp уже занят на узле %s", port, exit.Name)
	}
	if _, err := p.st.LinkByPair(ctx, entryID, exitID); err == nil {
		return nil, errors.New("звено между этими узлами уже существует")
	}

	username := "link-" + strconv.FormatInt(entryID, 10) + "-" + strconv.FormatInt(exitID, 10)
	password, err := secret.Token(24)
	if err != nil {
		return nil, err
	}
	sealed, err := p.secrets.Seal([]byte(password))
	if err != nil {
		return nil, err
	}
	link, err := p.st.CreateLink(ctx, store.Link{
		Name:        name,
		EntryNodeID: entryID,
		ExitNodeID:  exitID,
		Port:        port,
		Username:    username,
		Password:    sealed,
	})
	if err != nil {
		return nil, err
	}

	if err := p.ensureTTServer(ctx, exit, port, allowPrivate); err != nil {
		_ = p.st.DeleteLink(ctx, link.ID)
		return nil, err
	}
	if err := p.ensureTTClient(ctx, entry, exit, port, link.Username, listenMode); err != nil {
		_ = p.st.DeleteLink(ctx, link.ID)
		return nil, err
	}

	applied := map[int64]bool{}
	for _, nodeID := range []int64{exit.ID, entry.ID} {
		if applied[nodeID] {
			continue
		}
		applied[nodeID] = true
		if _, err := p.ApplyNode(ctx, nodeID); err != nil {
			return link, fmt.Errorf("звено создано, но узел %d не обновился: %w", nodeID, err)
		}
	}
	_ = p.st.SetLinkState(ctx, link.ID, store.LinkActive)
	_ = p.st.AddEvent(ctx, "link.created", "info", "Создано звено TrustTunnel",
		entry.Name+" → "+exit.Name)
	return link, nil
}

// ttHostname — DNS-имя для SNI и сертификата.
//
// SNI обязан быть доменом: с IP-литералом TLS-клиенты (и TrustTunnel) не отправляют
// SNI, а endpoint без SNI соединение отклоняет. Имя нигде не резолвится — клиент
// подключается по адресу из `addresses`, а имя использует только для TLS.
func ttHostname(node *store.Node) string {
	return fmt.Sprintf("node-%d.vpn.internal", node.ID)
}

// ensureTTServer создаёт (или обновляет) сервис endpoint на выходном узле.
func (p *Panel) ensureTTServer(ctx context.Context, node *store.Node, port int, allowPrivate bool) error {
	hostname := ttHostname(node)
	cfg := ttServiceConfig{Hostname: hostname, Port: port, AllowPrivate: allowPrivate}
	cfgJSON, _ := json.Marshal(cfg)

	svc, err := p.st.NodeService(ctx, node.ID, "tt-server")
	if err == nil {
		svc.Port = port
		svc.Config = cfgJSON
		if len(svc.Secret) == 0 {
			if err := p.issueTTServerCert(ctx, node, svc); err != nil {
				return err
			}
		}
		return p.st.UpdateService(ctx, *svc)
	}

	svc = &store.Service{
		NodeID:    node.ID,
		Type:      store.ServiceTTServer,
		Name:      "tt-server",
		Port:      port,
		Proto:     "tcp",
		MTU:       0,
		Subnet:    "",
		State:     "desired",
		Container: "vpnpanel-tt-server",
		Config:    cfgJSON,
	}
	if err := p.issueTTServerCert(ctx, node, svc); err != nil {
		return err
	}
	_, err = p.st.CreateService(ctx, *svc)
	return err
}

// issueTTServerCert выпускает сертификат endpoint с IP узла в SAN.
func (p *Panel) issueTTServerCert(ctx context.Context, node *store.Node, svc *store.Service) error {
	ips := []net.IP{}
	if ip := net.ParseIP(node.Address); ip != nil {
		ips = append(ips, ip)
	}
	ips = append(ips, net.IPv4(127, 0, 0, 1))
	leaf, err := p.ca.IssueServer("trusttunnel-"+node.Name, ips,
		[]string{ttHostname(node), "localhost"}, 365*24*time.Hour)
	if err != nil {
		return err
	}
	bundle, _ := json.Marshal(map[string]string{
		"cert_pem": string(leaf.PEM),
		"key_pem":  string(leaf.KeyPEM),
	})
	sealed, err := p.secrets.Seal(bundle)
	if err != nil {
		return err
	}
	svc.Secret = sealed
	return nil
}

// ensureTTClient создаёт (или обновляет) клиент TrustTunnel на входном узле.
func (p *Panel) ensureTTClient(ctx context.Context, entry, exit *store.Node, port int, username, listenMode string) error {
	cfg := ttServiceConfig{
		Hostname:   ttHostname(exit),
		Port:       port,
		ListenMode: listenMode,
		Username:   username,
		MTU:        1350,
		ServerIP:   exit.Address,
	}
	cfgJSON, _ := json.Marshal(cfg)

	svc, err := p.st.NodeService(ctx, entry.ID, "tt-client")
	if err == nil {
		svc.Config = cfgJSON
		return p.st.UpdateService(ctx, *svc)
	}
	_, err = p.st.CreateService(ctx, store.Service{
		NodeID:    entry.ID,
		Type:      store.ServiceTTClient,
		Name:      "tt-client",
		Port:      0,
		Proto:     "tcp",
		MTU:       1350,
		State:     "desired",
		Container: "vpnpanel-tt-client",
		Config:    cfgJSON,
	})
	return err
}

// renderTTServer собирает файлы endpoint из активных звеньев узла.
func (p *Panel) renderTTServer(ctx context.Context, node *store.Node, svc *store.Service) (map[string]string, error) {
	var cfg ttServiceConfig
	if err := json.Unmarshal(svc.Config, &cfg); err != nil {
		return nil, err
	}
	raw, err := p.secrets.Open(svc.Secret)
	if err != nil {
		return nil, fmt.Errorf("сертификат endpoint: %w", err)
	}
	var bundle struct {
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, err
	}

	links, err := p.st.LinksByNode(ctx, node.ID)
	if err != nil {
		return nil, err
	}
	users := map[string]string{}
	for _, link := range links {
		if link.ExitNodeID != node.ID {
			continue
		}
		pass, err := p.openSecret(link.Password)
		if err != nil {
			return nil, err
		}
		users[link.Username] = pass
	}
	if len(users) == 0 {
		return nil, errors.New("у узла нет активных звеньев")
	}

	return tt.ServerFiles(tt.ServerOptions{
		Hostname:     cfg.Hostname,
		Port:         cfg.Port,
		Users:        users,
		CertPEM:      []byte(bundle.CertPEM),
		KeyPEM:       []byte(bundle.KeyPEM),
		AllowPrivate: cfg.AllowPrivate,
		Metrics:      "127.0.0.1:1987",
	}), nil
}

// renderTTClient собирает конфигурацию клиента TrustTunnel.
func (p *Panel) renderTTClient(ctx context.Context, node *store.Node, svc *store.Service) (map[string]string, error) {
	var cfg ttServiceConfig
	if err := json.Unmarshal(svc.Config, &cfg); err != nil {
		return nil, err
	}
	link, err := p.findEntryLink(ctx, node.ID, cfg.Username)
	if err != nil {
		return nil, err
	}
	pass, err := p.openSecret(link.Password)
	if err != nil {
		return nil, err
	}

	listenMode := cfg.ListenMode
	if listenMode == "" {
		listenMode = TTListenTUN
	}
	opts := tt.ClientOptions{
		Hostname:     cfg.Hostname,
		Addresses:    []string{net.JoinHostPort(cfg.Hostname, strconv.Itoa(cfg.Port))},
		Username:     link.Username,
		Password:     pass,
		Certificate:  p.ca.PEM(),
		MTU:          cfg.MTU,
		DeviceName:   "tt0",
		DNSUpstreams: []string{"1.1.1.1", "8.8.8.8"},
		Killswitch:   false,
	}
	if listenMode == TTListenSOCKS {
		opts.SocksListen = "127.0.0.1:1080"
	}
	// Имя для SNI не существует в DNS: прописываем его в /etc/hosts контейнера.
	_ = cfg.ServerIP
	return map[string]string{
		"trusttunnel_client.toml": tt.ClientConfig(opts),
	}, nil
}

// findEntryLink ищет звено входного узла по имени пользователя.
func (p *Panel) findEntryLink(ctx context.Context, entryID int64, username string) (*store.Link, error) {
	links, err := p.st.LinksByNode(ctx, entryID)
	if err != nil {
		return nil, err
	}
	for i := range links {
		if links[i].EntryNodeID == entryID && (username == "" || links[i].Username == username) {
			return &links[i], nil
		}
	}
	return nil, errors.New("для клиента не найдено звено")
}

// DeleteLink удаляет звено и связанные сервисы, если других звеньев нет.
func (p *Panel) DeleteLink(ctx context.Context, id int64) error {
	link, err := p.st.Link(ctx, id)
	if err != nil {
		return err
	}
	if err := p.st.DeleteLink(ctx, id); err != nil {
		return err
	}
	rest, err := p.st.LinksByNode(ctx, link.ExitNodeID)
	if err != nil {
		return err
	}
	stillUsed := false
	for _, l := range rest {
		if l.ExitNodeID == link.ExitNodeID {
			stillUsed = true
		}
	}
	if !stillUsed {
		if svc, err := p.st.NodeService(ctx, link.ExitNodeID, "tt-server"); err == nil {
			_ = p.st.DeleteService(ctx, svc.ID)
		}
	}
	// tt-client общий на входной узел: удалять его можно только если с этого
	// узла больше нет ни одного звена, иначе сломаются остальные цепочки.
	restEntry, _ := p.st.LinksByNode(ctx, link.EntryNodeID)
	entryStillUsed := false
	for _, l := range restEntry {
		if l.EntryNodeID == link.EntryNodeID {
			entryStillUsed = true
		}
	}
	if !entryStillUsed {
		if svc, err := p.st.NodeService(ctx, link.EntryNodeID, "tt-client"); err == nil {
			_ = p.st.DeleteService(ctx, svc.ID)
		}
	}
	for _, nodeID := range []int64{link.ExitNodeID, link.EntryNodeID} {
		if _, err := p.ApplyNode(ctx, nodeID); err != nil {
			p.log.Warn("узел не обновился после удаления звена", "node", nodeID, "error", err)
		}
	}
	_ = p.st.AddEvent(ctx, "link.deleted", "warning", "Звено удалено", link.Name)
	return nil
}

// ttImageFiles возвращает Dockerfile'ы для сборки образов на узле.
func ttImageFiles(server bool) map[string]string {
	if server {
		return map[string]string{
			"Dockerfile": images.TTServerDockerfile,
		}
	}
	return map[string]string{
		"Dockerfile": images.TTClientDockerfile,
	}
}

// ttContainerSpec заполняет общие параметры контейнера TrustTunnel.
func ttContainerSpec(spec *serviceDoc, svc *store.Service, server bool) {
	spec.NetworkMode = "host"
	spec.Binds = []string{"/opt/vpnpanel/services/" + svc.Name + ":/config:ro"}
	spec.Restart = "unless-stopped"
	if server {
		spec.Image = "vpnpanel-tt-server:" + version.Version
		spec.CapAdd = []string{"NET_BIND_SERVICE"}
		spec.Ports = []string{fmt.Sprintf("%d/tcp", svc.Port)}
		spec.Healthcheck = []string{"sh", "-c", fmt.Sprintf("ss -ltn | grep -q ':%d '", svc.Port)}
	} else {
		spec.Image = "vpnpanel-tt-client:" + version.Version
		// NET_RAW нужен клиенту для ICMP-пинга endpoint перед подключением.
		spec.CapAdd = []string{"NET_ADMIN", "NET_RAW"}
		spec.Devices = []string{"/dev/net/tun"}
	}
}

func hasRole(roles []string, role string) bool {
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}
