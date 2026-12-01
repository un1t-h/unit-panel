package panel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"vpnpanel/images"
	"vpnpanel/internal/awg"
	"vpnpanel/internal/protocol"
	"vpnpanel/internal/store"
	"vpnpanel/internal/version"
)

// Параметры сервиса AmneziaWG по умолчанию.
const (
	awgServiceName = "awg0"
	awgContainer   = "vpnpanel-awg"
	awgDefaultPort = 51820
	awgDefaultMTU  = 1280
	awgInitAddress = "10.66.0.1"
)

// clientDNS — резолверы, которые получают клиенты (этап 5 заменит на резолвер узла).
var clientDNS = []string{"1.1.1.1", "8.8.8.8"}

// EnsureAWGService возвращает сервис AmneziaWG узла, создавая его при необходимости.
func (p *Panel) EnsureAWGService(ctx context.Context, nodeID int64) (*store.Service, error) {
	if svc, err := p.st.NodeService(ctx, nodeID, awgServiceName); err == nil {
		return svc, nil
	}

	count, err := p.countServices(ctx)
	if err != nil {
		return nil, err
	}
	subnet := fmt.Sprintf("10.66.%d.0/24", count+1)
	if count+1 > 254 {
		return nil, fmt.Errorf("слишком много узлов для подсети 10.66.0.0/16")
	}
	keys, err := awg.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	secret, err := p.secrets.Seal([]byte(keys.Private))
	if err != nil {
		return nil, err
	}
	seed, err := p.seedFor("awg-service", nodeID)
	if err != nil {
		return nil, err
	}
	obf, err := awg.GenerateObfuscation(seed, awg.ProfileCompat)
	if err != nil {
		return nil, err
	}
	cfg, _ := json.Marshal(map[string]any{
		"public_key":  keys.Public,
		"obfuscation": obf,
	})

	svc, err := p.st.CreateService(ctx, store.Service{
		NodeID:      nodeID,
		Type:        store.ServiceAWG,
		Name:        awgServiceName,
		Port:        awgDefaultPort,
		Proto:       "udp",
		Subnet:      subnet,
		MTU:         awgDefaultMTU,
		Obfuscation: awg.ProfileCompat,
		Secret:      secret,
		Config:      cfg,
		State:       "desired",
		Container:   awgContainer,
	})
	if err != nil {
		return nil, err
	}
	return svc, nil
}

func (p *Panel) countServices(ctx context.Context) (int64, error) {
	all, err := p.st.AllServices(ctx)
	if err != nil {
		return 0, err
	}
	used := map[string]bool{}
	for _, s := range all {
		if s.Subnet != "" {
			used[s.Subnet] = true
		}
	}
	for i := 1; i <= 254; i++ {
		if !used[fmt.Sprintf("10.66.%d.0/24", i)] {
			return int64(i - 1), nil
		}
	}
	return 0, fmt.Errorf("свободных подсетей нет")
}

// seedFor выводит детерминированный seed из мастер-ключа и строки назначения.
func (p *Panel) seedFor(parts ...any) ([]byte, error) {
	key := make([]byte, 0, 64)
	for _, part := range parts {
		key = append(key, []byte(fmt.Sprint(part))...)
		key = append(key, 0)
	}
	sum := sha256.Sum256(append([]byte("vpnpanel/seed/"), key...))
	return sum[:], nil
}

// awgServerKeys достаёт приватный и публичный ключи сервиса.
func (p *Panel) awgServerKeys(svc *store.Service) (private, public string, err error) {
	raw, err := p.secrets.Open(svc.Secret)
	if err != nil {
		return "", "", err
	}
	var cfg struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.Unmarshal(svc.Config, &cfg); err != nil {
		return "", "", err
	}
	if cfg.PublicKey == "" {
		kp, err := awg.KeyPairFromPrivate(string(raw))
		if err != nil {
			return "", "", err
		}
		cfg.PublicKey = kp.Public
	}
	return string(raw), cfg.PublicKey, nil
}

// serverObfuscation восстанавливает параметры обфускации сервиса.
func (p *Panel) serverObfuscation(svc *store.Service) (awg.Obfuscation, error) {
	var cfg struct {
		Obfuscation awg.Obfuscation `json:"obfuscation"`
	}
	if err := json.Unmarshal(svc.Config, &cfg); err != nil {
		return awg.Obfuscation{}, err
	}
	return cfg.Obfuscation, nil
}

// renderAWGConfig собирает конфигурацию сервера из активных профилей узла.
func (p *Panel) renderAWGConfig(ctx context.Context, node *store.Node, svc *store.Service) (string, error) {
	priv, pub, err := p.awgServerKeys(svc)
	if err != nil {
		return "", err
	}
	obf, err := p.serverObfuscation(svc)
	if err != nil {
		return "", err
	}
	profiles, err := p.st.ActiveProfilesByNodeEnabled(ctx, node.ID)
	if err != nil {
		return "", err
	}

	peers := make([]awg.Peer, 0, len(profiles))
	for _, prof := range profiles {
		if prof.RevokedAt.Valid {
			continue
		}
		psk, err := p.openSecret(prof.PresharedKey)
		if err != nil {
			return "", fmt.Errorf("профиль %d: %w", prof.ID, err)
		}
		peers = append(peers, awg.Peer{
			PublicKey:    prof.PublicKey,
			PresharedKey: psk,
			AllowedIPs:   []string{prof.Address + "/32"},
			Name:         fmt.Sprintf("profile-%d", prof.ID),
		})
	}

	iface := awg.Interface{
		PrivateKey:  priv,
		PublicKey:   pub,
		Address:     strings.Replace(svc.Subnet, "0/24", "1/24", 1),
		ListenPort:  svc.Port,
		MTU:         svc.MTU,
		Obfuscation: obf,
	}
	return awg.ServerConfig(iface, peers, svc.Subnet), nil
}

// ttClientDocs собирает по одному клиенту TrustTunnel на каждое включённое
// звено активной цепочки входного узла.
func (p *Panel) ttClientDocs(ctx context.Context, chain *store.Chain) ([]serviceDoc, error) {
	out := make([]serviceDoc, 0, len(chain.LinkIDs))
	for _, linkID := range chain.LinkIDs {
		link, err := p.st.Link(ctx, linkID)
		if err != nil {
			continue
		}
		exit, err := p.st.Node(ctx, link.ExitNodeID)
		if err != nil {
			continue
		}
		subnet, err := exitSubnet(link.ID)
		if err != nil {
			return nil, err
		}
		files, err := p.renderTTClientForLink(ctx, link, exit)
		if err != nil {
			return nil, err
		}
		name := "tt-client-" + strconv.FormatInt(link.ID, 10)
		out = append(out, serviceDoc{
			Name:          name,
			Type:          store.ServiceTTClient,
			Image:         "vpnpanel-tt-client:" + version.Version,
			ImageFiles:    ttImageFiles(false),
			Files:         files,
			Container:     exitContainer(link.ID),
			NetworkMode:   exitNetwork(link.ID),
			Network:       exitNetwork(link.ID),
			NetworkSubnet: subnet,
			NetworkIP:     exitNetworkIP(link.ID),
			Sysctls:       map[string]string{"net.ipv4.ip_forward": "1"},
			CapAdd:        []string{"NET_ADMIN", "NET_RAW"},
			Devices:       []string{"/dev/net/tun"},
			Binds:         []string{"/opt/vpnpanel/services/" + name + ":/config:ro"},
			ExtraHosts:    []string{ttHostname(exit) + ":" + exit.Address},
			Labels:        map[string]string{"vpnpanel.type": store.ServiceTTClient},
			Restart:       "unless-stopped",
		})
	}
	return out, nil
}

// buildRevisionDoc собирает документ ревизии для узла.
func (p *Panel) buildRevisionDoc(ctx context.Context, node *store.Node) ([]byte, error) {
	services, err := p.st.NodeServices(ctx, node.ID)
	if err != nil {
		return nil, err
	}
	doc := struct {
		Revision int64           `json:"revision"`
		Services []serviceDoc    `json:"services"`
		Routing  *routingDocJSON `json:"routing,omitempty"`
	}{}

	for i := range services {
		svc := services[i]
		spec := serviceDoc{
			Name:        svc.Name,
			Type:        svc.Type,
			Container:   firstNonEmpty(svc.Container, "vpnpanel-"+svc.Name),
			NetworkMode: "host",
			Restart:     "unless-stopped",
			Labels:      map[string]string{"vpnpanel.type": svc.Type},
		}
		switch svc.Type {
		case store.ServiceAWG:
			conf, err := p.renderAWGConfig(ctx, node, &svc)
			if err != nil {
				return nil, err
			}
			spec.Image = "vpnpanel-awg:" + version.Version
			spec.ImageFiles = map[string]string{
				"Dockerfile":    images.AWGDockerfile,
				"entrypoint.sh": images.AWGEntrypoint,
			}
			spec.Files = map[string]string{svc.Name + ".conf": conf}
			spec.Binds = []string{"/opt/vpnpanel/services/" + svc.Name + ":/config:ro"}
			spec.Env = map[string]string{"AWG_CONF": "/config/" + svc.Name + ".conf"}
			spec.CapAdd = []string{"NET_ADMIN", "NET_RAW"}
			spec.Devices = []string{"/dev/net/tun"}
			spec.Healthcheck = []string{"awg", "show", svc.Name}
			spec.Ports = []string{fmt.Sprintf("%d/%s", svc.Port, svc.Proto)}
		case store.ServiceTTServer:
			files, err := p.renderTTServer(ctx, node, &svc)
			if err != nil {
				return nil, err
			}
			spec.ImageFiles = ttImageFiles(true)
			spec.Files = files
			ttContainerSpec(&spec, &svc, true)
		default:
			continue
		}
		doc.Services = append(doc.Services, spec)
	}

	// Клиенты TrustTunnel генерируются из активной цепочки: по одному
	// контейнеру/сети/таблице на каждое включённое звено.
	chains, err := p.st.Chains(ctx)
	if err != nil {
		return nil, err
	}
	if chain := p.activeChainFor(ctx, node.ID, chains); chain != nil {
		clients, err := p.ttClientDocs(ctx, chain)
		if err != nil {
			return nil, err
		}
		doc.Services = append(doc.Services, clients...)
	}

	if rd, rerr := p.buildRoutingDoc(ctx, node); rerr == nil && rd != nil && rd.Enabled {
		doc.Routing = rd
	}

	number, err := p.st.NextRevisionNumber(ctx, node.ID)
	if err != nil {
		return nil, err
	}
	doc.Revision = number
	return json.Marshal(doc)
}

// serviceDoc — сервис в документе ревизии (совпадает с agent.ServiceSpec).
type serviceDoc struct {
	Name          string            `json:"name"`
	Type          string            `json:"type"`
	Image         string            `json:"image"`
	ImageFiles    map[string]string `json:"image_files,omitempty"`
	Files         map[string]string `json:"files"`
	Container     string            `json:"container"`
	NetworkMode   string            `json:"network_mode"`
	Network       string            `json:"network,omitempty"`
	NetworkSubnet string            `json:"network_subnet,omitempty"`
	NetworkIP     string            `json:"network_ip,omitempty"`
	Sysctls       map[string]string `json:"sysctls,omitempty"`
	CapAdd        []string          `json:"cap_add"`
	Devices       []string          `json:"devices"`
	Binds         []string          `json:"binds"`
	ExtraHosts    []string          `json:"extra_hosts,omitempty"`
	Env           map[string]string `json:"env"`
	Healthcheck   []string          `json:"healthcheck"`
	Labels        map[string]string `json:"labels"`
	Ports         []string          `json:"ports"`
	Restart       string            `json:"restart"`
}

// ApplyNode собирает ревизию и применяет её на узле.
func (p *Panel) ApplyNode(ctx context.Context, nodeID int64) (*store.Revision, error) {
	node, err := p.st.Node(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	doc, err := p.buildRevisionDoc(ctx, node)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(doc)
	number := int64(0)
	var head struct {
		Revision int64 `json:"revision"`
	}
	_ = json.Unmarshal(doc, &head)
	number = head.Revision

	stored := redactRevisionDoc(doc)
	rev, err := p.st.CreateRevision(ctx, nodeID, number, hex.EncodeToString(sum[:]), stored)
	if err != nil {
		return nil, err
	}

	if !p.hub.online(nodeID) {
		_ = p.st.FinishRevision(ctx, rev.ID, "pending", "агент не подключён")
		return rev, fmt.Errorf("агент узла не подключён — ревизия сохранена и будет применена после подключения")
	}

	res, err := p.hub.call(ctx, nodeID, protocol.CmdApply, json.RawMessage(doc), 120*time.Second)
	if err != nil {
		_ = p.st.FinishRevision(ctx, rev.ID, "failed", err.Error())
		_ = p.st.UpdateNodeStatus(ctx, nodeID, store.NodeError, "применение конфигурации не удалось")
		return rev, err
	}
	var result struct {
		Revision int64 `json:"revision"`
		Services []struct {
			Name      string `json:"name"`
			Container string `json:"container"`
			State     string `json:"state"`
			Error     string `json:"error"`
		} `json:"services"`
	}
	_ = json.Unmarshal(res.Data, &result)

	var problems []string
	for _, s := range result.Services {
		if s.Error != "" {
			problems = append(problems, s.Name+": "+s.Error)
		}
		if id := serviceIDByName(ctx, p, nodeID, s.Name); id != 0 {
			if err := p.st.SetServiceState(ctx, id, s.State, s.Container); err != nil {
				p.log.Debug("не удалось обновить состояние сервиса", "error", err)
			}
		}
	}
	if len(problems) > 0 {
		msg := strings.Join(problems, "; ")
		_ = p.st.FinishRevision(ctx, rev.ID, "failed", msg)
		_ = p.st.AddEvent(ctx, "revision.failed", "error", "Конфигурация применена с ошибками", msg)
		return rev, fmt.Errorf("%s", msg)
	}
	_ = p.st.FinishRevision(ctx, rev.ID, "applied", "")
	_ = p.st.UpdateNodeStatus(ctx, nodeID, store.NodeOnline, "")
	return rev, nil
}

func serviceIDByName(ctx context.Context, p *Panel, nodeID int64, name string) int64 {
	svc, err := p.st.NodeService(ctx, nodeID, name)
	if err != nil {
		return 0
	}
	return svc.ID
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// openSecret расшифровывает короткий секрет.
func (p *Panel) openSecret(sealed []byte) (string, error) {
	if len(sealed) == 0 {
		return "", nil
	}
	raw, err := p.secrets.Open(sealed)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
