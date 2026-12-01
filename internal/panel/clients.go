package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"vpnpanel/internal/awg"
	"vpnpanel/internal/protocol"
	"vpnpanel/internal/store"
)

// CreateClient создаёт клиента и его первый профиль на узле.
func (p *Panel) CreateClient(ctx context.Context, name, notes string, nodeID int64, obfuscation string) (*store.Client, *store.Profile, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return nil, nil, errors.New("имя клиента: от 1 до 64 символов")
	}
	if obfuscation == "" {
		obfuscation = awg.ProfileCompat
	}
	if obfuscation != awg.ProfileCompat && obfuscation != awg.ProfileAWG3 {
		return nil, nil, errors.New("неизвестный профиль обфускации")
	}
	node, err := p.st.Node(ctx, nodeID)
	if err != nil {
		return nil, nil, fmt.Errorf("узел не найден")
	}
	if !hasRole(node.Roles, store.RoleEntry) && !hasRole(node.Roles, store.RoleRelay) {
		return nil, nil, errors.New("узел не является входным: нужна роль entry или relay")
	}
	if !p.hub.online(nodeID) {
		return nil, nil, errors.New("узел не на связи: подключите агент и повторите")
	}

	client, err := p.st.CreateClient(ctx, name, notes)
	if err != nil {
		return nil, nil, err
	}
	profile, err := p.AddProfile(ctx, client.ID, nodeID, "Основной", obfuscation)
	if err != nil {
		_ = p.st.DeleteClient(ctx, client.ID)
		return nil, nil, fmt.Errorf("конфигурация узла не применилась: %w", err)
	}
	_ = p.st.AddEvent(ctx, "client.created", "info", "Создан клиент", name+" @"+node.Name)
	return client, profile, nil
}

// AddProfile добавляет клиенту ещё один профиль на выбранном входном узле.
func (p *Panel) AddProfile(ctx context.Context, clientID, nodeID int64, label, obfuscation string) (*store.Profile, error) {
	if obfuscation == "" {
		obfuscation = awg.ProfileCompat
	}
	if obfuscation != awg.ProfileCompat && obfuscation != awg.ProfileAWG3 {
		return nil, errors.New("неизвестный профиль обфускации")
	}
	label = strings.TrimSpace(label)
	if len(label) > 64 {
		return nil, errors.New("метка профиля: не более 64 символов")
	}
	if _, err := p.st.Client(ctx, clientID); err != nil {
		return nil, errors.New("клиент не найден")
	}
	node, err := p.st.Node(ctx, nodeID)
	if err != nil {
		return nil, errors.New("узел не найден")
	}
	if !hasRole(node.Roles, store.RoleEntry) && !hasRole(node.Roles, store.RoleRelay) {
		return nil, errors.New("узел не является входным: нужна роль entry или relay")
	}
	if !p.hub.online(nodeID) {
		return nil, errors.New("узел не на связи: подключите агент и повторите")
	}
	profile, err := p.addProfile(ctx, clientID, nodeID, label, obfuscation)
	if err != nil {
		return nil, err
	}
	if _, err := p.ApplyNode(ctx, nodeID); err != nil {
		// Профиль не должен остаться в БД, если сервер его не принял.
		_ = p.st.DeleteProfile(ctx, profile.ID)
		return nil, fmt.Errorf("профиль создан, но узел не обновился: %w", err)
	}
	_ = p.st.AddEvent(ctx, "profile.created", "info", "Добавлен профиль клиента",
		fmt.Sprintf("%s @%s", label, node.Name))
	return profile, nil
}

// addProfile генерирует ключи и добавляет профиль клиента на узел.
func (p *Panel) addProfile(ctx context.Context, clientID, nodeID int64, label, obfuscation string) (*store.Profile, error) {
	if obfuscation != awg.ProfileCompat && obfuscation != awg.ProfileAWG3 {
		return nil, errors.New("неизвестный профиль обфускации")
	}
	svc, err := p.EnsureAWGService(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	address, err := p.st.NextProfileAddress(ctx, nodeID, svc.Subnet)
	if err != nil {
		return nil, err
	}
	keys, err := awg.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	psk, err := awg.GeneratePSK()
	if err != nil {
		return nil, err
	}
	seed, err := p.seedFor("profile", clientID, nodeID, keys.Public, obfuscation)
	if err != nil {
		return nil, err
	}
	obf, err := awg.GenerateObfuscation(seed, obfuscation)
	if err != nil {
		return nil, err
	}
	obfJSON, err := json.Marshal(obf)
	if err != nil {
		return nil, err
	}
	encPriv, err := p.secrets.Seal([]byte(keys.Private))
	if err != nil {
		return nil, err
	}
	encPSK, err := p.secrets.Seal([]byte(psk))
	if err != nil {
		return nil, err
	}
	_ = obfJSON

	prof, err := p.st.CreateProfile(ctx, store.Profile{
		ClientID:     clientID,
		NodeID:       nodeID,
		Protocol:     store.ServiceAWG,
		Label:        label,
		Address:      address,
		PublicKey:    keys.Public,
		PresharedKey: encPSK,
		PrivateKey:   encPriv,
		Obfuscation:  obfuscation,
	})
	if err != nil {
		return nil, err
	}
	// При включённой балансировке новый клиент сразу получает выход.
	p.assignNewProfile(ctx, prof)
	return prof, nil
}

// profileObfuscation восстанавливает детерминированные параметры обфускации профиля.
func (p *Panel) profileObfuscation(prof *store.Profile) (awg.Obfuscation, error) {
	seed, err := p.seedFor("profile", prof.ClientID, prof.NodeID, prof.PublicKey, prof.Obfuscation)
	if err != nil {
		return awg.Obfuscation{}, err
	}
	return awg.GenerateObfuscation(seed, prof.Obfuscation)
}

// ClientConfig собирает .conf для профиля.
func (p *Panel) ClientConfig(ctx context.Context, profileID int64) (string, *store.Profile, error) {
	prof, err := p.st.Profile(ctx, profileID)
	if err != nil {
		return "", nil, err
	}
	if prof.RevokedAt.Valid {
		return "", nil, errors.New("профиль отозван")
	}
	node, err := p.st.Node(ctx, prof.NodeID)
	if err != nil {
		return "", nil, err
	}
	svc, err := p.st.NodeService(ctx, prof.NodeID, awgServiceName)
	if err != nil {
		return "", nil, errors.New("на узле нет сервиса AmneziaWG")
	}
	_, serverPub, err := p.awgServerKeys(svc)
	if err != nil {
		return "", nil, err
	}
	priv, err := p.openSecret(prof.PrivateKey)
	if err != nil {
		return "", nil, err
	}
	psk, err := p.openSecret(prof.PresharedKey)
	if err != nil {
		return "", nil, err
	}
	obfServer, err := p.serverObfuscation(svc)
	if err != nil {
		return "", nil, err
	}
	obfClient, err := p.profileObfuscation(prof)
	if err != nil {
		return "", nil, err
	}
	// Серверные параметры обязаны совпадать (S1–S4, H1–H4, ключ защиты заголовка),
	// клиентские (Jc/Jmin/Jmax, I1–I5, паддинг, тайминги) остаются за клиентом.
	obf := mergeObfuscation(obfServer, obfClient)

	// DNS клиента — резолвер узла: он решает, куда идёт запрос, и не выпускает
	// домены «через цепочку» мимо туннеля (ТЗ §8.3).
	dns := clientDNS
	if base := strings.SplitN(svc.Subnet, "/", 2)[0]; base != "" {
		parts := strings.Split(base, ".")
		if len(parts) == 4 {
			dns = []string{strings.Join(parts[:3], ".") + ".1", "1.1.1.1"}
		}
	}
	cfg := awg.ClientConfig{
		PrivateKey:   priv,
		Address:      prof.Address + "/32",
		DNS:          dns,
		MTU:          svc.MTU,
		ServerPublic: serverPub,
		PresharedKey: psk,
		Endpoint:     publicEndpoint(p.clientHost(node), svc.Port),
		Keepalive:    25,
		Obfuscation:  obf,
	}
	return cfg.Render(), prof, nil
}

// QRPNG рендерит QR-код с текстом конфигурации.
func (p *Panel) QRPNG(content string, size int) ([]byte, error) {
	if size < 256 || size > 1024 {
		size = 512
	}
	return qrcode.Encode(content, qrcode.Medium, size)
}

// QRSVG рендерит QR-код в SVG.
func (p *Panel) QRSVG(content string, size int) (string, error) {
	if size < 256 || size > 1024 {
		size = 512
	}
	q, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		return "", err
	}
	return q.ToSmallString(false), nil
}

// clientHost — адрес, который попадает в конфиг клиента.
//
// Клиенты подключаются из интернета, поэтому локальный адрес узла не подходит:
// берём явно заданный адрес узла, иначе (для узла с панелью) публичный адрес панели.
func (p *Panel) clientHost(node *store.Node) string {
	if host := strings.TrimSpace(node.PublicAddress); host != "" {
		return host
	}
	if isExternalAddress(node.Address) {
		return node.Address
	}
	if p.cfg.PublicAddr != "" {
		if host, _, err := net.SplitHostPort(p.cfg.PublicAddr); err == nil {
			return host
		}
		return p.cfg.PublicAddr
	}
	return node.Address
}

// publicEndpoint собирает адрес подключения.
func publicEndpoint(host string, port int) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("%s:%d", host, port)
}

// RevokeProfile отзывает профиль и применяет ревизию.
func (p *Panel) RevokeProfile(ctx context.Context, profileID int64) error {
	prof, err := p.st.Profile(ctx, profileID)
	if err != nil {
		return err
	}
	if err := p.st.RevokeProfile(ctx, profileID); err != nil {
		return err
	}
	_ = p.st.ClearClientExit(ctx, profileID)
	if _, err := p.ApplyNode(ctx, prof.NodeID); err != nil {
		return fmt.Errorf("профиль отозван, но узел не обновился: %w", err)
	}
	return nil
}

// SetClientEnabled включает/выключает клиента и применяет ревизию.
func (p *Panel) SetClientEnabled(ctx context.Context, clientID int64, enabled bool) error {
	if err := p.st.SetClientEnabled(ctx, clientID, enabled); err != nil {
		return err
	}
	profiles, err := p.st.ProfilesByClient(ctx, clientID)
	if err != nil {
		return err
	}
	seen := map[int64]bool{}
	for _, prof := range profiles {
		if seen[prof.NodeID] {
			continue
		}
		seen[prof.NodeID] = true
		if _, err := p.ApplyNode(ctx, prof.NodeID); err != nil {
			return err
		}
	}
	return nil
}

// CreateShareLink выдаёт временную ссылку на конфигурацию.
func (p *Panel) CreateShareLink(ctx context.Context, profileID int64, ttl time.Duration, maxUses int) (string, *store.ShareLink, error) {
	if ttl <= 0 || ttl > 30*24*time.Hour {
		return "", nil, errors.New("срок действия ссылки: от 1 минуты до 30 дней")
	}
	if maxUses < 0 {
		maxUses = 0
	}
	token, err := secretToken(24)
	if err != nil {
		return "", nil, err
	}
	link := store.ShareLink{
		TokenHash: hashToken(token),
		ProfileID: profileID,
		CreatedAt: time.Now().Unix(),
		ExpiresAt: time.Now().Add(ttl).Unix(),
		MaxUses:   maxUses,
	}
	if err := p.st.CreateShareLink(ctx, link); err != nil {
		return "", nil, err
	}
	return token, &link, nil
}

// collectAWGStats опрашивает агенты и сохраняет трафик по профилям.
func (p *Panel) collectAWGStats(ctx context.Context) {
	nodes, err := p.st.Nodes(ctx)
	if err != nil {
		return
	}
	for _, node := range nodes {
		if !p.hub.online(node.ID) {
			continue
		}
		svc, err := p.st.NodeService(ctx, node.ID, awgServiceName)
		if err != nil {
			continue
		}
		callCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		res, err := p.hub.call(callCtx, node.ID, "awg.dump", map[string]string{
			"container": firstNonEmpty(svc.Container, awgContainer),
			"iface":     svc.Name,
		}, 15*time.Second)
		cancel()
		if err != nil {
			p.log.Debug("awg dump недоступен", "node", node.ID, "error", err)
			continue
		}
		var data protocol.LogsData
		if err := json.Unmarshal(res.Data, &data); err != nil {
			continue
		}
		profiles, err := p.st.ActiveProfilesByNode(ctx, node.ID)
		if err != nil {
			continue
		}
		byKey := map[string]int64{}
		for _, prof := range profiles {
			byKey[prof.PublicKey] = prof.ID
		}
		for _, peer := range awg.ParseDump(data.Lines) {
			id, ok := byKey[peer.PublicKey]
			if !ok {
				continue
			}
			// Последний срез — для статуса «подключён», трафик — дельтами.
			_ = p.st.AddClientStat(ctx, store.ClientStat{
				ProfileID:   id,
				RxBytes:     peer.RxBytes,
				TxBytes:     peer.TxBytes,
				HandshakeAt: peer.LastHandshake,
			})
			p.recordDelta(ctx, store.ScopeClient, id, peer.RxBytes, peer.TxBytes)
		}
		_ = p.st.PurgeNodeMetrics(ctx, time.Now().Add(-7*24*time.Hour).Unix())
	}
}

// mergeObfuscation собирает параметры клиента: серверные значения берутся
// из сервиса (иначе рукопожатие не пройдёт), клиентские — из профиля.
func mergeObfuscation(server, client awg.Obfuscation) awg.Obfuscation {
	merged := server
	merged.Jc = client.Jc
	merged.Jmin = client.Jmin
	merged.Jmax = client.Jmax
	merged.I1 = client.I1
	merged.I2 = client.I2
	merged.I3 = client.I3
	merged.I4 = client.I4
	merged.I5 = client.I5
	merged.ContentPaddingAddition = client.ContentPaddingAddition
	merged.RekeyAfterTime = client.RekeyAfterTime
	merged.RekeyTimeout = client.RekeyTimeout
	merged.RejectAfterTime = client.RejectAfterTime
	merged.KeepaliveTimeout = client.KeepaliveTimeout
	merged.MaxHandshakeAttempts = client.MaxHandshakeAttempts
	merged.DisableCookies = client.DisableCookies
	return merged
}
