package agent

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vpnpanel/internal/protocol"
)

// ServiceSpec — описание сервиса, которое присылает панель.
type ServiceSpec struct {
	Name        string            `json:"name"`
	Type        string            `json:"type"`
	Image       string            `json:"image"`
	ImageFiles  map[string]string `json:"image_files,omitempty"`
	Files       map[string]string `json:"files"`
	Container   string            `json:"container"`
	NetworkMode string            `json:"network_mode"`
	// Network, NetworkSubnet и NetworkIP описывают отдельную Docker-сеть
	// для контейнера (один выход = одна сеть = один статический адрес).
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

// ApplyRequest — документ ревизии.
type ApplyRequest struct {
	Revision int64         `json:"revision"`
	Services []ServiceSpec `json:"services"`
	Routing  *routingConf  `json:"routing,omitempty"`
}

// ServiceState — результат применения по сервису.
type ServiceState struct {
	Name      string `json:"name"`
	Container string `json:"container"`
	State     string `json:"state"`
	Changed   bool   `json:"changed"`
	Error     string `json:"error,omitempty"`
}

// ApplyResult — ответ агента на применение ревизии.
type ApplyResult struct {
	Revision int64          `json:"revision"`
	Services []ServiceState `json:"services"`
}

const (
	servicesDir   = "/opt/vpnpanel/services"
	appliedFile   = "/opt/vpnpanel/applied.json"
	labelManaged  = "vpnpanel.managed"
	labelService  = "vpnpanel.service"
	labelConfig   = "vpnpanel.config"
	labelRevision = "vpnpanel.revision"
)

// applyRevision приводит узел к желаемому состоянию (ТЗ §4.2).
func (a *Agent) applyRevision(ctx context.Context, req ApplyRequest) applyResultEnvelope {
	res := ApplyResult{Revision: req.Revision}
	keep := map[string]bool{}
	networks := map[string]bool{}

	for _, svc := range req.Services {
		if svc.Network != "" {
			networks[svc.Network] = true
		}
		st := a.applyService(ctx, svc)
		keep[st.Container] = true
		res.Services = append(res.Services, st)
	}

	// Удаляем контейнеры, которыми управляли раньше, но которых больше нет в документе.
	if names, err := a.managedContainers(ctx); err == nil {
		for _, name := range names {
			if keep[name] {
				continue
			}
			if err := a.removeContainer(ctx, name); err != nil {
				a.log.Warn("не удалось удалить лишний контейнер", "container", name, "error", err)
				continue
			}
			a.log.Info("удалён лишний контейнер", "container", name)
		}
	}

	// Сети удаляются после контейнеров: иначе Docker откажет из-за активных endpoint'ов.
	a.cleanupNetworks(ctx, networks)

	// Маршрутизация применяется после сервисов: правила ссылаются на их интерфейсы.
	if err := a.applyRouting(ctx, req.Routing); err != nil {
		a.log.Warn("маршрутизация не применена", "error", err)
		res.Services = append(res.Services, ServiceState{
			Name: "routing", State: "failed", Error: err.Error(),
		})
	} else if req.Routing != nil && req.Routing.Enabled {
		res.Services = append(res.Services, ServiceState{Name: "routing", State: "running"})
	}

	_ = a.saveApplied(req)
	return applyResultEnvelope{Result: res}
}

type applyResultEnvelope struct{ Result ApplyResult }

func (a *Agent) applyService(ctx context.Context, svc ServiceSpec) ServiceState {
	st := ServiceState{Name: svc.Name, Container: svc.Container}
	if st.Container == "" {
		st.Container = "vpnpanel-" + svc.Name
	}
	if err := a.writeServiceFiles(svc); err != nil {
		st.State, st.Error = "failed", err.Error()
		return st
	}
	if len(svc.ImageFiles) > 0 {
		if err := a.ensureImage(ctx, svc); err != nil {
			st.State, st.Error = "failed", err.Error()
			return st
		}
	}
	if svc.Network != "" {
		if err := a.ensureNetwork(ctx, svc.Network, svc.NetworkSubnet); err != nil {
			st.State, st.Error = "failed", err.Error()
			return st
		}
	}
	changed, err := a.ensureContainer(ctx, svc, st.Container)
	if err != nil {
		st.State, st.Error = "failed", err.Error()
		return st
	}
	st.Changed = changed
	st.State = "running"
	return st
}

// writeServiceFiles пишет конфигурацию сервиса на диск.
func (a *Agent) writeServiceFiles(svc ServiceSpec) error {
	dir := filepath.Join(servicesDir, svc.Name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("каталог сервиса %s: %w", svc.Name, err)
	}
	for name, content := range svc.Files {
		// Вложенные пути разрешены (certs/cert.pem), выход за каталог — нет.
		if strings.Contains(name, "..") || filepath.IsAbs(name) {
			return fmt.Errorf("недопустимое имя файла %q", name)
		}
		clean := filepath.Clean(name)
		if clean == "." || clean == "" {
			return fmt.Errorf("недопустимое имя файла %q", name)
		}
		path := filepath.Join(dir, clean)
		if !strings.HasPrefix(path, dir+string(os.PathSeparator)) && path != dir {
			return fmt.Errorf("недопустимый путь %q", name)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return fmt.Errorf("каталог для %s: %w", path, err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			return fmt.Errorf("запись %s: %w", path, err)
		}
	}
	return nil
}

// ensureImage собирает образ из переданных файлов, если его ещё нет.
func (a *Agent) ensureImage(ctx context.Context, svc ServiceSpec) error {
	var out struct {
		ID string `json:"Id"`
	}
	if err := a.dockerGet(ctx, "/images/"+url.PathEscape(svc.Image)+"/json", &out); err == nil {
		return nil
	}
	a.log.Info("собираю образ", "image", svc.Image, "service", svc.Name)
	buf := &bytes.Buffer{}
	tw := tar.NewWriter(buf)
	for name, content := range svc.ImageFiles {
		data := []byte(content)
		if err := tw.WriteHeader(&tar.Header{
			Name: name, Mode: 0o755, Size: int64(len(data)), ModTime: time.Now(),
		}); err != nil {
			return err
		}
		if _, err := tw.Write(data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}

	client, err := dockerClientWithTimeout(30 * time.Minute)
	if err != nil {
		return err
	}
	q := url.Values{}
	q.Set("t", svc.Image)
	q.Set("dockerfile", "Dockerfile")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://docker/build?"+q.Encode(), buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-tar")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("сборка образа: %d %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	// Docker отдаёт поток JSON-сообщений; ошибка приходит строкой "error"/"errorDetail".
	buildErr := ""
	for _, line := range bytes.Split(body, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var msg struct {
			Error       string `json:"error"`
			ErrorDetail struct {
				Message string `json:"message"`
			} `json:"errorDetail"`
		}
		if err := json.Unmarshal(line, &msg); err != nil {
			continue
		}
		if msg.ErrorDetail.Message != "" {
			buildErr = msg.ErrorDetail.Message
		} else if msg.Error != "" {
			buildErr = msg.Error
		}
	}
	if buildErr != "" {
		return fmt.Errorf("сборка образа: %s", buildErr)
	}
	a.log.Info("образ собран", "image", svc.Image)
	return nil
}

// ensureNetwork создаёт Docker-сеть выхода с заданной подсетью.
func (a *Agent) ensureNetwork(ctx context.Context, name, subnet string) error {
	var inspect struct {
		Name string `json:"Name"`
		IPAM struct {
			Config []struct {
				Subnet string `json:"Subnet"`
			} `json:"Config"`
		} `json:"IPAM"`
	}
	if err := a.dockerGet(ctx, "/networks/"+url.PathEscape(name), &inspect); err == nil {
		if subnet != "" && len(inspect.IPAM.Config) > 0 && inspect.IPAM.Config[0].Subnet != subnet {
			return fmt.Errorf("сеть %s уже существует с подсетью %s, ожидалась %s",
				name, inspect.IPAM.Config[0].Subnet, subnet)
		}
		return nil
	}
	body := map[string]any{
		"Name":   name,
		"Driver": "bridge",
		"Labels": map[string]string{labelManaged: "true"},
		"IPAM": map[string]any{
			"Driver": "default",
			"Config": []map[string]string{{"Subnet": subnet}},
		},
	}
	if err := a.dockerJSON(ctx, http.MethodPost, "/networks/create", body, nil); err != nil {
		// Сеть могла быть создана параллельно; повторная проверка решает гонку.
		if err2 := a.dockerGet(ctx, "/networks/"+url.PathEscape(name), &inspect); err2 == nil {
			return nil
		}
		return fmt.Errorf("создание сети %s: %w", name, err)
	}
	a.log.Info("создана сеть выхода", "network", name, "subnet", subnet)
	return nil
}

// cleanupNetworks удаляет управляемые сети, которых больше нет в документе.
func (a *Agent) cleanupNetworks(ctx context.Context, keep map[string]bool) {
	var list []struct {
		Name string `json:"Name"`
		ID   string `json:"Id"`
	}
	filter := url.QueryEscape(`{"label":["` + labelManaged + `=true"]}`)
	if err := a.dockerGet(ctx, "/networks?filters="+filter, &list); err != nil {
		a.log.Debug("не удалось перечислить сети", "error", err)
		return
	}
	for _, n := range list {
		if keep[n.Name] {
			continue
		}
		if err := a.dockerJSON(ctx, http.MethodDelete,
			"/networks/"+url.PathEscape(n.ID), nil, nil); err != nil {
			a.log.Debug("сеть не удалена", "network", n.Name, "error", err)
			continue
		}
		a.log.Info("удалена сеть выхода", "network", n.Name)
	}
}

// ensureContainer создаёт или перезапускает контейнер, если конфигурация изменилась.
func (a *Agent) ensureContainer(ctx context.Context, svc ServiceSpec, name string) (bool, error) {
	want := configHash(svc)

	var inspect struct {
		ID    string `json:"Id"`
		State struct {
			Running bool `json:"Running"`
		} `json:"State"`
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
	}
	err := a.dockerGet(ctx, "/containers/"+url.PathEscape(name)+"/json", &inspect)
	if err == nil {
		if inspect.Config.Labels[labelConfig] == want {
			if !inspect.State.Running {
				if err := a.containerAction(ctx, name, "start"); err != nil {
					return false, err
				}
				return true, nil
			}
			return false, nil
		}
		a.log.Info("конфигурация изменилась, пересоздаю контейнер", "container", name)
		if err := a.removeContainer(ctx, name); err != nil {
			return false, err
		}
	}

	labels := map[string]string{labelManaged: "true", labelService: svc.Name, labelConfig: want}
	for k, v := range svc.Labels {
		labels[k] = v
	}
	env := make([]string, 0, len(svc.Env))
	for k, v := range svc.Env {
		env = append(env, k+"="+v)
	}
	devices := make([]map[string]string, 0, len(svc.Devices))
	for _, d := range svc.Devices {
		devices = append(devices, map[string]string{
			"PathOnHost": d, "PathInContainer": d, "CgroupPermissions": "rwm",
		})
	}
	networkMode := svc.NetworkMode
	if networkMode == "" {
		networkMode = "host"
	}
	restart := svc.Restart
	if restart == "" {
		restart = "unless-stopped"
	}
	healthcheck := map[string]any{}
	if len(svc.Healthcheck) > 0 {
		healthcheck = map[string]any{
			"Test":     append([]string{"CMD"}, svc.Healthcheck...),
			"Interval": 30 * time.Second,
			"Timeout":  5 * time.Second,
			"Retries":  3,
		}
	}

	body := map[string]any{
		"Image":  svc.Image,
		"Labels": labels,
		"Env":    env,
		"HostConfig": map[string]any{
			"Binds":       svc.Binds,
			"ExtraHosts":  svc.ExtraHosts,
			"NetworkMode": networkMode,
			"CapAdd":      svc.CapAdd,
			"Devices":     devices,
			"Sysctls":     svc.Sysctls,
			"RestartPolicy": map[string]any{
				"Name": restart,
			},
			"Privileged":     false,
			"ReadonlyRootfs": false,
			"SecurityOpt":    []string{"no-new-privileges"},
			"LogConfig":      map[string]any{"Type": "json-file", "Config": map[string]string{"max-size": "10m", "max-file": "3"}},
		},
	}
	if svc.Network != "" && svc.NetworkIP != "" {
		body["NetworkingConfig"] = map[string]any{
			"EndpointsConfig": map[string]any{
				svc.Network: map[string]any{
					"IPAMConfig": map[string]string{"IPv4Address": svc.NetworkIP},
				},
			},
		}
	}
	if len(healthcheck) > 0 {
		body["Healthcheck"] = healthcheck
	}

	var created struct {
		ID string `json:"Id"`
	}
	if err := a.dockerJSON(ctx, http.MethodPost, "/containers/create?name="+url.PathEscape(name), body, &created); err != nil {
		return false, err
	}
	if err := a.containerAction(ctx, name, "start"); err != nil {
		return false, err
	}
	a.log.Info("контейнер запущен", "container", name, "image", svc.Image)
	return true, nil
}

func (a *Agent) containerAction(ctx context.Context, name, action string) error {
	return a.dockerJSON(ctx, http.MethodPost,
		"/containers/"+url.PathEscape(name)+"/"+action, nil, nil)
}

func (a *Agent) removeContainer(ctx context.Context, name string) error {
	return a.dockerJSON(ctx, http.MethodDelete,
		"/containers/"+url.PathEscape(name)+"?force=true&v=false", nil, nil)
}

// managedContainers перечисляет контейнеры панели.
func (a *Agent) managedContainers(ctx context.Context) ([]string, error) {
	var list []struct {
		Names  []string          `json:"Names"`
		Labels map[string]string `json:"Labels"`
	}
	filter := url.QueryEscape(`{"label":["` + labelManaged + `=true"]}`)
	if err := a.dockerGet(ctx, "/containers/json?all=1&filters="+filter, &list); err != nil {
		return nil, err
	}
	var out []string
	for _, c := range list {
		if len(c.Names) == 0 {
			continue
		}
		out = append(out, strings.TrimPrefix(c.Names[0], "/"))
	}
	return out, nil
}

// configHash считает отпечаток конфигурации сервиса.
func configHash(svc ServiceSpec) string {
	h := newHash()
	write := func(s string) { _, _ = io.WriteString(h, s); _, _ = io.WriteString(h, "\x00") }
	write(svc.Image)
	write(svc.NetworkMode)
	write(svc.Network)
	write(svc.NetworkSubnet)
	write(svc.NetworkIP)
	sysctls, _ := json.Marshal(svc.Sysctls)
	write(string(sysctls))
	write(strings.Join(svc.CapAdd, ","))
	write(strings.Join(svc.Devices, ","))
	write(strings.Join(svc.Binds, ","))
	write(strings.Join(svc.ExtraHosts, ","))
	write(strings.Join(svc.Healthcheck, ","))
	for k, v := range svc.Env {
		write(k + "=" + v)
	}
	// Ключи карт сортируются внутри hashWriter.Write через json.Marshal.
	files, _ := json.Marshal(svc.Files)
	h.Write(files)
	return h.Sum()
}

// restoreApplied применяет последний сохранённый документ после старта агента.
func (a *Agent) restoreApplied(ctx context.Context) {
	raw, err := os.ReadFile(appliedFile)
	if err != nil {
		if !os.IsNotExist(err) {
			a.log.Warn("не удалось прочитать applied.json", "error", err)
		}
		return
	}
	var req ApplyRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		a.log.Warn("applied.json повреждён", "error", err)
		return
	}
	if req.Revision == 0 && len(req.Services) == 0 && req.Routing == nil {
		return
	}
	res := a.applyRevision(ctx, req)
	a.log.Info("восстановлено применённое состояние",
		"revision", req.Revision, "services", len(res.Result.Services))
}

// saveApplied сохраняет применённый документ для работы без панели.
func (a *Agent) saveApplied(req ApplyRequest) error {
	data, err := json.MarshalIndent(req, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(appliedFile), 0o700); err != nil {
		return err
	}
	return os.WriteFile(appliedFile, data, 0o600)
}

// execInContainer выполняет разрешённую команду внутри контейнера.
func (a *Agent) execInContainer(ctx context.Context, name string, argv []string) (string, error) {
	if !allowedExec(argv) {
		return "", errors.New("команда не разрешена")
	}
	var created struct {
		ID string `json:"Id"`
	}
	body := map[string]any{"AttachStdout": true, "AttachStderr": true, "Cmd": argv}
	if err := a.dockerJSON(ctx, http.MethodPost,
		"/containers/"+url.PathEscape(name)+"/exec", body, &created); err != nil {
		return "", err
	}
	if created.ID == "" {
		return "", errors.New("docker не создал exec")
	}

	client, err := dockerClient()
	if err != nil {
		return "", err
	}
	payload, _ := json.Marshal(map[string]any{"Detach": false, "Tty": false})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://docker/exec/"+url.PathEscape(created.ID)+"/start", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("docker exec: %d", resp.StatusCode)
	}
	return demuxStream(resp.Body)
}

// allowedExec — белый список команд внутри контейнеров.
func allowedExec(argv []string) bool {
	if len(argv) < 3 || argv[0] != "awg" || argv[1] != "show" {
		return false
	}
	if len(argv) == 4 && argv[3] == "dump" {
		return true
	}
	return len(argv) == 3
}

// DockerStats возвращает состояние сервисов для отчёта панели.
func (a *Agent) serviceStates(ctx context.Context) []protocol.Container {
	return a.containers(ctx)
}
