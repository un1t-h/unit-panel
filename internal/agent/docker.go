package agent

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"vpnpanel/internal/protocol"
)

// dockerSocket возвращает путь к сокету Docker.
func dockerSocket() string {
	if h := os.Getenv("DOCKER_HOST"); strings.HasPrefix(h, "unix://") {
		return strings.TrimPrefix(h, "unix://")
	}
	return "/var/run/docker.sock"
}

func dockerClient() (*http.Client, error) {
	sock := dockerSocket()
	if _, err := os.Stat(sock); err != nil {
		return nil, fmt.Errorf("сокет Docker недоступен: %w", err)
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
		DisableCompression: true,
	}
	return &http.Client{Transport: transport, Timeout: 10 * time.Second}, nil
}

func (a *Agent) dockerGet(ctx context.Context, path string, out any) error {
	client, err := dockerClient()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("docker %s: %d %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// dockerVersion возвращает версию Docker Engine или пустую строку.
func (a *Agent) dockerVersion(ctx context.Context) string {
	var v struct {
		Version string `json:"Version"`
	}
	if err := a.dockerGet(ctx, "/version", &v); err != nil {
		return ""
	}
	return v.Version
}

type dockerContainer struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Image  string            `json:"Image"`
	State  string            `json:"State"`
	Status string            `json:"Status"`
	Labels map[string]string `json:"Labels"`
}

// containers перечисляет контейнеры узла (не более 50).
func (a *Agent) containers(ctx context.Context) []protocol.Container {
	var list []dockerContainer
	if err := a.dockerGet(ctx, "/containers/json?all=1", &list); err != nil {
		return nil
	}
	if len(list) > 50 {
		list = list[:50]
	}
	out := make([]protocol.Container, 0, len(list))
	for _, c := range list {
		name := c.ID
		if len(name) > 12 {
			name = name[:12]
		}
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		health := ""
		if c.State == "running" {
			var inspect struct {
				State struct {
					Health *struct {
						Status string `json:"Status"`
					} `json:"Health"`
				} `json:"State"`
			}
			if err := a.dockerGet(ctx, "/containers/"+c.ID+"/json", &inspect); err == nil && inspect.State.Health != nil {
				health = inspect.State.Health.Status
			}
		}
		out = append(out, protocol.Container{
			Name:   name,
			Image:  c.Image,
			State:  c.State,
			Status: c.Status,
			Health: health,
			Labels: c.Labels,
		})
	}
	return out
}

// containerLogs читает логи контейнера, поддерживая мультиплексированный поток.
func (a *Agent) containerLogs(ctx context.Context, name string, lines int) (string, error) {
	if name == "" {
		return "", errors.New("не указан контейнер")
	}
	client, err := dockerClient()
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("stdout", "1")
	q.Set("stderr", "1")
	q.Set("tail", fmt.Sprintf("%d", lines))
	u := "http://docker/containers/" + url.PathEscape(name) + "/logs?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("docker logs: %d %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var sb strings.Builder
	br := bufio.NewReader(resp.Body)
	// Формат multiplex: [тип(1)][0(3)][длина(4 big endian)][данные].
	for sb.Len() < 512*1024 {
		header, err := br.Peek(8)
		if err != nil {
			rest, _ := io.ReadAll(br)
			sb.Write(rest)
			break
		}
		size := binary.BigEndian.Uint32(header[4:8])
		if size == 0 || size > 1<<20 {
			rest, _ := io.ReadAll(br)
			sb.Write(rest)
			break
		}
		if _, err := br.Discard(8); err != nil {
			break
		}
		chunk := make([]byte, size)
		if _, err := io.ReadFull(br, chunk); err != nil {
			break
		}
		sb.Write(chunk)
	}
	return sb.String(), nil
}
