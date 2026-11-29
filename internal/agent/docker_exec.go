package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// dockerJSON выполняет запрос к Docker API с JSON-телом.
func (a *Agent) dockerJSON(ctx context.Context, method, path string, body any, out any) error {
	client, err := dockerClient()
	if err != nil {
		return err
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://docker"+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("docker %s %s: %d %s", method, path, resp.StatusCode,
			strings.TrimSpace(string(raw)))
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// demuxStream разбирает мультиплексированный поток Docker (логи, exec).
func demuxStream(r io.Reader) (string, error) {
	var sb strings.Builder
	data, err := io.ReadAll(io.LimitReader(r, 4<<20))
	if err != nil {
		return "", err
	}
	for len(data) >= 8 {
		size := binary.BigEndian.Uint32(data[4:8])
		if size == 0 || int(size) > len(data)-8 {
			break
		}
		sb.Write(data[8 : 8+size])
		data = data[8+size:]
	}
	if sb.Len() == 0 && len(data) > 0 {
		sb.Write(data)
	}
	return sb.String(), nil
}

// hashWriter — обёртка над sha256 для детерминированного отпечатка.
type hashWriter struct {
	buf bytes.Buffer
}

func newHash() *hashWriter { return &hashWriter{} }

func (w *hashWriter) Write(p []byte) (int, error) { return w.buf.Write(p) }

func (w *hashWriter) Sum() string {
	sum := sha256.Sum256(w.buf.Bytes())
	return hex.EncodeToString(sum[:])
}

// containerLogs демонстрирует чтение логов через общий демультиплексор.
func (a *Agent) logsViaAPI(ctx context.Context, name string, lines int) (string, error) {
	client, err := dockerClient()
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("stdout", "1")
	q.Set("stderr", "1")
	q.Set("tail", fmt.Sprintf("%d", lines))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://docker/containers/"+url.PathEscape(name)+"/logs?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("docker logs: %d %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return demuxStream(resp.Body)
}
