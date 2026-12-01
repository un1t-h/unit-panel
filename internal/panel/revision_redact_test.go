package panel

import (
	"strings"
	"testing"
)

func TestRedactRevisionDoc(t *testing.T) {
	doc := []byte(`{
		"revision": 7,
		"services": [{
			"name": "awg0",
			"type": "awg",
			"container": "vpnpanel-awg",
			"files": {"awg0.conf": "[Interface]\nPrivateKey = SECRET-SERVER-KEY\n[Peer]\nPresharedKey = SECRET-PSK"},
			"image_files": {"Dockerfile": "FROM debian\nRUN echo SECRET-IN-DOCKERFILE"},
			"env": {"AWG_CONF": "/config/awg0.conf"}
		}],
		"routing": {"enabled": true, "mode": "ru-direct"}
	}`)

	out := string(redactRevisionDoc(doc))
	for _, secret := range []string{"SECRET-SERVER-KEY", "SECRET-PSK", "SECRET-IN-DOCKERFILE"} {
		if strings.Contains(out, secret) {
			t.Fatalf("секрет %q остался в ревизии: %s", secret, out)
		}
	}
	if !strings.Contains(out, "awg0.conf") || !strings.Contains(out, "routing") || !strings.Contains(out, "ru-direct") {
		t.Fatalf("потерялись метаданные ревизии: %s", out)
	}
	if seconds := redactRevisionDoc([]byte(out)); string(seconds) != out {
		t.Fatalf("редактирование не идемпотентно:\n%s\n%s", out, seconds)
	}
}

func TestRedactRevisionDocInvalid(t *testing.T) {
	out := string(redactRevisionDoc([]byte("not-json")))
	if !strings.Contains(out, "redacted") || strings.Contains(out, "not-json") {
		t.Fatalf("некорректный документ должен заменяться заглушкой: %s", out)
	}
}
