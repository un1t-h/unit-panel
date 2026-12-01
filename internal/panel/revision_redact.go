package panel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
)

// redactRevisionDoc убирает из документа ревизии содержимое секретных файлов:
// AWG-конфиг содержит приватный ключ сервера и PSK клиентов, TT — приватный
// ключ endpoint и пароли звеньев. Сам документ нужен агенту, но в истории
// ревизий секреты хранить нельзя.
//
// Вместо содержимого остаётся имя файла и SHA-256, чтобы историю можно было
// использовать для диагностики. Функция идемпотентна.
func redactRevisionDoc(doc []byte) []byte {
	var root map[string]any
	if err := json.Unmarshal(doc, &root); err != nil {
		return []byte(`{"redacted":true,"reason":"invalid revision document"}`)
	}
	if services, ok := root["services"].([]any); ok {
		for _, item := range services {
			svc, ok := item.(map[string]any)
			if !ok {
				continue
			}
			redactFileMap(svc["files"])
			redactFileMap(svc["image_files"])
		}
	}
	out, err := json.Marshal(root)
	if err != nil {
		return []byte(`{"redacted":true,"reason":"revision marshal failed"}`)
	}
	return out
}

func redactFileMap(v any) {
	files, ok := v.(map[string]any)
	if !ok {
		return
	}
	for name, raw := range files {
		text, _ := raw.(string)
		if strings.HasPrefix(text, "redacted sha256=") {
			continue
		}
		sum := sha256.Sum256([]byte(text))
		files[name] = "redacted sha256=" + hex.EncodeToString(sum[:])
	}
}

// redactStoredRevisions чистит ревизии, сохранённые старыми версиями панели.
// Вызывается при старте; ошибки не блокируют запуск, но пишутся в журнал.
func (p *Panel) redactStoredRevisions(ctx context.Context) error {
	rows, err := p.st.DB().QueryContext(ctx, `SELECT id, document FROM revision`)
	if err != nil {
		return err
	}
	type row struct {
		id  int64
		doc string
	}
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.doc); err != nil {
			rows.Close()
			return err
		}
		list = append(list, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	changed := 0
	for _, r := range list {
		redacted := string(redactRevisionDoc([]byte(r.doc)))
		if redacted == r.doc {
			continue
		}
		if _, err := p.st.DB().ExecContext(ctx,
			`UPDATE revision SET document = ? WHERE id = ?`, redacted, r.id); err != nil {
			return err
		}
		changed++
	}
	if changed > 0 {
		p.log.Info("ревизии очищены от секретов", "count", changed)
	}
	return nil
}
