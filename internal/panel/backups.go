package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"vpnpanel/internal/backup"
	"vpnpanel/internal/protocol"
	"vpnpanel/internal/store"
	"vpnpanel/internal/version"
)

const backupsDir = "backups"

// backupMeta — сведения о файле копии.
type backupMeta struct {
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	CreatedAt string `json:"created_at"`
	SHA256    string `json:"sha256"`
}

// createBackupFile создаёт архив и возвращает метаданные.
func (p *Panel) createBackupFile(ctx context.Context, password string) (*backupMeta, error) {
	if len(password) < 8 {
		return nil, fmt.Errorf("пароль копии — не короче 8 символов")
	}
	dir := filepath.Join(p.cfg.DataDir, backupsDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	name := "vpnpanel-" + time.Now().UTC().Format("20060102-150405") + ".vpb"
	path := filepath.Join(dir, name)

	nodes, _ := p.st.Nodes(ctx)
	clients, _ := p.st.Clients(ctx)
	schema, _ := p.st.MigrateVersion(ctx)
	manifest := backup.Manifest{
		SchemaVersion: schema,
		PanelVersion:  version.Version,
		NodeCount:     len(nodes),
		ClientCount:   len(clients),
		Hostname:      p.Listener(),
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	err = backup.Create(p.cfg.DataDir, filepath.Join(p.cfg.DataDir, "vpnpanel.db"), manifest, password, f)
	closeErr := f.Close()
	if err != nil {
		os.Remove(path)
		return nil, err
	}
	if closeErr != nil {
		os.Remove(path)
		return nil, closeErr
	}

	sum, err := backup.Checksum(path)
	if err != nil {
		return nil, err
	}
	// Проверка целостности: читаем архив обратно.
	if _, err := backup.Extract(path, password); err != nil {
		os.Remove(path)
		return nil, fmt.Errorf("проверка копии не удалась: %w", err)
	}
	info, _ := os.Stat(path)
	meta := &backupMeta{
		Name:      name,
		Size:      info.Size(),
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		SHA256:    sum,
	}
	if err := p.st.SaveBackup(ctx, name, meta.Size, sum, "ok", ""); err != nil {
		p.log.Debug("не удалось записать копию в журнал", "error", err)
	}
	_ = p.st.AddEvent(ctx, "backup.created", "info", "Создана резервная копия", name)
	return meta, nil
}

// handleBackupCreate создаёт копию по запросу администратора.
func (p *Panel) handleBackupCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	meta, err := p.createBackupFile(r.Context(), req.Password)
	if err != nil {
		_ = p.st.AddEvent(r.Context(), "backup.failed", "error", "Резервная копия не создана", err.Error())
		writeErr(w, http.StatusBadRequest, "backup_failed", err.Error())
		return
	}
	p.audit(r, "backup.create", meta.Name, "ok", meta.SHA256[:12])
	writeJSON(w, http.StatusCreated, meta)
}

// handleBackupList перечисляет копии на диске.
func (p *Panel) handleBackupList(w http.ResponseWriter, r *http.Request) {
	dir := filepath.Join(p.cfg.DataDir, backupsDir)
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось прочитать каталог копий")
		return
	}
	list := make([]backupMeta, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".vpb") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		sum, _ := backup.Checksum(filepath.Join(dir, e.Name()))
		list = append(list, backupMeta{
			Name:      e.Name(),
			Size:      info.Size(),
			CreatedAt: info.ModTime().UTC().Format(time.RFC3339),
			SHA256:    sum,
		})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt > list[j].CreatedAt })

	settings, _ := p.backupSettings(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"backups":  list,
		"schedule": settings,
	})
}

// handleBackupDownload отдаёт файл копии.
func (p *Panel) handleBackupDownload(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.PathValue("name"))
	if !strings.HasSuffix(name, ".vpb") {
		writeErr(w, http.StatusBadRequest, "bad_name", "некорректное имя файла")
		return
	}
	path := filepath.Join(p.cfg.DataDir, backupsDir, name)
	if _, err := os.Stat(path); err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "копия не найдена")
		return
	}
	p.audit(r, "backup.download", name, "ok", "")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	http.ServeFile(w, r, path)
}

// backupSettings читает расписание из настроек.
func (p *Panel) backupSettings(ctx context.Context) (map[string]any, error) {
	enabled := false
	hours := 24
	keep := 14
	if v, ok, _ := p.st.Setting(ctx, "backup.enabled"); ok {
		enabled = v == "true"
	}
	if v, ok, _ := p.st.Setting(ctx, "backup.interval_hours"); ok {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			hours = n
		}
	}
	if v, ok, _ := p.st.Setting(ctx, "backup.keep"); ok {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			keep = n
		}
	}
	return map[string]any{"enabled": enabled, "interval_hours": hours, "keep": keep}, nil
}

// handleBackupSchedule сохраняет расписание.
func (p *Panel) handleBackupSchedule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled       bool   `json:"enabled"`
		IntervalHours int    `json:"interval_hours"`
		Keep          int    `json:"keep"`
		Password      string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	if req.Password != "" {
		if len(req.Password) < 8 {
			writeErr(w, http.StatusBadRequest, "weak_password", "пароль копии — не короче 8 символов")
			return
		}
		sealed, err := p.secrets.Seal([]byte(req.Password))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "internal", "не удалось сохранить пароль")
			return
		}
		if err := p.st.SetSetting(r.Context(), "backup.password", string(sealed)); err != nil {
			writeErr(w, http.StatusInternalServerError, "internal", "не удалось сохранить пароль")
			return
		}
	}
	if req.Enabled {
		if stored, ok, _ := p.st.Setting(r.Context(), "backup.password"); !ok || stored == "" {
			writeErr(w, http.StatusBadRequest, "no_password",
				"для автобэкапа задайте пароль архива (он хранится зашифрованным)")
			return
		}
	}
	if req.IntervalHours < 1 || req.IntervalHours > 720 {
		req.IntervalHours = 24
	}
	if req.Keep < 1 || req.Keep > 500 {
		req.Keep = 14
	}
	_ = p.st.SetSetting(r.Context(), "backup.enabled", strconv.FormatBool(req.Enabled))
	_ = p.st.SetSetting(r.Context(), "backup.interval_hours", strconv.Itoa(req.IntervalHours))
	_ = p.st.SetSetting(r.Context(), "backup.keep", strconv.Itoa(req.Keep))
	p.audit(r, "backup.schedule", "", "ok", fmt.Sprintf("%v %dч %d", req.Enabled, req.IntervalHours, req.Keep))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// backupLoop создаёт копии по расписанию.
//
// Пароль для автокопий хранится в настройках в зашифрованном виде; если его нет,
// автокопирование остаётся выключенным.
func (p *Panel) backupLoop(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			settings, _ := p.backupSettings(ctx)
			if ok, _ := settings["enabled"].(bool); !ok {
				continue
			}
			sealed, ok, _ := p.st.Setting(ctx, "backup.password")
			if !ok || sealed == "" {
				continue
			}
			raw, err := p.secrets.Open([]byte(sealed))
			if err != nil {
				continue
			}
			hours, _ := settings["interval_hours"].(int)
			last, _ := p.lastBackupTime(ctx)
			if time.Since(last) < time.Duration(hours)*time.Hour {
				continue
			}
			if _, err := p.createBackupFile(ctx, string(raw)); err != nil {
				p.log.Warn("автокопия не создана", "error", err)
				_ = p.st.AddEvent(ctx, "backup.failed", "error", "Автокопия не создана", err.Error())
				continue
			}
			p.pruneBackups(ctx, settings["keep"].(int))
		}
	}
}

func (p *Panel) lastBackupTime(ctx context.Context) (time.Time, error) {
	dir := filepath.Join(p.cfg.DataDir, backupsDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return time.Time{}, err
	}
	var last time.Time
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().After(last) {
			last = info.ModTime()
		}
	}
	return last, nil
}

func (p *Panel) pruneBackups(ctx context.Context, keep int) {
	dir := filepath.Join(p.cfg.DataDir, backupsDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var files []os.DirEntry
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".vpb") {
			files = append(files, e)
		}
	}
	if len(files) <= keep {
		return
	}
	sort.Slice(files, func(i, j int) bool {
		ai, _ := files[i].Info()
		aj, _ := files[j].Info()
		return ai.ModTime().Before(aj.ModTime())
	})
	for _, f := range files[:len(files)-keep] {
		if err := os.Remove(filepath.Join(dir, f.Name())); err == nil {
			p.log.Info("удалена старая копия", "name", f.Name())
		}
	}
}

// handleBackupImport принимает архив и применяет его при следующем старте.
func (p *Panel) handleBackupImport(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(256 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "не удалось прочитать файл")
		return
	}
	password := r.FormValue("password")
	if password == "" {
		writeErr(w, http.StatusBadRequest, "no_password", "нужен пароль копии")
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "no_file", "нужен файл копии")
		return
	}
	defer file.Close()

	archive, err := backup.ExtractFrom(io.LimitReader(file, 512<<20), password)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_archive", err.Error())
		return
	}
	current, _ := p.st.MigrateVersion(r.Context())
	if archive.Manifest.SchemaVersion > current {
		writeErr(w, http.StatusBadRequest, "schema_newer",
			fmt.Sprintf("копия из более новой версии (схема %d > %d): обновите панель",
				archive.Manifest.SchemaVersion, current))
		return
	}

	// Распаковываем в отдельный каталог; применяем при следующем старте.
	stage := filepath.Join(p.cfg.DataDir, "import-stage")
	_ = os.RemoveAll(stage)
	if err := os.MkdirAll(stage, 0o700); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось подготовить каталог")
		return
	}
	for name, data := range archive.Files {
		if strings.Contains(name, "..") {
			continue
		}
		path := filepath.Join(stage, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			writeErr(w, http.StatusInternalServerError, "internal", "не удалось распаковать архив")
			return
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			writeErr(w, http.StatusInternalServerError, "internal", "не удалось записать файлы")
			return
		}
	}
	marker := map[string]string{"staged": stage, "at": time.Now().UTC().Format(time.RFC3339)}
	raw, _ := json.Marshal(marker)
	if err := os.WriteFile(filepath.Join(p.cfg.DataDir, "import.pending.json"), raw, 0o600); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось пометить импорт")
		return
	}
	p.audit(r, "backup.import", archive.Manifest.CreatedAt, "ok",
		fmt.Sprintf("схема=%d панель=%s", archive.Manifest.SchemaVersion, archive.Manifest.PanelVersion))
	_ = p.st.AddEvent(r.Context(), "backup.import", "warning", "Импорт резервной копии",
		"схема "+strconv.Itoa(archive.Manifest.SchemaVersion))

	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok":      true,
		"restart": true,
		"note":    "копия распакована; панель применит её при перезапуске",
	})

	// Перезапускаем процесс: контейнер поднимется по restart-политике.
	go func() {
		time.Sleep(800 * time.Millisecond)
		p.log.Warn("перезапуск после импорта резервной копии")
		os.Exit(0)
	}()
}

// ApplyPendingImport применяет распакованную копию при старте.
func ApplyPendingImport(dataDir string, log any) error {
	markerPath := filepath.Join(dataDir, "import.pending.json")
	raw, err := os.ReadFile(markerPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var marker struct {
		Staged string `json:"staged"`
	}
	if err := json.Unmarshal(raw, &marker); err != nil {
		return err
	}
	stage := marker.Staged
	if stage == "" {
		stage = filepath.Join(dataDir, "import-stage")
	}
	// Файлы копии переносим поверх текущих; база заменяется целиком.
	files := []string{"db.sqlite", "master.key", filepath.Join("ca", "ca.key.enc"), filepath.Join("ca", "ca.crt")}
	for _, rel := range files {
		src := filepath.Join(stage, rel)
		data, err := os.ReadFile(src)
		if err != nil {
			continue
		}
		dst := filepath.Join(dataDir, filepath.FromSlash(rel))
		if rel == "db.sqlite" {
			dst = filepath.Join(dataDir, "vpnpanel.db")
			_ = os.Remove(dst + "-wal")
			_ = os.Remove(dst + "-shm")
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			return err
		}
	}
	_ = os.RemoveAll(stage)
	_ = os.Remove(markerPath)
	return nil
}

// handleTransfer отправляет агентам новые адреса панели (ТЗ §13).
func (p *Panel) handleTransfer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URLs []string `json:"urls"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	clean := make([]string, 0, len(req.URLs))
	for _, u := range req.URLs {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		if !strings.HasPrefix(u, "https://") {
			writeErr(w, http.StatusBadRequest, "bad_url", "адрес панели должен начинаться с https://")
			return
		}
		clean = append(clean, strings.TrimSuffix(u, "/"))
	}
	if len(clean) == 0 {
		writeErr(w, http.StatusBadRequest, "no_urls", "нужен хотя бы один адрес")
		return
	}

	nodes, err := p.st.Nodes(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось прочитать узлы")
		return
	}
	updated, failed := 0, 0
	for _, node := range nodes {
		if !p.hub.online(node.ID) {
			continue
		}
		_, err := p.hub.call(r.Context(), node.ID, protocol.CmdPanelEndpoints,
			map[string]any{"urls": clean}, 15*time.Second)
		if err != nil {
			failed++
			p.log.Warn("агент не принял новые адреса", "node", node.Name, "error", err)
			continue
		}
		updated++
	}
	_ = p.st.SetSetting(r.Context(), "panel.endpoints", strings.Join(clean, ","))
	p.audit(r, "panel.transfer", strings.Join(clean, ","), "ok",
		fmt.Sprintf("обновлено=%d ошибок=%d", updated, failed))
	_ = p.st.AddEvent(r.Context(), "panel.transfer", "warning", "Подготовка переноса панели",
		fmt.Sprintf("адреса: %s", strings.Join(clean, ", ")))
	writeJSON(w, http.StatusOK, map[string]any{"updated": updated, "failed": failed})
}

var _ = store.NodeOnline
