package panel

import (
	"net"
	"net/http"
	"strings"
	"time"

	"vpnpanel/internal/config"
	"vpnpanel/internal/version"
)

func (p *Panel) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"version":        version.Version,
		"uptime_seconds": int64(time.Since(p.started).Seconds()),
	})
}

func (p *Panel) handleSystem(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, p.info(r.Context()))
}

func (p *Panel) handleAudit(w http.ResponseWriter, r *http.Request) {
	limit := queryInt(r, "limit", 100)
	offset := queryInt(r, "offset", 0)
	list, err := p.st.ListAudit(r.Context(), limit, offset)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось прочитать журнал")
		return
	}
	total, _ := p.st.CountAudit(r.Context())
	out := make([]map[string]any, 0, len(list))
	for _, e := range list {
		out = append(out, map[string]any{
			"id":         e.ID,
			"at":         time.Unix(e.At, 0).UTC().Format(time.RFC3339),
			"actor":      e.Actor,
			"action":     e.Action,
			"target":     e.Target,
			"result":     e.Result,
			"details":    e.Details,
			"ip":         e.IP,
			"user_agent": e.UserAgent,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "total": total})
}

func (p *Panel) handleEvents(w http.ResponseWriter, r *http.Request) {
	limit := queryInt(r, "limit", 50)
	list, err := p.st.ListEvents(r.Context(), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось прочитать события")
		return
	}
	out := make([]map[string]any, 0, len(list))
	for _, e := range list {
		out = append(out, map[string]any{
			"id":       e.ID,
			"at":       time.Unix(e.At, 0).UTC().Format(time.RFC3339),
			"type":     e.Type,
			"severity": e.Severity,
			"message":  e.Message,
			"details":  e.Details,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

// accessInfo описывает, как панель доступна сейчас и какие режимы допустимы.
func (p *Panel) accessInfo() map[string]any {
	addr := p.DisplayAddress()
	host, _, _ := net.SplitHostPort(addr)
	kind := "local"
	if ip := net.ParseIP(host); ip != nil {
		switch {
		case ip.IsLoopback():
			kind = "local"
		case ip.IsPrivate() || ip.IsLinkLocalUnicast():
			kind = "lan"
		default:
			kind = "public"
		}
	} else if host != "" && host != "localhost" {
		kind = "named"
	}
	return map[string]any{
		"listen":         addr,
		"kind":           kind,
		"tls":            p.tlsEnabled(),
		"public_warning": p.publicListenWarning(),
		"mode":           string(p.cfg.Mode),
		"published":      p.cfg.Published != "",
		"rebind_allowed": p.cfg.Published == "",
		"ssh_hint":       "ssh -L " + portOf(addr) + ":" + addr + " <user>@<сервер>",
	}
}

// portOf возвращает порт из адреса вида host:port.
func portOf(addr string) string {
	if _, port, err := net.SplitHostPort(addr); err == nil {
		return port
	}
	return "8443"
}

func (p *Panel) handleAccessGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, p.accessInfo())
}

type accessRequest struct {
	Listen        string `json:"listen"`
	TLS           string `json:"tls"`
	ConfirmPublic bool   `json:"confirm_public"`
}

func (p *Panel) handleAccessPut(w http.ResponseWriter, r *http.Request) {
	if p.cfg.Published != "" {
		writeErr(w, http.StatusConflict, "managed_by_installer",
			"адрес задан при установке (Docker публикует порт). Измените его: sudo ./deploy/install.sh --listen <адрес:порт>")
		return
	}
	var req accessRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	if _, _, err := net.SplitHostPort(req.Listen); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_listen", "адрес должен быть в виде адрес:порт")
		return
	}
	tlsMode := config.TLSMode(strings.ToLower(req.TLS))
	if tlsMode != config.TLSOff && tlsMode != config.TLSAuto {
		writeErr(w, http.StatusBadRequest, "bad_tls", "допустимо: off, auto")
		return
	}

	host, _, _ := net.SplitHostPort(req.Listen)
	public := host == "" || host == "0.0.0.0" || host == "::"
	if ip := net.ParseIP(host); ip != nil {
		public = public || !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast())
	}
	if public && !req.ConfirmPublic {
		writeErr(w, http.StatusConflict, "public_confirm_required",
			"адрес публичный: это откроет панель в интернет. Подтвердите выбор и включите HTTPS")
		return
	}
	if public && tlsMode != config.TLSAuto {
		writeErr(w, http.StatusConflict, "tls_required",
			"для публичного адреса нужен HTTPS (TLS = auto)")
		return
	}
	oldListen, oldTLS := p.effectiveAccess(r.Context())
	if err := p.st.SetSetting(r.Context(), "access.listen", req.Listen); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось сохранить настройку")
		return
	}
	if err := p.st.SetSetting(r.Context(), "access.tls", string(tlsMode)); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось сохранить настройку")
		return
	}

	// Сначала занимаем новый адрес. Если это не удалось, настройку откатываем:
	// иначе после рестарта панель попытается слушать недоступный адрес.
	if err := p.Rebind(r.Context(), req.Listen, tlsMode); err != nil {
		_ = p.st.SetSetting(r.Context(), "access.listen", oldListen)
		_ = p.st.SetSetting(r.Context(), "access.tls", string(oldTLS))
		p.log.Error("не удалось сменить адрес панели", "error", err)
		writeErr(w, http.StatusConflict, "rebind_failed", "не удалось занять адрес: "+err.Error())
		return
	}

	p.audit(r, "access.change", req.Listen, "ok", "tls="+string(tlsMode))
	_ = p.st.AddEvent(r.Context(), "access.change", "warning",
		"Изменён адрес панели", req.Listen+", tls="+string(tlsMode))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"listen": req.Listen,
		"tls":    string(tlsMode),
	})
}
