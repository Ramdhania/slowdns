package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func (s *Server) newAPIServer() *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", s.withAPIAuth(s.handleAPIStatus))
	mux.HandleFunc("/api/status/reset", s.withAPIAuth(s.handleAPIStatusReset))
	mux.HandleFunc("/api/tuning", s.withAPIAuth(s.handleAPITuning))
	mux.HandleFunc("/api/system/vps", s.withAPIAuth(s.handleAPISystemVPS))
	mux.HandleFunc("/api/system/kernel", s.withAPIAuth(s.handleAPISystemKernel))
	mux.HandleFunc("/api/system/1ft", s.withAPIAuth(s.handleAPISystem1FT))
	mux.HandleFunc("/api/system/resources", s.withAPIAuth(s.handleAPISystemResources))
	mux.HandleFunc("/api/system/restart", s.withAPIAuth(s.handleAPISystemRestart))
	mux.HandleFunc("/api/system/reboot", s.withAPIAuth(s.handleAPISystemReboot))
	mux.HandleFunc("/api/backup", s.withAPIAuth(s.handleAPIBackup))
	mux.HandleFunc("/api/restore", s.withAPIAuth(s.handleAPIRestore))
	mux.HandleFunc("/api/bulk/limit", s.withAPIAuth(s.handleAPIBulkLimit))
	mux.HandleFunc("/api/bulk/toggle", s.withAPIAuth(s.handleAPIBulkToggle))
	mux.HandleFunc("/api/accounts", s.withAPIAuth(s.handleAPIAccounts))
	mux.HandleFunc("/api/accounts/", s.withAPIAuth(s.handleAPIAccountItem))

	return &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
}

func (s *Server) withAPIAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if len(s.apiAllowedNets) > 0 && !isAPIRequestAllowed(r.RemoteAddr, s.apiAllowedNets) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden: source ip not allowed"})
			return
		}
		if s.cfg.APIToken != "" {
			token := r.Header.Get("X-API-Token")
			if token == "" {
				if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
					token = strings.TrimPrefix(auth, "Bearer ")
				}
			}
			if subtle.ConstantTimeCompare([]byte(token), []byte(s.cfg.APIToken)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func (s *Server) handleAPIStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	totalAcc, activeAcc, onlineSess := s.accounts.Stats()
	writeJSON(w, http.StatusOK, map[string]any{
		"domain":         s.cfg.Domain,
		"dxDomain":       s.DXDomain(),
		"nameserver":     s.cfg.Nameserver,
		"publicKey":      s.PublicKeyHex(),
		"hcDomain":       s.HCDomain(),
		"hcPublicKey":    s.HCPublicKeyHex(),
		"ftDomain":       s.FTDomain(),
		"ftPublicKey":    s.FTPublicKeyHex(),
		"listen":         s.Addr(),
		"altListen":      s.AltAddr(),
		"maxSessions":    s.cfg.MaxSessions,
		"totalAccounts":  totalAcc,
		"activeAccounts": activeAcc,
		"onlineSessions": onlineSess,
		"allPaused":      s.accounts.IsAllPaused(),
		"tuning":         s.CurrentTuning(),
		"diagnostics":    s.Diagnostics(),
		"apiTls":         s.apiTLSCfg != nil,
		"apiCertSha256":  s.apiCertSHA256,
		"statsPersisted": s.StatsPersisted(),
		"statsResetAt":   s.StatsResetAt(),
		"stats":          s.Snapshot(),
	})
}


func (s *Server) handleAPIStatusReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if err := s.ResetStats(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "reset",
		"statsResetAt": s.StatsResetAt(),
		"stats":        s.Snapshot(),
	})
}

func (s *Server) handleAPITuning(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"tuning":          s.CurrentTuning(),
			"hcEnabled":       s.hcRelay != nil,
			"ftEnabled":       s.ftRelay != nil,
			"ftTuning":        s.CurrentOneFTTuning(),
			"liveKCPSessions": s.LiveKCPSessionCount(),
			"kernel":          s.CurrentKernelStatus(),
		})
	case http.MethodPost:
		if s.tuning == nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "tuning manager unavailable"})
			return
		}
		var patch TuningPatch
		if err := decodeJSONBody(w, r, &patch); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
			return
		}
		updated, hcReloadTriggered, err := s.tuning.Update(patch)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		liveApplied := s.ApplyLiveTuning(updated)
		writeJSON(w, http.StatusOK, map[string]any{
			"status":            "updated",
			"tuning":            updated,
			"liveKCPSessions":   liveApplied,
			"hcReloadTriggered": hcReloadTriggered,
			"hcEnabled":         s.hcRelay != nil,
		})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleAPISystemKernel(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"kernel": s.CurrentKernelStatus(),
		})
	case http.MethodPost:
		if s.tuning == nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "tuning manager unavailable"})
			return
		}
		var req struct {
			Profile string `json:"profile"`
		}
		if err := decodeJSONBody(w, r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
			return
		}
		norm, err := NormalizeKernelProfile(req.Profile)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		st, err := s.tuning.RequestKernelProfile(norm)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "updated",
			"profile": norm,
			"kernel":  st,
		})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleAPISystem1FT(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"ftEnabled":   s.ftRelay != nil,
			"ftDomain":    s.FTDomain(),
			"ftPublicKey": s.FTPublicKeyHex(),
			"tuning":      s.CurrentOneFTTuning(),
		})
	case http.MethodPost:
		if s.ftTuning == nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "1ft tuning manager unavailable"})
			return
		}
		var patch OneFTTuningPatch
		if err := decodeJSONBody(w, r, &patch); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
			return
		}
		updated, reloadTriggered, err := s.ftTuning.Update(patch)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":          "updated",
			"tuning":          updated,
			"reloadTriggered": reloadTriggered,
			"ftEnabled":       s.ftRelay != nil,
		})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleAPISystemResources(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"resources": s.CurrentResourceStatus(),
		})
	case http.MethodPost:
		if s.resources == nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "resource manager unavailable"})
			return
		}
		var patch ResourcePatch
		if err := decodeJSONBody(w, r, &patch); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
			return
		}
		updated, err := s.resources.Update(s.CurrentResourceStatus(), patch)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":         "updated",
			"resources":      updated,
			"applyTriggered": true,
		})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleAPISystemVPS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	stats := CollectVPSStats(r.Context())
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleAPISystemRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if s.accounts != nil {
		_ = s.accounts.Save()
	}
	_ = s.SaveStats(false)
	if _, err := s.tuning.RequestServiceRestart(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "restart_scheduled",
	})
}

func (s *Server) handleAPISystemReboot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if _, err := s.tuning.RequestVPSReboot(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "reboot_scheduled",
	})
}

func (s *Server) handleAPIBulkLimit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		MaxIP   *int     `json:"maxIP"`
		QuotaGB *float64 `json:"quotaGB"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	updated, err := s.accounts.UpdateAllLimits(req.MaxIP, req.QuotaGB)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "updated", "updated": updated})
}


func (s *Server) handleAPIBulkToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	updated, kicked, err := s.accounts.SetAllEnabled(req.Enabled)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	status := "paused"
	if req.Enabled {
		status = "resumed"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    status,
		"enabled":   req.Enabled,
		"updated":   updated,
		"kicked":    kicked,
		"allPaused": s.accounts.IsAllPaused(),
	})
}

func (s *Server) handleAPIAccounts(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"domain":      s.cfg.Domain,
			"dxDomain":    s.DXDomain(),
			"nameserver":  s.cfg.Nameserver,
			"publicKey":   s.PublicKeyHex(),
			"hcDomain":    s.HCDomain(),
			"hcPublicKey": s.HCPublicKeyHex(),
			"ftDomain":    s.FTDomain(),
			"ftPublicKey": s.FTPublicKeyHex(),
			"allPaused":   s.accounts.IsAllPaused(),
			"accounts":    s.accounts.ListAccounts(),
		})
	case http.MethodPost:
		var req struct {
			Name    string  `json:"name"`
			UUID    string  `json:"uuid"`
			Days    int     `json:"days"`
			MaxIP   int     `json:"maxIP"`
			QuotaGB float64 `json:"quotaGB"`
		}
		if err := decodeJSONBody(w, r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
			return
		}
		view, err := s.accounts.CreateAccount(req.Name, req.UUID, req.Days, req.MaxIP, req.QuotaGB)
		if err != nil {
			code := http.StatusBadRequest
			if errors.Is(err, ErrAccountExists) {
				code = http.StatusConflict
			}
			writeJSON(w, code, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"domain":      s.cfg.Domain,
			"dxDomain":    s.DXDomain(),
			"nameserver":  s.cfg.Nameserver,
			"publicKey":   s.PublicKeyHex(),
			"hcDomain":    s.HCDomain(),
			"hcPublicKey": s.HCPublicKeyHex(),
			"ftDomain":    s.FTDomain(),
			"ftPublicKey": s.FTPublicKeyHex(),
			"account":     view,
		})
	case http.MethodDelete:
		deleted, err := s.accounts.DeleteAllAccounts()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted_all", "deleted": deleted})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleAPIAccountItem(w http.ResponseWriter, r *http.Request) {
	trimmed := strings.TrimPrefix(r.URL.Path, "/api/accounts/")
	if trimmed == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing account identifier"})
		return
	}

	parts := strings.Split(trimmed, "/")
	id, err := url.PathUnescape(parts[0])
	if err != nil || id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid account identifier"})
		return
	}

	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			view, err := s.accounts.GetAccount(id)
			if err != nil {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"domain":      s.cfg.Domain,
				"dxDomain":    s.DXDomain(),
				"nameserver":  s.cfg.Nameserver,
				"publicKey":   s.PublicKeyHex(),
				"hcDomain":    s.HCDomain(),
				"hcPublicKey": s.HCPublicKeyHex(),
				"ftDomain":    s.FTDomain(),
				"ftPublicKey": s.FTPublicKeyHex(),
				"account":     view,
			})
		case http.MethodDelete:
			if err := s.accounts.DeleteAccount(id); err != nil {
				code := http.StatusInternalServerError
				if errors.Is(err, ErrAccountNotFound) {
					code = http.StatusNotFound
				}
				writeJSON(w, code, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}
		return
	}

	if len(parts) != 2 || r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "invalid endpoint or method"})
		return
	}

	action := parts[1]
	switch action {
	case "renew":
		var req struct {
			Days int `json:"days"`
		}
		if err := decodeJSONBody(w, r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
			return
		}
		view, err := s.accounts.RenewAccount(id, req.Days)
		if err != nil {
			writeAccountErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"account": view})

	case "limit":
		var req struct {
			MaxIP   *int     `json:"maxIP"`
			QuotaGB *float64 `json:"quotaGB"`
		}
		if err := decodeJSONBody(w, r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
			return
		}
		view, err := s.accounts.UpdateLimits(id, req.MaxIP, req.QuotaGB)
		if err != nil {
			writeAccountErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"account": view})

	case "add-quota":
		var req struct {
			AddGB float64 `json:"addGB"`
		}
		if err := decodeJSONBody(w, r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
			return
		}
		view, err := s.accounts.AddQuotaGB(id, req.AddGB)
		if err != nil {
			writeAccountErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"account": view})

	case "reset":
		view, err := s.accounts.ResetQuota(id)
		if err != nil {
			writeAccountErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"account": view})

	case "toggle":
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := decodeJSONBody(w, r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
			return
		}
		view, err := s.accounts.SetEnabled(id, req.Enabled)
		if err != nil {
			writeAccountErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"account": view})

	case "kick":
		kicked, err := s.accounts.KickByIdentifier(id)
		if err != nil {
			writeAccountErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "kicked", "sessionsClosed": kicked})

	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown action"})
	}
}

func writeAccountErr(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrAccountNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
}

func (s *Server) handleAPIBackup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"domain":     s.cfg.Domain,
		"nameserver": s.cfg.Nameserver,
		"publicKey":  s.PublicKeyHex(),
		"exportedAt": time.Now().UTC(),
		"accounts":   s.accounts.ExportRecords(),
	})
}

func (s *Server) handleAPIRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
	var req struct {
		Accounts []AccountRecord `json:"accounts"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	if req.Accounts == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing accounts array"})
		return
	}
	restored, err := s.accounts.RestoreRecords(req.Accounts)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "restored",
		"restored": restored,
	})
}
