package control

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

const maxControlBody = 64 * 1024

// Handler dispatches authenticated root-local control requests to DaemonOperations.
type Handler struct {
	ops DaemonOperations
}

// NewHandler creates an HTTP-over-Unix-socket handler.
func NewHandler(ops DaemonOperations) *Handler {
	return &Handler{ops: ops}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(HeaderVersion) != ProtocolVersion {
		writeErr(w, http.StatusBadRequest, "bad_protocol", "missing or unsupported control version header")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxControlBody)

	p := r.URL.Path
	switch {
	case p == "/v1/status" && r.Method == http.MethodGet:
		res, err := h.ops.Status()
		respondOrErr(w, http.StatusOK, res, err)

	case p == "/v1/clients" && r.Method == http.MethodGet:
		res, err := h.ops.ListClients()
		respondOrErr(w, http.StatusOK, res, err)

	case p == "/v1/clients" && r.Method == http.MethodPost:
		var req CreateClientRequest
		if err := decodeJSONStrict(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_json", err.Error())
			return
		}
		res, err := h.ops.CreateClient(req)
		respondOrErr(w, http.StatusCreated, res, err)

	case strings.HasPrefix(p, "/v1/clients/") && r.Method == http.MethodDelete:
		id := strings.TrimPrefix(p, "/v1/clients/")
		if err := h.ops.DeleteClient(id); err != nil {
			writeErr(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})

	case p == "/v1/policies" && r.Method == http.MethodGet:
		res, err := h.ops.ListPolicies()
		respondOrErr(w, http.StatusOK, res, err)

	case p == "/v1/policies" && r.Method == http.MethodPost:
		var req TogglePolicyRequest
		if err := decodeJSONStrict(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_json", err.Error())
			return
		}
		res, err := h.ops.TogglePolicy(req)
		respondOrErr(w, http.StatusOK, res, err)

	case p == "/v1/cache/flush" && r.Method == http.MethodPost:
		err := h.ops.FlushCache()
		respondOrErr(w, http.StatusOK, map[string]string{"status": "flushed"}, err)

	case p == "/v1/benchmark" && r.Method == http.MethodPost:
		started, err := h.ops.StartBenchmark()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "benchmark_err", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"started": started})

	case p == "/v1/settings" && r.Method == http.MethodGet:
		res, err := h.ops.GetSettings()
		respondOrErr(w, http.StatusOK, res, err)

	case p == "/v1/api-key/rotate" && r.Method == http.MethodPost:
		var req TOTPAuthRequest
		if err := decodeJSONStrict(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_json", err.Error())
			return
		}
		key, err := h.ops.RotateAPIKey(req)
		if err != nil {
			code, status := mapAuthErr(err)
			writeErr(w, status, code, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"api_key": key})

	case p == "/v1/settings/panel-port" && r.Method == http.MethodPut:
		var req PanelPortRequest
		if err := decodeJSONStrict(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_json", err.Error())
			return
		}
		if err := h.ops.SetPanelPort(req.Port); err != nil {
			writeErr(w, http.StatusBadRequest, "port_err", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]int{"web_port": req.Port})

	case p == "/v1/lockouts/clear" && r.Method == http.MethodPost:
		var req UnlockRequest
		if err := decodeJSONStrict(r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, "bad_json", err.Error())
			return
		}
		err := h.ops.ClearLockouts(req.IP)
		respondOrErr(w, http.StatusOK, map[string]string{"status": "cleared"}, err)

	case p == "/v1/admin/change" && r.Method == http.MethodPut:
		var req ChangeAdminRequest
		if err := decodeJSONStrict(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_json", err.Error())
			return
		}
		if err := h.ops.ChangeAdmin(req); err != nil {
			code, status := mapAuthErr(err)
			writeErr(w, status, code, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})

	case p == "/v1/admin/reset" && r.Method == http.MethodPost:
		var req ResetAdminRequest
		if err := decodeJSONStrict(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_json", err.Error())
			return
		}
		if err := h.ops.EmergencyResetAdmin(req); err != nil {
			writeErr(w, http.StatusBadRequest, "reset_err", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "reset"})

	default:
		writeErr(w, http.StatusNotFound, "not_found", "unknown control endpoint")
	}
}

func mapAuthErr(err error) (string, int) {
	msg := err.Error()
	if strings.Contains(msg, "totp") || strings.Contains(msg, "two-factor") {
		return "totp_required", http.StatusUnauthorized
	}
	if strings.Contains(msg, "password") {
		return "unauthorized", http.StatusUnauthorized
	}
	return "bad_request", http.StatusBadRequest
}

func decodeJSONStrict(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func respondOrErr(w http.ResponseWriter, status int, payload any, err error) {
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	writeJSON(w, status, payload)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, ErrorPayload{Status: status, Code: code, Message: msg})
}
