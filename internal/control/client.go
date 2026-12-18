package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// Client communicates with the running PowerGamesDNS daemon over its Unix domain socket.
type Client struct {
	socketPath string
	httpClient *http.Client
}

// NewClient constructs a Unix socket control client.
func NewClient(socketPath string) *Client {
	if socketPath == "" {
		socketPath = DefaultSocketPath
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", socketPath)
		},
	}
	return &Client{
		socketPath: socketPath,
		httpClient: &http.Client{Transport: tr, Timeout: 5 * time.Second},
	}
}

func (c *Client) do(method, path string, in any, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, "http://unix"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set(HeaderVersion, ProtocolVersion)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var ep ErrorPayload
		if json.Unmarshal(rawResp, &ep) == nil && ep.Message != "" {
			return fmt.Errorf("%s (%s)", ep.Message, ep.Code)
		}
		return fmt.Errorf("control HTTP %d", resp.StatusCode)
	}
	if out != nil && len(rawResp) > 0 {
		return json.Unmarshal(rawResp, out)
	}
	return nil
}

func (c *Client) Status() (StatusResponse, error) {
	var out StatusResponse
	err := c.do(http.MethodGet, "/v1/status", nil, &out)
	return out, err
}

func (c *Client) ListClients() ([]ClientSummary, error) {
	var out []ClientSummary
	err := c.do(http.MethodGet, "/v1/clients", nil, &out)
	return out, err
}

func (c *Client) CreateClient(req CreateClientRequest) (ClientSummary, error) {
	var out ClientSummary
	err := c.do(http.MethodPost, "/v1/clients", req, &out)
	return out, err
}

func (c *Client) DeleteClient(id string) error {
	return c.do(http.MethodDelete, "/v1/clients/"+id, nil, nil)
}

func (c *Client) ListPolicies() ([]PolicyItem, error) {
	var out []PolicyItem
	err := c.do(http.MethodGet, "/v1/policies", nil, &out)
	return out, err
}

func (c *Client) TogglePolicy(key string, enabled bool) (PolicyItem, error) {
	var out PolicyItem
	err := c.do(http.MethodPost, "/v1/policies", TogglePolicyRequest{Key: key, Enabled: enabled}, &out)
	return out, err
}

func (c *Client) FlushCache() error {
	return c.do(http.MethodPost, "/v1/cache/flush", nil, nil)
}

func (c *Client) StartBenchmark() error {
	return c.do(http.MethodPost, "/v1/benchmark", nil, nil)
}

func (c *Client) GetSettings() (SettingsSummary, error) {
	var out SettingsSummary
	err := c.do(http.MethodGet, "/v1/settings", nil, &out)
	return out, err
}

func (c *Client) RotateAPIKey(curPwd, totp string) (string, error) {
	var out struct {
		APIKey string `json:"api_key"`
	}
	err := c.do(http.MethodPost, "/v1/api-key/rotate", TOTPAuthRequest{CurrentPassword: curPwd, TOTPCode: totp}, &out)
	return out.APIKey, err
}

func (c *Client) SetPanelPort(port int) error {
	return c.do(http.MethodPut, "/v1/settings/panel-port", PanelPortRequest{Port: port}, nil)
}

func (c *Client) ClearLockouts(ip string) error {
	return c.do(http.MethodPost, "/v1/lockouts/clear", UnlockRequest{IP: ip}, nil)
}

func (c *Client) ChangeAdmin(curPwd, newUser, newPwd, totp string) error {
	return c.do(http.MethodPut, "/v1/admin/change", ChangeAdminRequest{
		CurrentPassword: curPwd,
		NewUsername:     newUser,
		NewPassword:     newPwd,
		TOTPCode:        totp,
	}, nil)
}

func (c *Client) EmergencyResetAdmin(newPwd string) error {
	return c.do(http.MethodPost, "/v1/admin/reset", ResetAdminRequest{NewPassword: newPwd}, nil)
}
