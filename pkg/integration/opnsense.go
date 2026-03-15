package integration

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/alexliesenfeld/health"
)

const (
	ARecord = "A"

	savedResponse   = "saved"
	deletedResponse = "deleted"
)

type OpnsenseClient struct {
	baseURL    string
	httpClient *http.Client
}

func NewOpnsenseClient(baseURL string, apiKey string, apiSecret string, insecure bool) (*OpnsenseClient, error) {
	if baseURL == "" {
		return nil, errors.New("baseURL must not be empty")
	}
	//nolint:gosec
	httpClient := NewHTTPClientWithTLS("opnsense", &tls.Config{InsecureSkipVerify: insecure},
		func(req *http.Request, next http.RoundTripper) (*http.Response, error) {
			req.SetBasicAuth(apiKey, apiSecret)
			return next.RoundTrip(req)
		},
	)
	return &OpnsenseClient{
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: httpClient,
	}, nil
}

func (c *OpnsenseClient) HealthCheck() health.Check {
	return health.Check{
		Name: "opnsense",
		Check: func(ctx context.Context) error {
			healthURL := c.baseURL + "/api/core/system/status"
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, http.NoBody)
			if err != nil {
				return fmt.Errorf("failed to create health check request: %w", err)
			}
			resp, err := c.httpClient.Do(req) //nolint:gosec
			if err != nil {
				return fmt.Errorf("failed to perform health check: %w", err)
			}
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, resp.Body) //nolint:errcheck
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("health check returned status %d", resp.StatusCode)
			}
			return nil
		},
	}
}

type searchRequest struct {
	Current  int               `json:"current"`
	RowCount int               `json:"rowCount"`
	Sort     map[string]string `json:"sort,omitempty"`
}

type SearchHostOverrideResponse struct {
	Rows     []HostOverrideRow `json:"rows"`
	RowCount int               `json:"rowCount"`
	Total    int               `json:"total"`
	Current  int               `json:"current"`
}

type HostOverrideRow struct {
	UUID string `json:"uuid"`
	HostOverrideFields
}

type HostOverrideFields struct {
	Enabled     string `json:"enabled"`
	Hostname    string `json:"hostname"`
	Domain      string `json:"domain"`
	RR          string `json:"rr"`
	MXPrio      string `json:"mxprio"`
	MX          string `json:"mx"`
	Server      string `json:"server"`
	TXTData     string `json:"txtdata"`
	TTL         string `json:"ttl"`
	Description string `json:"description"`
}

type hostOverrideRequest struct {
	Host HostOverrideFields `json:"host"`
}

// AddResponse is returned by add endpoints for host overrides.
type AddResponse struct {
	Result string `json:"result"`
	UUID   string `json:"uuid"`
}

type MutationResponse struct {
	Result string `json:"result"`
}

func (c *OpnsenseClient) SearchHostOverrides(ctx context.Context) ([]HostOverrideRow, error) {
	reqBody := searchRequest{
		Current:  1,
		RowCount: -1,
		Sort:     map[string]string{"domain": "asc", "hostname": "asc"},
	}
	var resp SearchHostOverrideResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/unbound/settings/search_host_override/", reqBody, &resp); err != nil {
		return nil, fmt.Errorf("failed to search host overrides: %w", err)
	}
	return resp.Rows, nil
}

func (c *OpnsenseClient) AddHostOverride(ctx context.Context, fields HostOverrideFields) (string, error) {
	return c.doAdd(ctx, "/api/unbound/settings/add_host_override/", hostOverrideRequest{Host: fields}, "host override")
}

func (c *OpnsenseClient) SetHostOverride(ctx context.Context, uuid string, fields HostOverrideFields) error {
	return c.doSet(ctx, "/api/unbound/settings/set_host_override/", uuid, hostOverrideRequest{Host: fields}, "host override")
}

func (c *OpnsenseClient) DelHostOverride(ctx context.Context, uuid string) error {
	return c.doDel(ctx, "/api/unbound/settings/del_host_override/", uuid, "host override")
}

func (c *OpnsenseClient) Reconfigure(ctx context.Context) error {
	var resp json.RawMessage
	if err := c.doJSON(ctx, http.MethodPost, "/api/unbound/service/reconfigure", struct{}{}, &resp); err != nil {
		return fmt.Errorf("failed to reconfigure unbound service: %w", err)
	}
	slog.InfoContext(ctx, "reconfigured unbound service")
	return nil
}

func (c *OpnsenseClient) doAdd(ctx context.Context, path string, reqBody any, label string) (string, error) {
	var resp AddResponse
	if err := c.doJSON(ctx, http.MethodPost, path, reqBody, &resp); err != nil {
		return "", fmt.Errorf("failed to add %s: %w", label, err)
	}
	if resp.Result != savedResponse {
		return "", fmt.Errorf("unexpected result from add %s: %s", label, resp.Result)
	}
	slog.InfoContext(ctx, "added "+label, "resource", reqBody)
	return resp.UUID, nil
}

func (c *OpnsenseClient) doSet(ctx context.Context, basePath string, uuid string, reqBody any, label string) error {
	var resp MutationResponse
	if err := c.doJSON(ctx, http.MethodPost, basePath+uuid, reqBody, &resp); err != nil {
		return fmt.Errorf("failed to set %s %s: %w", label, uuid, err)
	}
	if resp.Result != savedResponse {
		return fmt.Errorf("unexpected result from set %s: %s", label, resp.Result)
	}
	slog.InfoContext(ctx, "set "+label, "resource", reqBody)
	return nil
}

func (c *OpnsenseClient) doDel(ctx context.Context, basePath string, uuid string, label string) error {
	var resp MutationResponse
	if err := c.doJSON(ctx, http.MethodPost, basePath+uuid, struct{}{}, &resp); err != nil {
		return fmt.Errorf("failed to delete %s %s: %w", label, uuid, err)
	}
	if resp.Result != deletedResponse {
		return fmt.Errorf("unexpected result from delete %s: %s", label, resp.Result)
	}
	slog.InfoContext(ctx, "deleted "+label, "uuid", uuid)
	return nil
}

func (c *OpnsenseClient) doJSON(ctx context.Context, method string, path string, reqBody any, respBody any) error {
	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("failed to marshal request body for %s: %w", path, err)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("failed to create request for %s: %w", path, err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req) //nolint:gosec
	if err != nil {
		return fmt.Errorf("failed to perform request to %s: %w", path, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read response body from %s: %w", path, err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("unexpected status code %d from %s: %s", resp.StatusCode, path, string(respBytes))
	}

	if err := json.Unmarshal(respBytes, respBody); err != nil {
		return fmt.Errorf("failed to unmarshal response body from %s: %w", path, err)
	}

	return nil
}
