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
	ARecord   = "A"
	TXTRecord = "TXT"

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

// SearchRequest is the common request body for paginated search endpoints.
type SearchRequest struct {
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
	UUID       string `json:"uuid"`
	AliasCount string `json:"aliascount"`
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

type HostOverrideRequest struct {
	Host HostOverrideFields `json:"host"`
}

// AddResponse is returned by add endpoints for both host overrides and aliases.
type AddResponse struct {
	Result string `json:"result"`
	UUID   string `json:"uuid"`
}

type MutationResponse struct {
	Result string `json:"result"`
}

type HostAliasFields struct {
	Enabled     string `json:"enabled"`
	Host        string `json:"host"`     // Parent host override UUID
	Hostname    string `json:"hostname"` // "*" for wildcard
	Domain      string `json:"domain"`   // "" for wildcard aliases
	Description string `json:"description"`
}

type HostAliasRow struct {
	UUID string `json:"uuid"`
	HostAliasFields
}

type HostAliasRequest struct {
	Alias HostAliasFields `json:"alias"`
}

type SearchHostAliasResponse struct {
	Rows     []HostAliasRow `json:"rows"`
	RowCount int            `json:"rowCount"`
	Total    int            `json:"total"`
	Current  int            `json:"current"`
}

func (c *OpnsenseClient) SearchHostOverrides(ctx context.Context) ([]HostOverrideRow, error) {
	reqBody := SearchRequest{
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

// Host override and host alias CRUD methods follow a uniform pattern:
// - Search: POST search endpoint with pagination -> response with Rows
// - Add: POST add endpoint with fields -> AddResponse with UUID
// - Set: POST set endpoint with UUID + fields -> MutationResponse
// - Del: POST del endpoint with UUID -> MutationResponse
// New resource types should follow this same pattern.

func (c *OpnsenseClient) AddHostOverride(ctx context.Context, fields HostOverrideFields) (string, error) {
	return doAdd(ctx, c, "/api/unbound/settings/add_host_override/", HostOverrideRequest{Host: fields}, "host override", fields)
}

func (c *OpnsenseClient) SetHostOverride(ctx context.Context, uuid string, fields HostOverrideFields) error {
	return doSet(ctx, c, "/api/unbound/settings/set_host_override/", uuid, HostOverrideRequest{Host: fields}, "host override", fields)
}

func (c *OpnsenseClient) DelHostOverride(ctx context.Context, uuid string) error {
	return doDel(ctx, c, "/api/unbound/settings/del_host_override/", uuid, "host override")
}

func (c *OpnsenseClient) Restart(ctx context.Context) error {
	var resp json.RawMessage
	if err := c.doJSON(ctx, http.MethodPost, "/api/unbound/service/restart", struct{}{}, &resp); err != nil {
		return fmt.Errorf("failed to restart unbound service: %w", err)
	}
	slog.InfoContext(ctx, "restarted unbound service")
	return nil
}

func (c *OpnsenseClient) SearchHostAliases(ctx context.Context) ([]HostAliasRow, error) {
	reqBody := SearchRequest{
		Current:  1,
		RowCount: -1,
		Sort:     map[string]string{"hostname": "asc"},
	}
	var resp SearchHostAliasResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/unbound/settings/search_host_alias/", reqBody, &resp); err != nil {
		return nil, fmt.Errorf("failed to search host aliases: %w", err)
	}
	return resp.Rows, nil
}

func (c *OpnsenseClient) AddHostAlias(ctx context.Context, fields HostAliasFields) (string, error) {
	return doAdd(ctx, c, "/api/unbound/settings/add_host_alias/", HostAliasRequest{Alias: fields}, "host alias", fields)
}

func (c *OpnsenseClient) SetHostAlias(ctx context.Context, uuid string, fields HostAliasFields) error {
	return doSet(ctx, c, "/api/unbound/settings/set_host_alias/", uuid, HostAliasRequest{Alias: fields}, "host alias", fields)
}

func (c *OpnsenseClient) DelHostAlias(ctx context.Context, uuid string) error {
	return doDel(ctx, c, "/api/unbound/settings/del_host_alias/", uuid, "host alias")
}

func doAdd(ctx context.Context, c *OpnsenseClient, path string, reqBody any, label string, fields any) (string, error) {
	var resp AddResponse
	if err := c.doJSON(ctx, http.MethodPost, path, reqBody, &resp); err != nil {
		return "", fmt.Errorf("failed to add %s: %w", label, err)
	}
	if resp.Result != savedResponse {
		return "", fmt.Errorf("unexpected result from add %s: %s", label, resp.Result)
	}
	slog.InfoContext(ctx, "added "+label, "resource", fields)
	return resp.UUID, nil
}

func doSet(ctx context.Context, c *OpnsenseClient, basePath string, uuid string, reqBody any, label string, fields any) error {
	var resp MutationResponse
	if err := c.doJSON(ctx, http.MethodPost, basePath+uuid, reqBody, &resp); err != nil {
		return fmt.Errorf("failed to set %s %s: %w", label, uuid, err)
	}
	if resp.Result != savedResponse {
		return fmt.Errorf("unexpected result from set %s: %s", label, resp.Result)
	}
	slog.InfoContext(ctx, "set "+label, "resource", fields)
	return nil
}

func doDel(ctx context.Context, c *OpnsenseClient, basePath string, uuid string, label string) error {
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
