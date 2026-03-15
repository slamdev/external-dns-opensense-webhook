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

type OpnsenseClient struct {
	baseURL    string
	httpClient *http.Client
}

func CreateOpnsenseClient(baseURL string, apiKey string, apiSecret string, insecure bool) (*OpnsenseClient, error) {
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

func OpnsenseHealthCheck(client *OpnsenseClient) health.Check {
	return health.Check{
		Name: "opnsense",
		Check: func(ctx context.Context) error {
			healthURL := client.baseURL + "/api/core/system/status"
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, http.NoBody)
			if err != nil {
				return fmt.Errorf("failed to create health check request: %w", err)
			}
			resp, err := client.httpClient.Do(req) //nolint:gosec
			if err != nil {
				return fmt.Errorf("failed to perform health check: %w", err)
			}
			defer resp.Body.Close()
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

const ARecord = "A"
const TXTRecord = "TXT"

const savedResponse = "saved"
const deletedResponse = "deleted"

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
	reqBody := HostOverrideRequest{Host: fields}
	var resp AddResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/unbound/settings/add_host_override/", reqBody, &resp); err != nil {
		return "", fmt.Errorf("failed to add host override: %w", err)
	}
	if resp.Result != savedResponse {
		return "", fmt.Errorf("unexpected result from add host override: %s", resp.Result)
	}
	slog.InfoContext(ctx, "adding host override", "host", fields)
	return resp.UUID, nil
}

func (c *OpnsenseClient) SetHostOverride(ctx context.Context, uuid string, fields HostOverrideFields) error {
	reqBody := HostOverrideRequest{Host: fields}
	var resp MutationResponse
	if err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/api/unbound/settings/set_host_override/%s", uuid), reqBody, &resp); err != nil {
		return fmt.Errorf("failed to set host override %s: %w", uuid, err)
	}
	if resp.Result != savedResponse {
		return fmt.Errorf("unexpected result from set host override: %s", resp.Result)
	}
	slog.InfoContext(ctx, "setting host override", "host", fields)
	return nil
}

func (c *OpnsenseClient) DelHostOverride(ctx context.Context, uuid string) error {
	var resp MutationResponse
	if err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/api/unbound/settings/del_host_override/%s", uuid), struct{}{}, &resp); err != nil {
		return fmt.Errorf("failed to delete host override %s: %w", uuid, err)
	}
	if resp.Result != deletedResponse {
		return fmt.Errorf("unexpected result from delete host override: %s", resp.Result)
	}
	slog.InfoContext(ctx, "deleting host override", "host", uuid)
	return nil
}

func (c *OpnsenseClient) Restart(ctx context.Context) error {
	var resp json.RawMessage
	if err := c.doJSON(ctx, http.MethodPost, "/api/unbound/service/restart", struct{}{}, &resp); err != nil {
		return fmt.Errorf("failed to restart unbound service: %w", err)
	}
	slog.InfoContext(ctx, "restarting unbound service")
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
	reqBody := HostAliasRequest{Alias: fields}
	var resp AddResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/unbound/settings/add_host_alias/", reqBody, &resp); err != nil {
		return "", fmt.Errorf("failed to add host alias: %w", err)
	}
	if resp.Result != savedResponse {
		return "", fmt.Errorf("unexpected result from add host alias: %s", resp.Result)
	}
	slog.InfoContext(ctx, "adding host alias", "alias", fields)
	return resp.UUID, nil
}

func (c *OpnsenseClient) SetHostAlias(ctx context.Context, uuid string, fields HostAliasFields) error {
	reqBody := HostAliasRequest{Alias: fields}
	var resp MutationResponse
	if err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/api/unbound/settings/set_host_alias/%s", uuid), reqBody, &resp); err != nil {
		return fmt.Errorf("failed to set host alias %s: %w", uuid, err)
	}
	if resp.Result != savedResponse {
		return fmt.Errorf("unexpected result from set host alias: %s", resp.Result)
	}
	slog.InfoContext(ctx, "setting host alias", "alias", fields)
	return nil
}

func (c *OpnsenseClient) DelHostAlias(ctx context.Context, uuid string) error {
	var resp MutationResponse
	if err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/api/unbound/settings/del_host_alias/%s", uuid), struct{}{}, &resp); err != nil {
		return fmt.Errorf("failed to delete host alias %s: %w", uuid, err)
	}
	if resp.Result != deletedResponse {
		return fmt.Errorf("unexpected result from delete host alias: %s", resp.Result)
	}
	slog.InfoContext(ctx, "deleting host alias", "alias", uuid)
	return nil
}

func (c *OpnsenseClient) doJSON(ctx context.Context, method string, path string, reqBody any, respBody any) error {
	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("failed to marshal request body: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req) //nolint:gosec
	if err != nil {
		return fmt.Errorf("failed to perform request: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read response body: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("unexpected status code %d: %s", resp.StatusCode, string(respBytes))
	}

	if err := json.Unmarshal(respBytes, respBody); err != nil {
		return fmt.Errorf("failed to unmarshal response body: %w", err)
	}

	return nil
}
