package svc

import (
	"context"
	"log/slog"
	"strings"

	"github.com/slamdev/external-dns-opensense-webhook/pkg/integration"
)

type UnboundEndpoint struct {
	DNSName          string            `json:"dnsName"`
	Targets          []string          `json:"targets,omitempty"`
	Labels           map[string]string `json:"labels,omitempty"`
	RecordType       string            `json:"recordType"`
	ProviderSpecific map[string]string `json:"providerSpecific,omitempty"`
}

func dnsKey(dnsName, recordType string) string {
	return dnsName + ":" + recordType
}

func isWildcard(dnsName string) bool {
	return strings.HasPrefix(dnsName, "*.")
}

func wildcardParentDNSName(dnsName string) string {
	return strings.TrimPrefix(dnsName, "*.")
}

func buildHostByUUID(rows []integration.HostOverrideRow) map[string]integration.HostOverrideRow {
	m := make(map[string]integration.HostOverrideRow, len(rows))
	for _, row := range rows {
		m[row.UUID] = row
	}
	return m
}

type wildcardAliasMatch struct {
	alias  integration.HostAliasRow
	parent integration.HostOverrideRow
}

func matchWildcardAliases(ctx context.Context, aliasRows []integration.HostAliasRow, hostByUUID map[string]integration.HostOverrideRow) []wildcardAliasMatch {
	var matches []wildcardAliasMatch
	for _, aliasRow := range aliasRows {
		if aliasRow.Hostname != "*" {
			continue
		}
		parentRow, ok := hostByUUID[aliasRow.Host]
		if !ok {
			slog.WarnContext(ctx, "alias parent host not found", "aliasUuid", aliasRow.UUID, "parentUuid", aliasRow.Host)
			continue
		}
		matches = append(matches, wildcardAliasMatch{alias: aliasRow, parent: parentRow})
	}
	return matches
}
