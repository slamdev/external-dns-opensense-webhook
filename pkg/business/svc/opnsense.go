package svc

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/slamdev/external-dns-opensense-webhook/pkg/integration"
)

type opnsenseService struct {
	client *integration.OpnsenseClient
	dryRun bool
}

type OpnsenseService interface {
	ListEndpoints(ctx context.Context) ([]UnboundEndpoint, error)
	ApplyChanges(ctx context.Context, toCreate []UnboundEndpoint, toUpdate []UnboundEndpoint, toDelete []UnboundEndpoint) error
}

func NewOpnsenseService(client *integration.OpnsenseClient, dryRun bool) OpnsenseService {
	return &opnsenseService{
		client: client,
		dryRun: dryRun,
	}
}

func (s *opnsenseService) ListEndpoints(ctx context.Context) ([]UnboundEndpoint, error) {
	rows, err := s.client.SearchHostOverrides(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to search host overrides; %w", err)
	}
	endpoints, err := integration.MapSliceErr(rows, s.hostRowToEndpoint)
	if err != nil {
		return nil, fmt.Errorf("failed to map host rows to endpoints; %w", err)
	}

	aliasRows, err := s.client.SearchHostAliases(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to search host aliases; %w", err)
	}

	hostByUUID := make(map[string]integration.HostOverrideRow, len(rows))
	for _, row := range rows {
		hostByUUID[row.UUID] = row
	}

	for _, aliasRow := range aliasRows {
		if aliasRow.Hostname != "*" {
			continue
		}
		parentRow, ok := hostByUUID[aliasRow.Host]
		if !ok {
			slog.WarnContext(ctx, "alias parent host not found", "aliasUuid", aliasRow.UUID, "parentUuid", aliasRow.Host)
			continue
		}
		if parentRow.RR != integration.ARecord {
			continue
		}
		ep, err := s.aliasRowToEndpoint(parentRow)
		if err != nil {
			slog.WarnContext(ctx, "failed to convert alias to endpoint", "alias", aliasRow, "err", err)
			continue
		}
		endpoints = append(endpoints, ep)
	}

	return endpoints, nil
}

func (s *opnsenseService) ApplyChanges(ctx context.Context, toCreate []UnboundEndpoint, toUpdate []UnboundEndpoint, toDelete []UnboundEndpoint) error {
	if len(toCreate) == 0 && len(toUpdate) == 0 && len(toDelete) == 0 {
		return nil
	}

	if s.dryRun {
		slog.InfoContext(ctx, "dry run enabled, not applying changes to opnsense",
			slog.String("create", integration.ToUnsafeJSONString(toCreate)),
			slog.String("update", integration.ToUnsafeJSONString(toUpdate)),
			slog.String("delete", integration.ToUnsafeJSONString(toDelete)),
		)
		return nil
	}

	existingRows, err := s.client.SearchHostOverrides(ctx)
	if err != nil {
		return fmt.Errorf("failed to search host overrides; %w", err)
	}

	// Build a lookup map: "hostname.domain:recordType" -> row
	uuidMap := make(map[string]integration.HostOverrideRow)
	hostByUUID := make(map[string]integration.HostOverrideRow, len(existingRows))
	for _, row := range existingRows {
		hostByUUID[row.UUID] = row
		dns, err := s.buildDNSName(row.Hostname, row.Domain)
		if err != nil {
			continue
		}
		key := dns + ":" + row.RR
		uuidMap[key] = row
	}

	// Build alias lookup: "*.parent.domain:A" -> alias row
	existingAliases, err := s.client.SearchHostAliases(ctx)
	if err != nil {
		return fmt.Errorf("failed to search host aliases; %w", err)
	}
	aliasByDNSKey := make(map[string]integration.HostAliasRow)
	for _, aliasRow := range existingAliases {
		if aliasRow.Hostname != "*" {
			continue
		}
		parentRow, ok := hostByUUID[aliasRow.Host]
		if !ok {
			continue
		}
		parentDNS, err := s.buildDNSName(parentRow.Hostname, parentRow.Domain)
		if err != nil {
			continue
		}
		aliasByDNSKey["*."+parentDNS+":A"] = aliasRow
	}

	requiresRestart := false

	for _, ep := range toDelete {
		if isWildcard(ep.DNSName) {
			key := ep.DNSName + ":" + ep.RecordType
			existingAlias, ok := aliasByDNSKey[key]
			if !ok {
				slog.WarnContext(ctx, "wildcard alias to delete not found", "dnsName", ep.DNSName, "type", ep.RecordType)
				continue
			}
			if err := s.client.DelHostAlias(ctx, existingAlias.UUID); err != nil {
				return fmt.Errorf("failed to delete wildcard alias %s; %w", ep.DNSName, err)
			}
			requiresRestart = true
			continue
		}
		key := ep.DNSName + ":" + ep.RecordType
		existingHost, ok := uuidMap[key]
		if !ok {
			slog.WarnContext(ctx, "record to delete not found", "dnsName", ep.DNSName, "type", ep.RecordType)
			continue
		}
		if err := s.client.DelHostOverride(ctx, existingHost.UUID); err != nil {
			return fmt.Errorf("failed to delete %s; %w", ep.DNSName, err)
		}
		requiresRestart = true
	}

	for _, ep := range toUpdate {
		if isWildcard(ep.DNSName) {
			changed, err := s.applyWildcardAlias(ctx, ep, uuidMap, aliasByDNSKey)
			if err != nil {
				return err
			}
			if changed {
				requiresRestart = true
			}
			continue
		}
		fields, err := s.endpointToHostFields(ep)
		if err != nil {
			return fmt.Errorf("failed to convert endpoint %+v to host fields; %w", ep, err)
		}
		key := ep.DNSName + ":" + ep.RecordType
		if existingHost, ok := uuidMap[key]; ok {
			if !s.shouldOverride(fields, existingHost) {
				slog.InfoContext(ctx, "skipping the change of existing host", "existingHost", existingHost, "newHost", fields)
				continue
			}
			if err := s.client.SetHostOverride(ctx, existingHost.UUID, fields); err != nil {
				return fmt.Errorf("failed to update %s; %w", ep.DNSName, err)
			}
		} else {
			if _, err := s.client.AddHostOverride(ctx, fields); err != nil {
				return fmt.Errorf("failed to add (via update) %s; %w", ep.DNSName, err)
			}
		}
		requiresRestart = true
	}

	for _, ep := range toCreate {
		if isWildcard(ep.DNSName) {
			changed, err := s.applyWildcardAlias(ctx, ep, uuidMap, aliasByDNSKey)
			if err != nil {
				return err
			}
			if changed {
				requiresRestart = true
			}
			continue
		}
		fields, err := s.endpointToHostFields(ep)
		if err != nil {
			return fmt.Errorf("failed to convert endpoint %+v to host fields; %w", ep, err)
		}
		key := ep.DNSName + ":" + ep.RecordType
		if existingHost, ok := uuidMap[key]; ok {
			if !s.shouldOverride(fields, existingHost) {
				slog.InfoContext(ctx, "skipping the change of existing host", "existingHost", existingHost, "newHost", fields)
				continue
			}
			if err := s.client.SetHostOverride(ctx, existingHost.UUID, fields); err != nil {
				return fmt.Errorf("failed to update existing %s; %w", ep.DNSName, err)
			}
		} else {
			if _, err := s.client.AddHostOverride(ctx, fields); err != nil {
				return fmt.Errorf("failed to create %s; %w", ep.DNSName, err)
			}
		}
		requiresRestart = true
	}

	if requiresRestart {
		if err := s.client.Restart(ctx); err != nil {
			return fmt.Errorf("failed to restart unbound; %w", err)
		}
	}

	return nil
}

func (s *opnsenseService) shouldOverride(newHost integration.HostOverrideFields, existingHost integration.HostOverrideRow) bool {
	// we should not override host when only txt data is changed
	// cause when multiple k8s resources are pointing to the same host, txt data contains a ref to the random resource
	// so the field is randomly marked as "changed"
	if newHost.RR == integration.TXTRecord && newHost.TXTData != existingHost.TXTData {
		return false
	}
	return true
}

func (s *opnsenseService) endpointToHostFields(endpoint UnboundEndpoint) (integration.HostOverrideFields, error) {
	if !slices.Contains([]string{integration.ARecord, integration.TXTRecord}, endpoint.RecordType) {
		return integration.HostOverrideFields{}, fmt.Errorf("only A and TXT record types are supported, got %+v", endpoint.RecordType)
	}

	hostname, domain, err := s.explodeHostName(endpoint.DNSName)
	if err != nil {
		return integration.HostOverrideFields{}, fmt.Errorf("failed to explode dns name %+v; %w", endpoint.DNSName, err)
	}

	if len(endpoint.Targets) != 1 {
		return integration.HostOverrideFields{}, fmt.Errorf("only one target is supported for A record, got %+v; dns name: %s", endpoint.Targets, endpoint.DNSName)
	}

	fields := integration.HostOverrideFields{
		Enabled:  "1",
		Hostname: hostname,
		Domain:   domain,
		RR:       endpoint.RecordType,
	}

	switch endpoint.RecordType {
	case integration.ARecord:
		fields.Server = endpoint.Targets[0]
	case integration.TXTRecord:
		if len(endpoint.Targets) > 0 {
			fields.TXTData = endpoint.Targets[0]
		}
	default:
		// unreachable: validated above
	}

	return fields, nil
}

func (s *opnsenseService) hostRowToEndpoint(row integration.HostOverrideRow) (UnboundEndpoint, error) {
	dnsName, err := s.buildDNSName(row.Hostname, row.Domain)
	if err != nil {
		return UnboundEndpoint{}, fmt.Errorf("failed to build dns name from row %+v; %w", row, err)
	}

	recordType := row.RR
	var targets []string

	switch recordType {
	case integration.TXTRecord:
		targets = []string{row.TXTData}
	case integration.ARecord:
		targets = []string{row.Server}
	default:
		return UnboundEndpoint{}, fmt.Errorf("unsupported record type %+v in row %+v", recordType, row)
	}

	return UnboundEndpoint{
		DNSName:    dnsName,
		Targets:    targets,
		RecordType: recordType,
	}, nil
}

func (s *opnsenseService) explodeHostName(hostName string) (string, string, error) {
	if strings.Count(hostName, ".") == 1 {
		return "", hostName, nil
	}
	parts := strings.SplitN(hostName, ".", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("host name should be in form of [<sub> <domain>], got %+v", parts)
	}
	return parts[0], parts[1], nil
}

func (s *opnsenseService) buildDNSName(host, domain string) (string, error) {
	if strings.Count(host, ".") != 0 {
		return "", fmt.Errorf("host can have only one part, got %+v", strings.Split(host, "."))
	}
	var name string
	if host != "" {
		name = strings.Join([]string{host, domain}, ".")
	} else {
		name = domain
	}
	return name, nil
}

type UnboundEndpoint struct {
	DNSName          string            `json:"dnsName"`
	Targets          []string          `json:"targets,omitempty"`
	Labels           map[string]string `json:"labels,omitempty"`
	RecordType       string            `json:"recordType"`
	ProviderSpecific map[string]string `json:"providerSpecific,omitempty"`
}

func isWildcard(dnsName string) bool {
	return strings.HasPrefix(dnsName, "*.")
}

func wildcardParentDNSName(dnsName string) string {
	return strings.TrimPrefix(dnsName, "*.")
}

func (s *opnsenseService) aliasRowToEndpoint(parentRow integration.HostOverrideRow) (UnboundEndpoint, error) {
	parentDNS, err := s.buildDNSName(parentRow.Hostname, parentRow.Domain)
	if err != nil {
		return UnboundEndpoint{}, fmt.Errorf("failed to build parent dns name; %w", err)
	}

	return UnboundEndpoint{
		DNSName:    "*." + parentDNS,
		Targets:    []string{parentRow.Server},
		RecordType: integration.ARecord,
	}, nil
}

func (s *opnsenseService) applyWildcardAlias(ctx context.Context, ep UnboundEndpoint, uuidMap map[string]integration.HostOverrideRow, aliasByDNSKey map[string]integration.HostAliasRow) (bool, error) {
	if ep.RecordType != integration.ARecord {
		slog.WarnContext(ctx, "wildcard aliases only support A records, skipping", "dnsName", ep.DNSName, "type", ep.RecordType)
		return false, nil
	}

	parentDNS := wildcardParentDNSName(ep.DNSName)
	parentKey := parentDNS + ":A"
	parentRow, ok := uuidMap[parentKey]
	if !ok {
		slog.WarnContext(ctx, "parent host override not found for wildcard, skipping", "dnsName", ep.DNSName, "parentDNS", parentDNS)
		return false, nil
	}

	if len(ep.Targets) != 1 || ep.Targets[0] != parentRow.Server {
		return false, fmt.Errorf("wildcard alias %s target %v does not match parent host %s target %s",
			ep.DNSName, ep.Targets, parentDNS, parentRow.Server)
	}

	aliasKey := ep.DNSName + ":A"
	if existingAlias, ok := aliasByDNSKey[aliasKey]; ok {
		fields := s.endpointToAliasFields(parentRow.UUID)
		if err := s.client.SetHostAlias(ctx, existingAlias.UUID, fields); err != nil {
			return false, fmt.Errorf("failed to update wildcard alias %s; %w", ep.DNSName, err)
		}
	} else {
		fields := s.endpointToAliasFields(parentRow.UUID)
		if _, err := s.client.AddHostAlias(ctx, fields); err != nil {
			return false, fmt.Errorf("failed to create wildcard alias %s; %w", ep.DNSName, err)
		}
	}

	return true, nil
}

func (s *opnsenseService) endpointToAliasFields(parentUUID string) integration.HostAliasFields {
	return integration.HostAliasFields{
		Enabled:  "1",
		Host:     parentUUID,
		Hostname: "*",
		Domain:   "",
	}
}
