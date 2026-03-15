package svc

import (
	"context"
	"fmt"
	"log/slog"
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
		return nil, fmt.Errorf("listing host overrides: %w", err)
	}
	endpoints, err := integration.MapSliceErr(rows, hostRowToEndpoint)
	if err != nil {
		return nil, fmt.Errorf("converting host rows to endpoints: %w", err)
	}

	aliasRows, err := s.client.SearchHostAliases(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing host aliases: %w", err)
	}

	hostByUUID := buildHostByUUID(rows)

	for _, match := range matchWildcardAliases(ctx, aliasRows, hostByUUID) {
		if match.parent.RR != integration.ARecord {
			continue
		}
		ep, err := aliasRowToEndpoint(match.parent)
		if err != nil {
			slog.WarnContext(ctx, "failed to convert alias to endpoint", "alias", match.alias, "err", err)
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

	state, err := s.fetchApplyState(ctx)
	if err != nil {
		return err
	}

	deleted, err := s.deleteEndpoints(ctx, toDelete, state)
	if err != nil {
		return err
	}

	updated, err := s.upsertEndpoints(ctx, toUpdate, state, "update")
	if err != nil {
		return err
	}

	created, err := s.upsertEndpoints(ctx, toCreate, state, "create")
	if err != nil {
		return err
	}

	if deleted || updated || created {
		if err := s.client.Restart(ctx); err != nil {
			return fmt.Errorf("failed to restart unbound: %w", err)
		}
	}

	return nil
}

type applyState struct {
	uuidMap       map[string]integration.HostOverrideRow
	aliasByDNSKey map[string]integration.HostAliasRow
}

func (s *opnsenseService) deleteEndpoints(ctx context.Context, endpoints []UnboundEndpoint, state *applyState) (bool, error) {
	changed := false
	for _, ep := range endpoints {
		if isWildcard(ep.DNSName) {
			key := dnsKey(ep.DNSName, ep.RecordType)
			existingAlias, ok := state.aliasByDNSKey[key]
			if !ok {
				slog.WarnContext(ctx, "wildcard alias to delete not found", "dnsName", ep.DNSName, "type", ep.RecordType)
				continue
			}
			if err := s.client.DelHostAlias(ctx, existingAlias.UUID); err != nil {
				return false, fmt.Errorf("failed to delete wildcard alias %s: %w", ep.DNSName, err)
			}
			changed = true
			continue
		}
		key := dnsKey(ep.DNSName, ep.RecordType)
		existingHost, ok := state.uuidMap[key]
		if !ok {
			slog.WarnContext(ctx, "record to delete not found", "dnsName", ep.DNSName, "type", ep.RecordType)
			continue
		}
		if err := s.client.DelHostOverride(ctx, existingHost.UUID); err != nil {
			return false, fmt.Errorf("failed to delete %s: %w", ep.DNSName, err)
		}
		changed = true
	}
	return changed, nil
}

func (s *opnsenseService) fetchApplyState(ctx context.Context) (*applyState, error) {
	existingRows, err := s.client.SearchHostOverrides(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetching host overrides: %w", err)
	}

	hostByUUID := buildHostByUUID(existingRows)

	// Build a lookup map: "hostname.domain:recordType" -> row
	uuidMap := make(map[string]integration.HostOverrideRow)
	for _, row := range existingRows {
		dns, err := buildDNSName(row.Hostname, row.Domain)
		if err != nil {
			slog.WarnContext(ctx, "skipping host override with invalid dns name", "uuid", row.UUID, "hostname", row.Hostname, "domain", row.Domain, "err", err)
			continue
		}
		uuidMap[dnsKey(dns, row.RR)] = row
	}

	// Build alias lookup: "*.parent.domain:A" -> alias row
	existingAliases, err := s.client.SearchHostAliases(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetching host aliases: %w", err)
	}
	aliasByDNSKey := make(map[string]integration.HostAliasRow)
	for _, match := range matchWildcardAliases(ctx, existingAliases, hostByUUID) {
		parentDNS, err := buildDNSName(match.parent.Hostname, match.parent.Domain)
		if err != nil {
			slog.WarnContext(ctx, "skipping alias with invalid parent dns name", "aliasUuid", match.alias.UUID, "hostname", match.parent.Hostname, "domain", match.parent.Domain, "err", err)
			continue
		}
		aliasByDNSKey[dnsKey("*."+parentDNS, integration.ARecord)] = match.alias
	}

	return &applyState{
		uuidMap:       uuidMap,
		aliasByDNSKey: aliasByDNSKey,
	}, nil
}

func (s *opnsenseService) upsertEndpoints(ctx context.Context, endpoints []UnboundEndpoint, state *applyState, verb string) (bool, error) {
	changed := false
	for _, ep := range endpoints {
		if isWildcard(ep.DNSName) {
			c, err := s.applyWildcardAlias(ctx, ep, state)
			if err != nil {
				return false, err
			}
			changed = changed || c
			continue
		}
		fields, err := endpointToHostFields(ep)
		if err != nil {
			return false, fmt.Errorf("failed to convert endpoint %+v to host fields: %w", ep, err)
		}
		key := dnsKey(ep.DNSName, ep.RecordType)
		if existingHost, ok := state.uuidMap[key]; ok {
			if isTXTDataOnlyChange(fields, existingHost) {
				slog.InfoContext(ctx, "skipping TXT data-only change", "existingHost", existingHost, "newHost", fields)
				continue
			}
			if err := s.client.SetHostOverride(ctx, existingHost.UUID, fields); err != nil {
				return false, fmt.Errorf("failed to %s (set) %s: %w", verb, ep.DNSName, err)
			}
		} else {
			if _, err := s.client.AddHostOverride(ctx, fields); err != nil {
				return false, fmt.Errorf("failed to %s (add) %s: %w", verb, ep.DNSName, err)
			}
		}
		changed = true
	}
	return changed, nil
}

// isTXTDataOnlyChange returns true when the only difference is in the TXT data field.
// Multiple k8s resources pointing to the same host cause random TXT data changes,
// so these updates are intentionally skipped.
func isTXTDataOnlyChange(newHost integration.HostOverrideFields, existingHost integration.HostOverrideRow) bool {
	return newHost.RR == integration.TXTRecord && newHost.TXTData != existingHost.TXTData
}

func endpointToHostFields(endpoint UnboundEndpoint) (integration.HostOverrideFields, error) {
	hostname, domain, err := splitDNSName(endpoint.DNSName)
	if err != nil {
		return integration.HostOverrideFields{}, fmt.Errorf("failed to split dns name %+v: %w", endpoint.DNSName, err)
	}

	if len(endpoint.Targets) != 1 {
		return integration.HostOverrideFields{}, fmt.Errorf("only one target is supported, got %+v; dns name: %s", endpoint.Targets, endpoint.DNSName)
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
		fields.TXTData = endpoint.Targets[0]
	default:
		return integration.HostOverrideFields{}, fmt.Errorf("unsupported record type %+v", endpoint.RecordType)
	}

	return fields, nil
}

func hostRowToEndpoint(row integration.HostOverrideRow) (UnboundEndpoint, error) {
	dnsName, err := buildDNSName(row.Hostname, row.Domain)
	if err != nil {
		return UnboundEndpoint{}, fmt.Errorf("failed to build dns name from row %+v: %w", row, err)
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

func splitDNSName(hostName string) (string, string, error) {
	dotCount := strings.Count(hostName, ".")
	if dotCount == 0 {
		return "", "", fmt.Errorf("hostname must contain at least one dot, got %q", hostName)
	}
	if dotCount == 1 {
		return "", hostName, nil
	}
	parts := strings.SplitN(hostName, ".", 2)
	return parts[0], parts[1], nil
}

func buildDNSName(host, domain string) (string, error) {
	if strings.Contains(host, ".") {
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

func aliasRowToEndpoint(parentRow integration.HostOverrideRow) (UnboundEndpoint, error) {
	parentDNS, err := buildDNSName(parentRow.Hostname, parentRow.Domain)
	if err != nil {
		return UnboundEndpoint{}, fmt.Errorf("failed to build parent dns name: %w", err)
	}

	return UnboundEndpoint{
		DNSName:    "*." + parentDNS,
		Targets:    []string{parentRow.Server},
		RecordType: integration.ARecord,
	}, nil
}

func (s *opnsenseService) applyWildcardAlias(ctx context.Context, ep UnboundEndpoint, state *applyState) (bool, error) {
	if ep.RecordType != integration.ARecord {
		slog.WarnContext(ctx, "wildcard aliases only support A records, skipping", "dnsName", ep.DNSName, "type", ep.RecordType)
		return false, nil
	}

	parentDNS := wildcardParentDNSName(ep.DNSName)
	parentKey := dnsKey(parentDNS, integration.ARecord)
	parentRow, ok := state.uuidMap[parentKey]
	if !ok {
		slog.WarnContext(ctx, "parent host override not found for wildcard, skipping", "dnsName", ep.DNSName, "parentDNS", parentDNS)
		return false, nil
	}

	if len(ep.Targets) != 1 || ep.Targets[0] != parentRow.Server {
		return false, fmt.Errorf("wildcard alias %s target %v does not match parent host %s target %s",
			ep.DNSName, ep.Targets, parentDNS, parentRow.Server)
	}

	aliasKey := dnsKey(ep.DNSName, integration.ARecord)
	fields := endpointToAliasFields(parentRow.UUID)
	if existingAlias, ok := state.aliasByDNSKey[aliasKey]; ok {
		if err := s.client.SetHostAlias(ctx, existingAlias.UUID, fields); err != nil {
			return false, fmt.Errorf("failed to update wildcard alias %s: %w", ep.DNSName, err)
		}
	} else {
		if _, err := s.client.AddHostAlias(ctx, fields); err != nil {
			return false, fmt.Errorf("failed to create wildcard alias %s: %w", ep.DNSName, err)
		}
	}

	return true, nil
}

func endpointToAliasFields(parentUUID string) integration.HostAliasFields {
	return integration.HostAliasFields{
		Enabled:  "1",
		Host:     parentUUID,
		Hostname: "*",
		Domain:   "",
	}
}
