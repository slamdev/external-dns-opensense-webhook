package svc

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/slamdev/external-dns-opensense-webhook/pkg/integration"
)

type opnsenseService struct {
	client       *integration.OpnsenseClient
	dryRun       bool
	ownershipKey string
}

type OpnsenseService interface {
	ListEndpoints(ctx context.Context) ([]UnboundEndpoint, error)
	ApplyChanges(ctx context.Context, toCreate []UnboundEndpoint, toUpdate []UnboundEndpoint, toDelete []UnboundEndpoint) error
}

func NewOpnsenseService(client *integration.OpnsenseClient, dryRun bool, ownershipKey string) OpnsenseService {
	return &opnsenseService{
		client:       client,
		dryRun:       dryRun,
		ownershipKey: ownershipKey,
	}
}

func (s *opnsenseService) ListEndpoints(ctx context.Context) ([]UnboundEndpoint, error) {
	rows, err := s.client.SearchHostOverrides(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing host overrides: %w", err)
	}
	ownedARows := integration.FilterSlice(rows, func(row integration.HostOverrideRow) bool {
		return row.Description == s.ownershipKey && row.RR == integration.ARecord
	})
	endpoints, err := integration.MapSliceErr(ownedARows, hostRowToEndpoint)
	if err != nil {
		return nil, fmt.Errorf("converting host rows to endpoints: %w", err)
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

	hostMap, err := s.fetchHostOverrideMap(ctx)
	if err != nil {
		return err
	}

	deleted, err := s.deleteEndpoints(ctx, toDelete, hostMap)
	if err != nil {
		return err
	}

	updated, err := s.upsertEndpoints(ctx, toUpdate, hostMap)
	if err != nil {
		return err
	}

	created, err := s.upsertEndpoints(ctx, toCreate, hostMap)
	if err != nil {
		return err
	}

	if deleted || updated || created {
		if err := s.client.Reconfigure(ctx); err != nil {
			return fmt.Errorf("reconfiguring unbound: %w", err)
		}
	}

	return nil
}

func (s *opnsenseService) deleteEndpoints(ctx context.Context, endpoints []UnboundEndpoint, hostMap map[string]integration.HostOverrideRow) (bool, error) {
	changed := false
	for _, ep := range endpoints {
		key := dnsKey(ep.DNSName, ep.RecordType)
		existingHost, ok := hostMap[key]
		if !ok {
			slog.WarnContext(ctx, "record to delete not found", "dnsName", ep.DNSName, "type", ep.RecordType)
			continue
		}
		if err := s.client.DelHostOverride(ctx, existingHost.UUID); err != nil {
			return false, fmt.Errorf("deleting host override %s: %w", ep.DNSName, err)
		}
		changed = true
	}
	return changed, nil
}

func (s *opnsenseService) fetchHostOverrideMap(ctx context.Context) (map[string]integration.HostOverrideRow, error) {
	existingRows, err := s.client.SearchHostOverrides(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetching host overrides: %w", err)
	}

	// Build a lookup map: "hostname.domain:recordType" -> row (only for owned hosts)
	hostMap := make(map[string]integration.HostOverrideRow)
	for _, row := range existingRows {
		if row.Description != s.ownershipKey {
			continue
		}
		dns, err := buildDNSName(row.Hostname, row.Domain)
		if err != nil {
			slog.WarnContext(ctx, "skipping host override with invalid dns name", "uuid", row.UUID, "hostname", row.Hostname, "domain", row.Domain, "err", err)
			continue
		}
		hostMap[dnsKey(dns, row.RR)] = row
	}

	return hostMap, nil
}

func (s *opnsenseService) upsertEndpoints(ctx context.Context, endpoints []UnboundEndpoint, hostMap map[string]integration.HostOverrideRow) (bool, error) {
	changed := false
	for _, ep := range endpoints {
		fields, err := s.endpointToHostFields(ep)
		if err != nil {
			return false, fmt.Errorf("converting endpoint %+v to host fields: %w", ep, err)
		}
		key := dnsKey(ep.DNSName, ep.RecordType)
		if existingHost, ok := hostMap[key]; ok {
			if err := s.client.SetHostOverride(ctx, existingHost.UUID, fields); err != nil {
				return false, fmt.Errorf("setting host override %s: %w", ep.DNSName, err)
			}
		} else {
			if _, err := s.client.AddHostOverride(ctx, fields); err != nil {
				return false, fmt.Errorf("adding host override %s: %w", ep.DNSName, err)
			}
		}
		changed = true
	}
	return changed, nil
}

func (s *opnsenseService) endpointToHostFields(endpoint UnboundEndpoint) (integration.HostOverrideFields, error) {
	hostname, domain, err := splitDNSName(endpoint.DNSName)
	if err != nil {
		return integration.HostOverrideFields{}, fmt.Errorf("splitting dns name %+v: %w", endpoint.DNSName, err)
	}

	if len(endpoint.Targets) != 1 {
		return integration.HostOverrideFields{}, fmt.Errorf("only one target is supported, got %+v; dns name: %s", endpoint.Targets, endpoint.DNSName)
	}

	fields := integration.HostOverrideFields{
		Enabled:     "1",
		Hostname:    hostname,
		Domain:      domain,
		RR:          endpoint.RecordType,
		Description: s.ownershipKey,
	}

	switch endpoint.RecordType {
	case integration.ARecord:
		fields.Server = endpoint.Targets[0]
	default:
		return integration.HostOverrideFields{}, fmt.Errorf("unsupported record type %+v", endpoint.RecordType)
	}

	return fields, nil
}

func hostRowToEndpoint(row integration.HostOverrideRow) (UnboundEndpoint, error) {
	dnsName, err := buildDNSName(row.Hostname, row.Domain)
	if err != nil {
		return UnboundEndpoint{}, fmt.Errorf("building dns name from row %+v: %w", row, err)
	}

	recordType := row.RR
	var targets []string

	switch recordType {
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
	if host != "" {
		return host + "." + domain, nil
	}
	return domain, nil
}
