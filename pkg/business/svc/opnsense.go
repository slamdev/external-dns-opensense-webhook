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

	// Build a lookup map: "hostname.domain:recordType" -> UUID
	uuidMap := make(map[string]string)
	for _, row := range existingRows {
		dns, err := s.buildDNSName(row.Hostname, row.Domain)
		if err != nil {
			continue
		}
		key := dns + ":" + row.RR
		uuidMap[key] = row.UUID
	}

	for _, ep := range toDelete {
		key := ep.DNSName + ":" + ep.RecordType
		uuid, ok := uuidMap[key]
		if !ok {
			slog.WarnContext(ctx, "record to delete not found", "dnsName", ep.DNSName, "type", ep.RecordType)
			continue
		}
		if err := s.client.DelHostOverride(ctx, uuid); err != nil {
			return fmt.Errorf("failed to delete %s; %w", ep.DNSName, err)
		}
	}

	for _, ep := range toUpdate {
		fields, err := s.endpointToHostFields(ep)
		if err != nil {
			return fmt.Errorf("failed to convert endpoint %+v to host fields; %w", ep, err)
		}
		key := ep.DNSName + ":" + ep.RecordType
		if uuid, ok := uuidMap[key]; ok {
			if err := s.client.SetHostOverride(ctx, uuid, fields); err != nil {
				return fmt.Errorf("failed to update %s; %w", ep.DNSName, err)
			}
		} else {
			if _, err := s.client.AddHostOverride(ctx, fields); err != nil {
				return fmt.Errorf("failed to add (via update) %s; %w", ep.DNSName, err)
			}
		}
	}

	for _, ep := range toCreate {
		fields, err := s.endpointToHostFields(ep)
		if err != nil {
			return fmt.Errorf("failed to convert endpoint %+v to host fields; %w", ep, err)
		}
		key := ep.DNSName + ":" + ep.RecordType
		if uuid, ok := uuidMap[key]; ok {
			if err := s.client.SetHostOverride(ctx, uuid, fields); err != nil {
				return fmt.Errorf("failed to update existing %s; %w", ep.DNSName, err)
			}
		} else {
			if _, err := s.client.AddHostOverride(ctx, fields); err != nil {
				return fmt.Errorf("failed to create %s; %w", ep.DNSName, err)
			}
		}
	}

	if err := s.client.Restart(ctx); err != nil {
		return fmt.Errorf("failed to restart unbound; %w", err)
	}

	return nil
}

func (s *opnsenseService) endpointToHostFields(endpoint UnboundEndpoint) (integration.HostOverrideFields, error) {
	if !slices.Contains([]string{"A", "TXT"}, endpoint.RecordType) {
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
	case "A":
		fields.Server = endpoint.Targets[0]
	case "TXT":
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
	case "TXT":
		targets = []string{row.TXTData}
	case "A":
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
