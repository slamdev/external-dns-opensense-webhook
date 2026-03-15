package configs

import (
	"fmt"
	"net/url"
)

//nolint:revive
type Config struct {
	HTTP struct {
		Port int32
	}
	Actuator struct {
		Port int32
	}
	Telemetry struct {
		Logs struct {
			Level  string
			Format string
		}
		Metrics struct {
			Output string // noop, stdout, remote
		}
		Traces struct {
			Output string // noop, stdout, remote
		}
	}
	Opnsense struct {
		URL       URL
		APIKey    string `json:"-"` //nolint:gosec
		APISecret string `json:"-"` //nolint:gosec
		Insecure  bool
	}
	DryRun       bool
	OwnershipKey string
}

type URL url.URL

func (d *URL) UnmarshalText(text []byte) error {
	parsed, err := url.Parse(string(text))
	if err != nil {
		return fmt.Errorf("failed to parse url; %w", err)
	}
	*d = URL(*parsed)
	return nil
}
