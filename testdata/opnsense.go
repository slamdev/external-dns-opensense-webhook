package testdata

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"

	"github.com/google/uuid"
	"github.com/slamdev/external-dns-opensense-webhook/pkg/integration"
)

func MockOpnsenseServer() (string, func()) {
	mux := http.NewServeMux()

	mux.HandleFunc("POST /api/unbound/settings/search_host_override/", func(w http.ResponseWriter, _ *http.Request) {
		resp := integration.SearchHostOverrideResponse{
			Rows: []integration.HostOverrideRow{
				{
					UUID: uuid.New().String(),
					HostOverrideFields: integration.HostOverrideFields{
						Enabled:  "1",
						Hostname: "test",
						Domain:   "example.com",
						RR:       "A",
						Server:   "10.0.0.1",
					},
				},
			},
			RowCount: 1,
			Total:    1,
			Current:  1,
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp) //nolint:errcheck
	})

	mux.HandleFunc("POST /api/unbound/settings/add_host_override/", func(w http.ResponseWriter, _ *http.Request) {
		resp := integration.AddHostOverrideResponse{
			Result: "saved",
			UUID:   uuid.New().String(),
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp) //nolint:errcheck
	})

	mux.HandleFunc("POST /api/unbound/settings/set_host_override/", func(w http.ResponseWriter, _ *http.Request) {
		resp := integration.MutationResponse{Result: "saved"}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp) //nolint:errcheck
	})

	mux.HandleFunc("POST /api/unbound/settings/del_host_override/", func(w http.ResponseWriter, _ *http.Request) {
		resp := integration.MutationResponse{Result: "deleted"}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp) //nolint:errcheck
	})

	mux.HandleFunc("POST /api/unbound/service/restart", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"}) //nolint:errcheck
	})

	mux.HandleFunc("GET /api/core/system/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"}) //nolint:errcheck
	})

	mux.HandleFunc("/", integration.HandleHTTPNotFound)

	srv := httptest.NewUnstartedServer(mux)
	// httptest server binds to 127.0.0.1 so it is not accessible from docker containers
	// we need to bind to 0.0.0.0
	l, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		panic(err)
	}
	srv.Listener = l
	srv.Start()
	return srv.URL, srv.Close
}
