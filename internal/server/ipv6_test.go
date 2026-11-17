package server

import (
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"testing"
)

func TestIPv6SharePermissionPreferenceAndFamilyForwarding(t *testing.T) {
	f := setup(t)
	socket := filepath.Join(t.TempDir(), "ipv6.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	var family string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/status" {
			json.NewEncoder(w).Encode(map[string]any{"share": true, "ipv6_share": true})
			return
		}
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		family = body["family"]
		json.NewEncoder(w).Encode(map[string]string{"link": "fixture"})
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	f.app.ControlSocket = socket
	f.app.ControlServer = "one"
	f.db.Exec("INSERT INTO nodes(id,server,tag) VALUES('six','one','inbound:actual')")
	f.db.Exec("INSERT INTO control_permissions VALUES(1,'copy')")
	for _, tc := range []struct {
		value  int
		family string
		want   int
	}{{1, "ipv6", 200}, {0, "ipv6", 403}, {0, "", 200}, {1, "ipv5", 422}} {
		f.db.Exec("INSERT INTO settings(key,value) VALUES('ipv6:one:inbound:actual',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", tc.value)
		res := f.req(t, "GET", "/api/control/status?node_id=six", nil, f.admin, "")
		var gate map[string]any
		json.NewDecoder(res.Body).Decode(&gate)
		res.Body.Close()
		if gate["ipv6_share"] != (tc.value == 1) {
			t.Fatal("preference ignored")
		}
		res = f.req(t, "POST", "/api/control/share", map[string]any{"node_id": "six", "nonce": gate["nonce"], "action": "copy", "family": tc.family}, f.admin, f.acs)
		res.Body.Close()
		if res.StatusCode != tc.want {
			t.Fatalf("family %q: got %d want %d", tc.family, res.StatusCode, tc.want)
		}
		if tc.want == 200 && family != tc.family {
			t.Fatal("family not forwarded")
		}
	}
}
