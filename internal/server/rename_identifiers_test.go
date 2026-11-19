package server

import (
	"encoding/json"
	"testing"
)

func TestRenameOutboundKeepsRegistryIDAndManagementHistory(t *testing.T) {
	f, _ := uuidTransactionFixture(t, true)
	if e := f.db.SetOutboundDisplayName("one", "direct", "原显示名"); e != nil {
		t.Fatal(e)
	}
	original, e := f.db.RegisterOutbound("one", "direct", "原显示名", 0)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.db.Exec("INSERT INTO grants VALUES(2,'one','direct')"); e != nil {
		t.Fatal(e)
	}
	if _, e = f.db.Exec("INSERT INTO monthly_flow VALUES('one','direct','2026-01',123,456)"); e != nil {
		t.Fatal(e)
	}
	call := func(action string, body map[string]any) map[string]any {
		t.Helper()
		body["action"] = action
		r := f.req(t, "POST", "/api/admin/outbounds", body, f.admin, f.acs)
		defer r.Body.Close()
		var out map[string]any
		json.NewDecoder(r.Body).Decode(&out)
		if r.StatusCode != 200 {
			t.Fatal(r.StatusCode, out)
		}
		return out
	}
	p := call("retag", map[string]any{"name": "原显示名", "node": map[string]any{"tag": "direct", "new_tag": "new-direct"}})
	for i := 0; i < 2; i++ {
		out := call("apply", map[string]any{"nonce": p["nonce"]})
		if out["state"] != "succeeded" {
			t.Fatal(out)
		}
	}
	renamed, e := f.db.OutboundByTag("one", "new-direct")
	if e != nil || renamed.ID != original.ID {
		t.Fatal("registry identity changed", renamed, e)
	}
	var n, up, down int
	if e = f.db.QueryRow("SELECT count(*) FROM grants WHERE server='one' AND tag='new-direct'").Scan(&n); e != nil || n != 1 {
		t.Fatal("grant lost", e)
	}
	if e = f.db.QueryRow("SELECT upload,download FROM monthly_flow WHERE server='one' AND tag='new-direct'").Scan(&up, &down); e != nil || up != 123 || down != 456 {
		t.Fatal("history lost", e)
	}
}

func TestRenameAuthNamePermissionAndBindingPreservation(t *testing.T) {
	f, report := uuidTransactionFixture(t, true)
	views, _ := snapshot(t, f, f.admin)
	node := views[0].Report.Tags[0].ID
	out, e := f.db.RegisterOutbound("one", "direct", "Direct", 0)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.db.Exec("INSERT INTO uuid_bindings VALUES(?,2,?)", node, out.ID); e != nil {
		t.Fatal(e)
	}
	request := func(method, path string, body any) map[string]any {
		t.Helper()
		r := f.req(t, method, path, body, f.admin, f.acs)
		defer r.Body.Close()
		var out map[string]any
		json.NewDecoder(r.Body).Decode(&out)
		if r.StatusCode != 200 {
			t.Fatal(r.StatusCode, out)
		}
		return out
	}
	g := request("GET", "/api/control/status?node_id="+node, nil)
	if g["auth_name"] != "original" {
		t.Fatal("missing current NAME", g)
	}
	p := request("POST", "/api/control/preview", map[string]any{"node_id": node, "nonce": g["nonce"], "action": "auth-name", "auth_name": "new-auth"})
	for i := 0; i < 2; i++ {
		v := request("POST", "/api/control/apply", map[string]any{"node_id": node, "nonce": p["nonce"]})
		if v["state"] != "succeeded" {
			t.Fatal(v)
		}
	}
	report()
	g = request("GET", "/api/control/status?node_id="+node, nil)
	if g["auth_name"] != "new-auth" {
		t.Fatal(g)
	}
	var count int
	f.db.QueryRow("SELECT count(*) FROM uuid_bindings WHERE node_id=?", node).Scan(&count)
	if count != 1 {
		t.Fatal("binding removed")
	}
	r := f.req(t, "POST", "/api/control/preview", map[string]any{"node_id": node, "nonce": g["nonce"], "action": "auth-name", "auth_name": "hacked"}, f.user, f.ucs)
	r.Body.Close()
	if r.StatusCode != 403 {
		t.Fatal("viewer renamed NAME", r.StatusCode)
	}
}
