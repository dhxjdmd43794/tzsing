package control

import (
	"bytes"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"tzsingbox/internal/model"
)

func TestRenameAuthNamePreservesIdentityRoutesAndStats(t *testing.T) {
	raw := uuidFixture()
	c := candidateMap(raw)
	u := object(array(findInbound(c, "shared")["users"])[0])
	old := text(u["name"])
	id := identityDigest(u)
	c["route"] = map[string]any{"rules": []any{map[string]any{"type": "logical", "mode": "and", "rules": []any{map[string]any{"auth_user": []any{old}}}, "outbound": "relay"}}}
	c["experimental"] = map[string]any{"v2ray_api": map[string]any{"stats": map[string]any{"users": []any{old}}}}
	raw = configBytes(c)
	before := append([]byte(nil), raw...)
	changed, from, e := renameAuthUser(raw, "shared", id, "新认证名称")
	if e != nil || from != old {
		t.Fatal(from, e)
	}
	after := candidateMap(changed)
	au, e := identityUser(after, "shared", id)
	if e != nil || text(au["name"]) != "新认证名称" || model.UUIDAuthID(text(au["uuid"])) != id {
		t.Fatal("identity changed", e)
	}
	reversed, _, e := renameAuthUser(changed, "shared", id, old)
	if e != nil || !reflect.DeepEqual(preciseJSON(raw), preciseJSON(reversed)) || !bytes.Equal(raw, before) {
		t.Fatal("unrelated fields changed", e)
	}
	for _, name := range []string{"", old, "\nbad", " bad", string(bytes.Repeat([]byte("a"), 129))} {
		if _, _, e := renameAuthUser(raw, "shared", id, name); e == nil {
			t.Fatal("invalid name accepted", name)
		}
	}
}

func TestRenameOutboundPreservesCredentialsAndReferences(t *testing.T) {
	raw := []byte(`{"inbounds":[{"tag":"in","type":"mixed","listen_port":1080}],"outbounds":[{"type":"socks","tag":"relay","server":"relay","server_port":1080,"password":"relay"},{"type":"selector","tag":"select","outbounds":["relay"],"default":"relay"},{"type":"socks","tag":"chain","server":"example.com","server_port":1081,"detour":"relay"}],"dns":{"servers":[{"type":"udp","tag":"dns","server":"1.1.1.1","detour":"relay"}]},"route":{"final":"relay","rules":[{"outbound":"relay"}]}}`)
	changed, out, e := renameOutbound(raw, "relay", "new-relay")
	if e != nil || out["password"] != "relay" || out["server"] != "relay" {
		t.Fatal("credentials or host changed", e)
	}
	c := candidateMap(changed)
	if len(outboundRefs(c, "relay")) != 0 || len(outboundRefs(c, "new-relay")) != 6 {
		t.Fatal("references missing", outboundRefs(c, "new-relay"))
	}
	reversed, _, e := renameOutbound(changed, "new-relay", "relay")
	if e != nil || !reflect.DeepEqual(preciseJSON(raw), preciseJSON(reversed)) {
		t.Fatal("unrelated configuration changed", e)
	}
	for _, tag := range []string{"", "relay", "select", "dns", "in", "bad tag", "tzsing-owned"} {
		if _, _, e := renameOutbound(raw, "relay", tag); e == nil {
			t.Fatal("conflict accepted", tag)
		}
	}
}

func TestRenameSnapshotsRemainRestorable(t *testing.T) {
	for _, action := range []string{"auth-name", "outbound-retag"} {
		t.Run(action, func(t *testing.T) {
			raw := uuidFixture()
			c := candidateMap(raw)
			id := identityDigest(object(array(findInbound(c, "shared")["users"])[0]))
			bound, s, e := changeIdentity(raw, "shared", id, findOutbound(c, "relay"), nil, true)
			if e != nil {
				t.Fatal(e)
			}
			var changed []byte
			p := plan{Action: action, Tag: "shared", AuthID: id, RenameTo: "new-value"}
			if action == "auth-name" {
				changed, p.RenameFrom, e = renameAuthUser(bound, "shared", id, p.RenameTo)
			} else {
				p.RenameFrom = "relay"
				changed, _, e = renameOutbound(bound, p.RenameFrom, p.RenameTo)
			}
			if e != nil {
				t.Fatal(e)
			}
			next, e := renameSnapshot(identityKey("shared", id), s, candidateMap(bound), candidateMap(changed), p)
			if e != nil {
				t.Fatal(e)
			}
			restored, e := RestoreIdentity(changed, "shared", id, next)
			if e != nil {
				t.Fatal("restore broken", e)
			}
			var expected []byte
			if action == "auth-name" {
				expected, _, e = renameAuthUser(raw, "shared", id, p.RenameTo)
			} else {
				expected, _, e = renameOutbound(raw, p.RenameFrom, p.RenameTo)
			}
			if e != nil || !reflect.DeepEqual(preciseJSON(restored), preciseJSON(expected)) {
				t.Fatal("restore did not preserve rename", e)
			}
			s.BaselineHash = "stale"
			if _, e = renameSnapshot("stale", s, candidateMap(bound), candidateMap(changed), p); e == nil {
				t.Fatal("stale snapshot trusted")
			}
		})
	}
}

func TestRenameTransactionPreviewRollbackAndReceipt(t *testing.T) {
	for _, action := range []string{"auth-name", "outbound-retag"} {
		t.Run(action, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.json")
			raw := uuidFixture()
			os.WriteFile(path, raw, 0600)
			failHealth := true
			c := &Controller{Config: ServiceConfig{Config: path, State: dir, WriteEnabled: true}, Hooks: &ApplyHooks{Check: func([]byte) error { return nil }, Activate: func() error { return nil }, Healthy: func(map[string]any) error {
				if failHealth {
					return errors.New("unhealthy")
				}
				return nil
			}, Probe: func(map[string]any) error { return nil }}}
			call := func(path string, v any) *httptest.ResponseRecorder {
				w := httptest.NewRecorder()
				c.ServeHTTP(w, httptest.NewRequest("POST", path, bytes.NewReader(canonical(v))))
				return w
			}
			id := identityDigest(object(array(findInbound(candidateMap(raw), "shared")["users"])[0]))
			preview, apply := "/preview", "/apply"
			body := map[string]any{"tag": "shared", "auth_id": id, "action": "auth-name", "auth_name": "new-name"}
			if action == "outbound-retag" {
				preview, apply = "/outbound-preview", "/outbound-apply"
				body = map[string]any{"action": "retag", "outbound_node": map[string]any{"tag": "relay", "new_tag": "new-relay"}}
			}
			for attempt := 0; attempt < 2; attempt++ {
				w := call(preview, body)
				if w.Code != 200 {
					t.Fatal("preview", w.Code, w.Body.String())
				}
				token := candidateMap(w.Body.Bytes())["plan"]
				disk, _ := os.ReadFile(path)
				if !bytes.Equal(raw, disk) {
					t.Fatal("preview wrote config")
				}
				request := map[string]any{"tag": "shared", "auth_id": id, "plan": token}
				if action == "outbound-retag" {
					delete(request, "tag")
					delete(request, "auth_id")
				}
				w = call(apply, request)
				if attempt == 0 {
					if w.Code != 409 {
						t.Fatal("health failure ignored", w.Code, w.Body.String())
					}
					disk, _ = os.ReadFile(path)
					if !bytes.Equal(raw, disk) {
						t.Fatal("rollback failed")
					}
					failHealth = false
				} else {
					if w.Code != 200 {
						t.Fatal("apply", w.Code, w.Body.String())
					}
					w = call(apply, request)
					if w.Code != 200 {
						t.Fatal("receipt replay", w.Code)
					}
					if action == "outbound-retag" && candidateMap(w.Body.Bytes())["old_tag"] != "relay" {
						t.Fatal("receipt lost old tag")
					}
				}
			}
		})
	}
}
