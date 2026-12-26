package control

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"tzsingbox/internal/model"
)

func sampleMessyConfig() []byte {
	cfg := map[string]any{
		"inbounds": []any{
			map[string]any{
				"type":        "vless",
				"tag":         "sbbot-unified-main",
				"listen":      "::",
				"listen_port": 18443,
				"users": []any{
					map[string]any{"name": "us-in-01", "uuid": "11111111-1111-4111-8111-111111111111", "flow": "xtls-rprx-vision"},
					map[string]any{"name": "hyxmlxy-in-01", "uuid": "22222222-2222-4222-8222-222222222222", "flow": "xtls-rprx-vision"},
					map[string]any{"name": "zs", "uuid": "33333333-3333-4333-8333-333333333333", "flow": "xtls-rprx-vision"},
				},
				"tls": map[string]any{
					"enabled":     true,
					"server_name": "example.com",
					"reality": map[string]any{
						"enabled":   true,
						"handshake": map[string]any{"server": "example.com", "server_port": 443},
					},
				},
			},
		},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "direct"},
			map[string]any{"type": "socks", "tag": "us-relay-1", "server": "1.2.3.4", "server_port": 1080},
			map[string]any{"type": "socks", "tag": "hyx-relay-1", "server": "5.6.7.8", "server_port": 1080},
			map[string]any{"type": "socks", "tag": "zs1", "server": "9.10.11.12", "server_port": 1080, "detour": "us-relay-1"},
			map[string]any{"type": "selector", "tag": "sbbot-user-aaa", "outbounds": []any{"zs1"}},
			map[string]any{"type": "selector", "tag": "sbbot-user-bbb", "outbounds": []any{"hyx-relay-1"}},
		},
		"route": map[string]any{
			"final": "direct",
			"rules": []any{
				map[string]any{"inbound": []any{"sbbot-unified-main"}, "auth_user": []any{"us-in-01"}, "action": "route", "outbound": "us-relay-1"},
				map[string]any{"inbound": []any{"sbbot-unified-main"}, "auth_user": []any{"us-in-01"}, "action": "route", "outbound": "direct"},
				map[string]any{"inbound": []any{"sbbot-unified-main"}, "auth_user": []any{"us-in-01"}, "action": "route", "outbound": "us-relay-1"},
				map[string]any{"inbound": []any{"sbbot-unified-main"}, "auth_user": []any{"hyxmlxy-in-01"}, "action": "route", "outbound": "hyx-relay-1"},
				map[string]any{"inbound": []any{"sbbot-unified-main"}, "auth_user": []any{"hyxmlxy-in-01"}, "action": "route", "outbound": "sbbot-user-bbb"},
				map[string]any{"inbound": []any{"sbbot-unified-main"}, "auth_user": []any{"zs"}, "action": "route", "outbound": "sbbot-user-aaa"},
				map[string]any{"inbound": []any{"sbbot-unified-main"}, "action": "reject"},
			},
		},
	}
	b, _ := json.Marshal(cfg)
	return b
}

func TestNormalizeRoutesUnwrapsSelectorsAndRemovesDuplicates(t *testing.T) {
	raw := sampleMessyConfig()
	before := AnalyzeRouteHealth(candidateMap(raw))
	if !before.NeedsNormalize || before.DuplicateRuleCount != 3 || before.LegacySelectorCount != 2 || before.DetourChainCount != 1 {
		t.Fatalf("unexpected pre-normalize analysis: %+v", before)
	}

	norm, rep, err := NormalizeRoutes(raw)
	if err != nil {
		t.Fatalf("NormalizeRoutes failed: %v", err)
	}
	if rep["changed"] != true || rep["removed_duplicate_rules"] != 3 || rep["removed_detours"] != 1 {
		t.Fatalf("unexpected normalize report: %+v", rep)
	}

	afterCfg := candidateMap(norm)
	after := AnalyzeRouteHealth(afterCfg)
	if after.NeedsNormalize || after.DuplicateRuleCount != 0 || after.LegacySelectorCount != 0 || after.DetourChainCount != 0 {
		t.Fatalf("config still dirty after normalize: %+v", after)
	}

	// Verify UUIDCatalog exposes ONLY actual outbounds (no selectors)
	cat := UUIDCatalog(norm)
	for _, item := range cat["outbounds"].([]any) {
		m := item.(map[string]any)
		if m["type"] == "selector" || strings.HasPrefix(text(m["tag"]), "sbbot-user-") {
			t.Fatalf("UUIDCatalog leaked selector: %+v", m)
		}
	}
	// Verify all 3 users preserved with exact single-target bindings
	if len(after.OutboundBindings["us-relay-1"]) != 1 || len(after.OutboundBindings["hyx-relay-1"]) != 1 || len(after.OutboundBindings["zs1"]) != 1 {
		t.Fatalf("unexpected bindings after normalize: %+v", after.OutboundBindings)
	}
}

func TestParseFlexibleUniversalLinks(t *testing.T) {
	rawCfg := sampleMessyConfig()
	cases := []struct {
		name      string
		link      string
		defProto  string
		wantProto string
		wantPort  int
		wantRem   string
	}{
		{"socks5_remark", "socks5://alice:sec123@198.51.100.10:1080#%E7%BE%8E%E5%9B%BD%E5%AE%B6%E5%AE%BD", "", "socks", 1080, "美国家宽"},
		{"ip_port_user_pass", "198.51.100.20:2080:u1:p1", "socks", "socks", 2080, ""},
		{"ip_port_http", "198.51.100.21:8080", "http", "http", 8080, ""},
		{"user_pass_at_ip_port", "u2:p2@198.51.100.22:3128", "http", "http", 3128, ""},
		{"base64_wrapped", base64.StdEncoding.EncodeToString([]byte("socks5://u3:p3@198.51.100.23:1088#SG01")), "", "socks", 1088, "SG01"},
		{"tuic_uri", "tuic://11111111-1111-4111-8111-111111111111:pass99@example.com:8443?sni=example.com&alpn=h3&congestion_control=bbr#TUIC-JP", "", "tuic", 8443, "TUIC-JP"},
		{"hy2_uri", "hy2://mypass@198.51.100.25:443?sni=cdn.example.com#HY2-US", "", "hysteria2", 443, "HY2-US"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prev, err := ParseLinkPreviewForConfig(rawCfg, tc.link, tc.defProto, "")
			if err != nil {
				t.Fatalf("ParseLinkPreviewForConfig(%q) failed: %v", tc.link, err)
			}
			if prev.Protocol != tc.wantProto || prev.Port != tc.wantPort || prev.Remark != tc.wantRem {
				t.Fatalf("got %+v, want proto=%s port=%d remark=%q", prev, tc.wantProto, tc.wantPort, tc.wantRem)
			}
			if prev.SuggestedTag == "" || prev.TagConflict {
				t.Fatalf("expected non-conflicting suggested tag, got %+v", prev)
			}
		})
	}
	// Check tag collision detection
	prevConflict, err := ParseLinkPreviewForConfig(rawCfg, "198.51.100.30:1080:u:p", "socks", "us-relay-1")
	if err != nil || !prevConflict.TagConflict {
		t.Fatalf("expected tag conflict for us-relay-1, got err=%v prev=%+v", err, prevConflict)
	}
}

func TestUUIDCandidateInlineNewOutboundAndRebindBinary(t *testing.T) {
	norm, _, err := NormalizeRoutes(sampleMessyConfig())
	if err != nil {
		t.Fatal(err)
	}
	// 1. Add inbound with inline new outbound
	cand, res, err := UUIDCandidate(norm, UUIDNodeRequest{
		Inbound: "sbbot-unified-main",
		Name:    "新内联中转节点",
		Enabled: true,
		NewOutbound: &OutboundNodeRequest{
			CreateTag:       "inline-us-01",
			Link:            "198.51.100.55:1080:demo:pass",
			DefaultProtocol: "socks",
		},
		NewOutboundName: "美国内联住宅",
	})
	if err != nil {
		t.Fatalf("UUIDCandidate inline outbound failed: %v", err)
	}
	if res["created_outbound_tag"] != "inline-us-01" || res["outbound"] != "inline-us-01" {
		t.Fatalf("unexpected inline create summary: %+v", res)
	}
	after := candidateMap(cand)
	if findOutbound(after, "inline-us-01") == nil {
		t.Fatal("inline outbound missing from candidate config")
	}

	// 2. Rebind existing user cleanly to direct -> strictly 1 rule, zero duplicates
	uid1 := model.UUIDAuthID("11111111-1111-4111-8111-111111111111")
	rebound, err := RebindIdentityBinary(sampleMessyConfig(), "sbbot-unified-main", uid1, "direct", nil)
	if err != nil {
		t.Fatalf("RebindIdentityBinary failed: %v", err)
	}
	count := 0
	for _, rv := range array(object(candidateMap(rebound)["route"])["rules"]) {
		if inTag, un, ob, ok := isSimpleUserRouteRule(object(rv)); ok && inTag == "sbbot-unified-main" && un == "us-in-01" {
			count++
			if ob != "direct" {
				t.Fatalf("expected direct, got %s", ob)
			}
		}
	}
	if count != 1 {
		t.Fatalf("expected strictly 1 route rule for us-in-01, got %d", count)
	}
}

func TestDeleteOutboundsCascadeAllThreeStrategies(t *testing.T) {
	norm, _, err := NormalizeRoutes(sampleMessyConfig())
	if err != nil {
		t.Fatal(err)
	}

	// Strategy A: to_direct
	c1, r1, err := DeleteOutboundsCascade(norm, []string{"us-relay-1"}, "to_direct", "")
	if err != nil || r1["affected_count"] != 1 {
		t.Fatalf("to_direct failed: err=%v rep=%+v", err, r1)
	}
	if findOutbound(candidateMap(c1), "us-relay-1") != nil {
		t.Fatal("us-relay-1 still exists after delete")
	}
	h1 := AnalyzeRouteHealth(candidateMap(c1))
	if len(h1.OutboundBindings["direct"]) != 1 || h1.OutboundBindings["direct"][0].AuthName != "us-in-01" {
		t.Fatalf("expected us-in-01 rebound to direct, got %+v", h1.OutboundBindings)
	}

	// Strategy B: migrate
	c2, r2, err := DeleteOutboundsCascade(norm, []string{"us-relay-1"}, "migrate", "hyx-relay-1")
	if err != nil || r2["affected_count"] != 1 {
		t.Fatalf("migrate failed: err=%v rep=%+v", err, r2)
	}
	h2 := AnalyzeRouteHealth(candidateMap(c2))
	if len(h2.OutboundBindings["hyx-relay-1"]) != 2 {
		t.Fatalf("expected 2 inbounds bound to hyx-relay-1 after migrate, got %+v", h2.OutboundBindings["hyx-relay-1"])
	}

	// Strategy C: batch delete_inbounds
	c3, r3, err := DeleteOutboundsCascade(norm, []string{"us-relay-1", "zs1"}, "delete_inbounds", "")
	if err != nil || r3["affected_count"] != 2 {
		t.Fatalf("batch delete_inbounds failed: err=%v rep=%+v", err, r3)
	}
	inUsers := array(findInbound(candidateMap(c3), "sbbot-unified-main")["users"])
	if len(inUsers) != 1 || userName(object(inUsers[0])) != "hyxmlxy-in-01" {
		t.Fatalf("expected only hyxmlxy-in-01 remaining, got %+v", inUsers)
	}

	// Idempotency: re-running with duplicate + already-deleted tags must succeed gracefully.
	c4, r4, err := DeleteOutboundsCascade(c3, []string{"us-relay-1", "us-relay-1", "zs1"}, "to_direct", "")
	if err != nil {
		t.Fatalf("idempotent retry failed: %v", err)
	}
	if r4["changed"] != false {
		t.Fatalf("expected changed=false on idempotent retry, got %+v", r4)
	}
	if string(c4) != string(c3) {
		t.Fatal("idempotent retry mutated config")
	}
}
