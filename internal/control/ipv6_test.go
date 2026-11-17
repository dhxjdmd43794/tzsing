package control

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

func TestIPv6SharePreservesCredentialsAndTransport(t *testing.T) {
	ep := Endpoint{Host: "192.0.2.1", IPv6: "2001:db8::1234", Port: 443, Verified: true}
	in := map[string]any{"type": "vless", "users": []any{map[string]any{"name": "fixture", "uuid": "11111111-1111-4111-8111-111111111111", "flow": "xtls-rprx-vision"}}, "tls": map[string]any{"enabled": true, "server_name": "example.com", "reality": map[string]any{"enabled": true, "private_key": base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 32))), "short_id": []any{"abcd"}}}}
	profile := Profiles(in, ep)[0].ID
	four, err := Share(in, ep, profile, "node")
	if err != nil {
		t.Fatal(err)
	}
	sixEP, ok := IPv6Endpoint(ep)
	if !ok {
		t.Fatal("missing ipv6 endpoint")
	}
	six, err := Share(in, sixEP, profile, "node")
	if err != nil {
		t.Fatal(err)
	}
	a, _ := url.Parse(four)
	b, _ := url.Parse(six)
	if b.Host != "[2001:db8::1234]:443" || a.User.String() != b.User.String() || a.RawQuery != b.RawQuery || a.Fragment != b.Fragment {
		t.Fatal("IPv6 changed credentials or transport")
	}
	if _, err = Parse(six); err != nil {
		t.Fatal("client URI parse", err)
	}
	if ep.Host != "192.0.2.1" {
		t.Fatal("original endpoint changed")
	}
	for _, host := range []string{"", "192.0.2.1", "::ffff:192.0.2.1", "::", "::1", "fe80::1", "fd00::1", "example.com"} {
		bad := ep
		bad.IPv6 = host
		if _, ok = IPv6Endpoint(bad); ok {
			t.Fatalf("invalid IPv6 accepted: %s", host)
		}
	}
	ep.Verified = false
	if _, ok = IPv6Endpoint(ep); ok {
		t.Fatal("unverified endpoint accepted")
	}
}
