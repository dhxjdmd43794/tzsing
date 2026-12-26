package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// ParsedLinkPreview holds structured, editable preview data for the inline outbound creator.
type ParsedLinkPreview struct {
	Protocol        string `json:"protocol"`
	Server          string `json:"server"`
	Port            int    `json:"port"`
	Username        string `json:"username,omitempty"`
	HasPassword     bool   `json:"has_password"`
	Method          string `json:"method,omitempty"`
	TLS             bool   `json:"tls"`
	SNI             string `json:"sni,omitempty"`
	ALPN            string `json:"alpn,omitempty"`
	Transport       string `json:"transport"`
	Security        string `json:"security"`
	Remark          string `json:"remark,omitempty"`
	SuggestedName   string `json:"suggested_name"`
	SuggestedTag    string `json:"suggested_tag"`
	TagConflict     bool   `json:"tag_conflict"`
	CongestionCtrl  string `json:"congestion_control,omitempty"`
	Flow            string `json:"flow,omitempty"`
	DefaultProtocol string `json:"default_protocol,omitempty"`
}

var nonTagChars = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func sanitizeTagPart(s string) string {
	s = strings.TrimSpace(s)
	s = nonTagChars.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-._")
	if len(s) > 48 {
		s = s[:48]
	}
	return strings.ToLower(s)
}

func suggestOutboundTag(proto, host string, port int, remark string, existing map[string]bool) string {
	base := sanitizeTagPart(remark)
	if base == "" {
		hp := strings.ReplaceAll(strings.ReplaceAll(host, ":", "-"), ".", "-")
		base = sanitizeTagPart(fmt.Sprintf("%s-%s-%d", proto, hp, port))
	}
	if base == "" {
		base = "relay-out"
	}
	if !existing[base] {
		return base
	}
	for i := 2; i < 1000; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !existing[cand] {
			return cand
		}
	}
	return base + "-x"
}

// ParseFlexible parses standard proxy URIs (socks/socks5/http/https/vless/vmess/trojan/ss/hysteria2/hy2/tuic),
// Base64-wrapped URIs, and residential proxy shorthand (ip:port:user:pass, user:pass@ip:port, ip:port).
func ParseFlexible(raw, defaultProto string) (*Link, string, error) {
	raw = strings.TrimSpace(raw)
	// Strip surrounding quotes and take first non-empty line if multiline pasted.
	if strings.ContainsAny(raw, "\r\n") {
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				raw = line
				break
			}
		}
	}
	raw = strings.Trim(raw, `"'`)
	if raw == "" || len(raw) > 16<<10 {
		return nil, "", ErrLink
	}
	// Try whole-string Base64 unwrap if no scheme and no colon-port.
	if !strings.Contains(raw, "://") && !strings.Contains(raw, ":") && len(raw) >= 12 {
		if b, err := decode64(raw); err == nil {
			dec := strings.TrimSpace(string(b))
			if strings.Contains(dec, "://") {
				raw = dec
			}
		}
	}

	proto := strings.ToLower(strings.TrimSpace(defaultProto))
	if proto != "http" && proto != "https" {
		proto = "socks"
	}

	// Handle residential / dedicated proxy shorthand without scheme:
	// 1. user:pass@ip:port
	// 2. ip:port:user:pass
	// 3. ip:port
	if !strings.Contains(raw, "://") {
		remark := ""
		if idx := strings.Index(raw, "#"); idx >= 0 {
			remark = decodeRemark(raw[idx+1:])
			raw = strings.TrimSpace(raw[:idx])
		}
		if at := strings.LastIndex(raw, "@"); at > 0 {
			cred, ep := raw[:at], raw[at+1:]
			user, pass, ok := strings.Cut(cred, ":")
			if !ok {
				return nil, "", ErrLink
			}
			host, portStr, err := net.SplitHostPort(ep)
			if err != nil {
				return nil, "", ErrLink
			}
			port, err := strconv.Atoi(portStr)
			if err != nil || !validHost(host) || port < 1 || port > 65535 {
				return nil, "", ErrLink
			}
			opts := url.Values{}
			kind := proto
			if proto == "https" {
				kind = "http"
				opts.Set("security", "tls")
			}
			return &Link{kind: kind, host: host, port: port, username: unescapeSoft(user), secret: unescapeSoft(pass), options: opts}, remark, nil
		}
		// Check ip:port or ip:port:user:pass (only when not raw IPv6 without brackets).
		parts := strings.Split(raw, ":")
		if len(parts) == 2 {
			host := strings.TrimSpace(parts[0])
			port, err := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err == nil && validHost(host) && port >= 1 && port <= 65535 {
				opts := url.Values{}
				kind := proto
				if proto == "https" {
					kind = "http"
					opts.Set("security", "tls")
				}
				return &Link{kind: kind, host: host, port: port, options: opts}, remark, nil
			}
		} else if len(parts) >= 4 {
			host := strings.TrimSpace(parts[0])
			port, err := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err == nil && validHost(host) && port >= 1 && port <= 65535 {
				user := unescapeSoft(parts[2])
				pass := unescapeSoft(strings.Join(parts[3:], ":"))
				opts := url.Values{}
				kind := proto
				if proto == "https" {
					kind = "http"
					opts.Set("security", "tls")
				}
				return &Link{kind: kind, host: host, port: port, username: user, secret: pass, options: opts}, remark, nil
			}
		}
		return nil, "", ErrLink
	}

	// Extract fragment remark before parsing.
	remark := ""
	withoutFrag := raw
	if idx := strings.Index(raw, "#"); idx >= 0 {
		remark = decodeRemark(raw[idx+1:])
		withoutFrag = raw[:idx]
	}

	lower := strings.ToLower(withoutFrag)
	// Handle vmess:// with ps remark extraction.
	if strings.HasPrefix(lower, "vmess://") {
		payload := withoutFrag[len("vmess://"):]
		l, rem, err := parseVMessFlexible(payload)
		if err != nil {
			return nil, "", err
		}
		if remark == "" {
			remark = rem
		}
		return l, remark, nil
	}

	// Handle tuic:// URI natively.
	if strings.HasPrefix(lower, "tuic://") {
		l, err := parseTUIC(withoutFrag)
		if err != nil {
			return nil, "", err
		}
		return l, remark, nil
	}

	// Handle ss://<base64(method:pass@host:port)> legacy single-chunk format.
	if strings.HasPrefix(lower, "ss://") && !strings.Contains(withoutFrag[5:], "@") {
		b, err := decode64(strings.TrimSuffix(withoutFrag[5:], "/"))
		if err == nil && strings.Contains(string(b), "@") {
			withoutFrag = "ss://" + string(b)
		}
	}

	// Handle socks5h:// -> socks5:// and socks:// base64 userinfo (Shadowrocket style socks://<base64>).
	if strings.HasPrefix(lower, "socks5h://") {
		withoutFrag = "socks5://" + withoutFrag[len("socks5h://"):]
	} else if strings.HasPrefix(lower, "socks://") && !strings.Contains(withoutFrag[8:], ":") {
		if b, err := decode64(strings.TrimSuffix(withoutFrag[8:], "/")); err == nil && strings.Contains(string(b), ":") {
			dec := strings.TrimSpace(string(b))
			if strings.Contains(dec, "@") {
				withoutFrag = "socks5://" + dec
			} else {
				withoutFrag = "socks5://" + dec
			}
		}
	}

	// Try strict Parse first.
	if l, err := Parse(withoutFrag); err == nil {
		return l, remark, nil
	}

	// Relaxed standard URI fallback (e.g. vless/trojan/hy2 with extra benign query params like allowInsecure=0, sni, pbk, sid, ws path).
	u, err := url.Parse(withoutFrag)
	if err != nil || u.Hostname() == "" {
		return nil, "", ErrLink
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "socks5", "socks5h":
		scheme = "socks"
	case "hy2":
		scheme = "hysteria2"
	case "https":
		scheme = "http"
	}
	switch scheme {
	case "socks", "http", "ss", "vless", "trojan", "anytls", "hysteria2":
	default:
		return nil, "", ErrLink
	}
	port, _ := strconv.Atoi(u.Port())
	if u.Port() == "" {
		if scheme == "http" && strings.ToLower(u.Scheme) == "http" {
			port = 80
		} else {
			port = 443
		}
	}
	if !validHost(u.Hostname()) || port < 1 || port > 65535 {
		return nil, "", ErrLink
	}
	q := u.Query()
	cleanOpts := url.Values{}
	for _, k := range []string{"type", "security", "sni", "alpn", "fp", "pbk", "sid", "flow", "encryption", "obfs", "obfs-password", "host", "path", "serviceName"} {
		if v := strings.TrimSpace(q.Get(k)); v != "" {
			cleanOpts.Set(k, v)
		}
	}
	if strings.ToLower(u.Scheme) == "https" {
		cleanOpts.Set("security", "tls")
	}
	l := &Link{kind: scheme, host: u.Hostname(), port: port, options: cleanOpts}
	if u.User != nil {
		l.username = u.User.Username()
		l.secret, _ = u.User.Password()
	}
	switch scheme {
	case "vless":
		if !uuid(l.username) {
			return nil, "", ErrLink
		}
		l.secret = l.username
		l.username = ""
	case "trojan", "anytls":
		if l.username == "" {
			return nil, "", ErrLink
		}
		l.secret = l.username
		l.username = ""
	case "hysteria2":
		if u.User == nil {
			return nil, "", ErrLink
		}
		l.secret = l.username
		if p, ok := u.User.Password(); ok {
			l.secret += ":" + p
		}
		l.username = ""
		if l.secret == "" {
			return nil, "", ErrLink
		}
	case "ss":
		if u.User == nil {
			return nil, "", ErrLink
		}
		if _, ok := u.User.Password(); !ok {
			b, e := decode64(l.username)
			if e != nil {
				return nil, "", ErrLink
			}
			l.method, l.secret, _ = strings.Cut(string(b), ":")
		} else {
			l.method = l.username
		}
		if l.method == "" || l.secret == "" {
			return nil, "", ErrLink
		}
	}
	return l, remark, nil
}

func parseTUIC(raw string) (*Link, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return nil, ErrLink
	}
	id := u.User.Username()
	pass, _ := u.User.Password()
	if !uuid(id) {
		return nil, ErrLink
	}
	port, _ := strconv.Atoi(u.Port())
	if u.Port() == "" {
		port = 443
	}
	if !validHost(u.Hostname()) || port < 1 || port > 65535 {
		return nil, ErrLink
	}
	q := u.Query()
	opts := url.Values{}
	opts.Set("security", "tls")
	for _, k := range []string{"sni", "alpn", "congestion_control", "udp_relay_mode"} {
		if v := strings.TrimSpace(q.Get(k)); v != "" {
			opts.Set(k, v)
		}
	}
	if opts.Get("congestion_control") == "" {
		opts.Set("congestion_control", "bbr")
	}
	return &Link{kind: "tuic", host: u.Hostname(), port: port, username: id, secret: pass, options: opts}, nil
}

func parseVMessFlexible(raw string) (*Link, string, error) {
	b, err := decode64(strings.TrimSpace(raw))
	if err != nil {
		return nil, "", ErrLink
	}
	var v map[string]json.RawMessage
	if json.Unmarshal(b, &v) != nil {
		return nil, "", ErrLink
	}
	get := func(k string) string {
		var s string
		if json.Unmarshal(v[k], &s) == nil {
			return strings.TrimSpace(s)
		}
		var n json.Number
		if json.Unmarshal(v[k], &n) == nil {
			return string(n)
		}
		return ""
	}
	port, _ := strconv.Atoi(get("port"))
	if !validHost(get("add")) || port < 1 || port > 65535 || !uuid(get("id")) {
		return nil, "", ErrLink
	}
	netType := get("net")
	if netType == "" {
		netType = "tcp"
	}
	opts := url.Values{"security": {get("tls")}, "type": {netType}, "sni": {get("sni")}, "alpn": {get("alpn")}, "fp": {get("fp")}, "host": {get("host")}, "path": {get("path")}}
	return &Link{kind: "vmess", host: get("add"), port: port, secret: get("id"), method: get("scy"), options: opts}, get("ps"), nil
}

func decodeRemark(raw string) string {
	s, err := url.QueryUnescape(raw)
	if err != nil {
		s = raw
	}
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if !unicode.IsControl(r) {
			b.WriteRune(r)
		}
	}
	res := strings.TrimSpace(b.String())
	if len([]rune(res)) > 80 {
		res = string([]rune(res)[:80])
	}
	return res
}

func unescapeSoft(s string) string {
	if u, err := url.QueryUnescape(s); err == nil {
		return u
	}
	return s
}

// OutboundFlexible converts any Link (including TUIC and WS/gRPC transports) to a safe sing-box outbound.
func (l *Link) OutboundFlexible(tag string) (map[string]any, error) {
	if l.kind == "tuic" {
		sni := l.options.Get("sni")
		if sni == "" && net.ParseIP(l.host) == nil {
			sni = l.host
		}
		tls := map[string]any{"enabled": true}
		if sni != "" {
			tls["server_name"] = sni
		}
		if a := l.options.Get("alpn"); a != "" {
			tls["alpn"] = strings.Split(a, ",")
		}
		cc := l.options.Get("congestion_control")
		if cc == "" {
			cc = "bbr"
		}
		o := map[string]any{
			"type":               "tuic",
			"tag":                tag,
			"server":             l.host,
			"server_port":        l.port,
			"uuid":               l.username,
			"password":           l.secret,
			"congestion_control": cc,
			"tls":                tls,
		}
		return o, nil
	}
	o, err := l.Outbound(tag)
	if err != nil {
		return nil, err
	}
	// Attach WebSocket or gRPC transport if parsed from VLESS/VMess/Trojan link.
	switch strings.ToLower(l.options.Get("type")) {
	case "ws":
		tr := map[string]any{"type": "ws"}
		if p := l.options.Get("path"); p != "" {
			tr["path"] = p
		}
		if h := l.options.Get("host"); h != "" {
			tr["headers"] = map[string]any{"Host": h}
		}
		o["transport"] = tr
	case "grpc":
		tr := map[string]any{"type": "grpc"}
		if sn := l.options.Get("serviceName"); sn != "" {
			tr["service_name"] = sn
		}
		o["transport"] = tr
	}
	return o, nil
}

// DetailedPreview builds the UI-ready editable preview for inline outbound creation.
func (l *Link) DetailedPreview(remark string, existingTags map[string]bool) ParsedLinkPreview {
	proto := l.kind
	if proto == "ss" {
		proto = "shadowsocks"
	}
	if proto == "http" && l.options.Get("security") == "tls" {
		proto = "https"
	}
	sec := l.options.Get("security")
	tlsOn := sec == "tls" || sec == "reality" || l.kind == "trojan" || l.kind == "hysteria2" || l.kind == "tuic" || l.kind == "anytls"
	if sec == "" {
		if tlsOn {
			sec = "tls"
		} else {
			sec = "none"
		}
	}
	tr := l.options.Get("type")
	if tr == "" {
		if l.kind == "hysteria2" || l.kind == "tuic" {
			tr = "quic"
		} else {
			tr = "tcp"
		}
	}
	sni := l.options.Get("sni")
	if sni == "" && tlsOn && net.ParseIP(l.host) == nil {
		sni = l.host
	}
	suggName := remark
	if suggName == "" {
		suggName = fmt.Sprintf("%s · %s:%d", strings.ToUpper(proto), l.host, l.port)
	}
	suggTag := suggestOutboundTag(proto, l.host, l.port, remark, existingTags)
	return ParsedLinkPreview{
		Protocol:       proto,
		Server:         l.host,
		Port:           l.port,
		Username:       l.username,
		HasPassword:    l.secret != "",
		Method:         l.method,
		TLS:            tlsOn,
		SNI:            sni,
		ALPN:           l.options.Get("alpn"),
		Transport:      tr,
		Security:       sec,
		Remark:         remark,
		SuggestedName:  suggName,
		SuggestedTag:   suggTag,
		TagConflict:    existingTags[suggTag],
		CongestionCtrl: l.options.Get("congestion_control"),
		Flow:           l.options.Get("flow"),
	}
}

func collectAllConfigTags(config map[string]any) map[string]bool {
	tags := map[string]bool{}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if t := text(x["tag"]); t != "" {
				tags[t] = true
			}
			for _, val := range x {
				walk(val)
			}
		case []any:
			for _, val := range x {
				walk(val)
			}
		}
	}
	walk(config)
	return tags
}

// ParseLinkPreviewForConfig parses a link and checks tag collisions against the current sing-box config.
func ParseLinkPreviewForConfig(rawConfig []byte, link, defaultProto, customTag string) (ParsedLinkPreview, error) {
	l, remark, err := ParseFlexible(link, defaultProto)
	if err != nil {
		return ParsedLinkPreview{}, err
	}
	cfg := candidateMap(rawConfig)
	existing := collectAllConfigTags(cfg)
	prev := l.DetailedPreview(remark, existing)
	if strings.TrimSpace(customTag) != "" {
		prev.SuggestedTag = strings.TrimSpace(customTag)
		prev.TagConflict = existing[prev.SuggestedTag]
	}
	// Validate outbound generation succeeds cleanly.
	if _, err := l.OutboundFlexible(prev.SuggestedTag); err != nil {
		return ParsedLinkPreview{}, errors.New("链接参数暂不支持生成安全的 sing-box 出站配置")
	}
	return prev, nil
}
