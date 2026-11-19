package control

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

func isRename(p plan) bool { return p.Action == "auth-name" || p.Action == "outbound-retag" }
func renameOldTag(p plan) string {
	if p.Action == "outbound-retag" {
		return p.RenameFrom
	}
	return ""
}

// Only rewrite schema fields holding references, never arbitrary strings such as
// credentials, hostnames, URLs or display names.
func renameReferences(v any, keys map[string]bool, from, to string) {
	switch x := v.(type) {
	case map[string]any:
		for k, value := range x {
			if keys[k] {
				switch z := value.(type) {
				case string:
					if z == from {
						x[k] = to
					}
				case []any:
					for i, q := range z {
						if s, ok := q.(string); ok && s == from {
							z[i] = to
						}
					}
				}
			}
			renameReferences(value, keys, from, to)
		}
	case []any:
		for _, value := range x {
			renameReferences(value, keys, from, to)
		}
	}
}

var outboundReferenceKeys = map[string]bool{"outbound": true, "final": true, "detour": true, "outbounds": true, "default": true}

func renameOutbound(raw []byte, from, to string) ([]byte, map[string]any, error) {
	c := candidateMap(raw)
	old := findOutbound(c, from)
	if old == nil || from == to || !regexp.MustCompile(`^[a-zA-Z0-9_.@:-]{1,128}$`).MatchString(to) {
		return nil, nil, fmt.Errorf("请输入不同且有效的 TAG（1–128 个字母、数字或 _ . @ : -）")
	}
	// Managed route additions use this prefix to establish exact restore ownership.
	if strings.HasPrefix(from, "tzsing-") || strings.HasPrefix(to, "tzsing-") {
		return nil, nil, fmt.Errorf("tzsing- 为恢复系统保留前缀，请先恢复原出站")
	}
	oldCount, conflicts := 0, 0
	var scan func(any)
	scan = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, v := range x {
				if k == "tag" {
					if text(v) == from {
						oldCount++
					}
					if text(v) == to {
						conflicts++
					}
				}
				scan(v)
			}
		case []any:
			for _, v := range x {
				scan(v)
			}
		}
	}
	scan(c)
	if oldCount != 1 || conflicts != 0 {
		return nil, nil, fmt.Errorf("TAG 不唯一或与现有配置冲突")
	}
	old["tag"] = to
	renameReferences(c, outboundReferenceKeys, from, to)
	return configBytes(c), old, nil
}

func renameAuthUser(raw []byte, tag, id, name string) ([]byte, string, error) {
	if name != strings.TrimSpace(name) || name == "" || !utf8.ValidString(name) || len([]rune(name)) > 128 {
		return nil, "", fmt.Errorf("NAME 必须为 1–128 个有效字符，首尾不能有空格")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return nil, "", fmt.Errorf("NAME 不能包含控制字符")
		}
	}
	c := candidateMap(raw)
	u, e := identityUser(c, tag, id)
	if e != nil {
		return nil, "", e
	}
	old := text(u["name"])
	if name == old {
		return nil, "", fmt.Errorf("NAME 未改变")
	}
	count := 0
	for _, v := range array(c["inbounds"]) {
		for _, v := range array(object(v)["users"]) {
			n := text(object(v)["name"])
			if n == name {
				return nil, "", fmt.Errorf("NAME 已存在")
			}
			if n == old {
				count++
			}
		}
	}
	if count != 1 {
		return nil, "", fmt.Errorf("原 NAME 不唯一，无法安全迁移认证路由")
	}
	// Locate the actual entry: identityUser returns a scoped copy.
	for _, v := range array(findInbound(c, tag)["users"]) {
		if text(object(v)["name"]) == old {
			object(v)["name"] = name
		}
	}
	renameReferences(c["route"], map[string]bool{"auth_user": true}, old, name)
	renameReferences(c["dns"], map[string]bool{"auth_user": true}, old, name)
	renameReferences(object(object(c["experimental"])["v2ray_api"])["stats"], map[string]bool{"users": true}, old, name)
	return configBytes(c), old, nil
}

func renameSnapshot(key string, s Snapshot, original, candidate map[string]any, p plan) (Snapshot, error) {
	// Renaming preserves bindings even when an older snapshot has diverged.
	// Rebase only a matching baseline; retain stale hashes so restore still
	// rejects external conflicts instead of silently trusting them.
	matched := s.BaselineHash == snapshotBaseline(original, s)
	next := s
	next.Rules = array(preciseJSON(documentBytes(s.Rules)))
	if s.Outbound != nil {
		next.Outbound = candidateMap(documentBytes(s.Outbound))
	}
	if p.Action == "outbound-retag" {
		renameReferences(next.Rules, outboundReferenceKeys, p.RenameFrom, p.RenameTo)
		renameReferences(next.Outbound, outboundReferenceKeys, p.RenameFrom, p.RenameTo)
		if text(next.Outbound["tag"]) == p.RenameFrom {
			next.Outbound["tag"] = p.RenameTo
		}
	} else {
		renameReferences(next.Rules, map[string]bool{"auth_user": true}, p.RenameFrom, p.RenameTo)
		var before, after map[string]any
		switch key {
		case identityKey(p.Tag, p.AuthID):
			var err error
			before, err = identityUser(original, p.Tag, p.AuthID)
			if err != nil {
				return s, err
			}
			after, err = identityUser(candidate, p.Tag, p.AuthID)
			if err != nil {
				return s, err
			}
		case p.Tag:
			before, after = findInbound(original, p.Tag), findInbound(candidate, p.Tag)
		}
		if before != nil && s.InboundHash == digest(canonical(before)) {
			next.InboundHash = digest(canonical(after))
		}
	}
	if matched {
		next.BaselineHash = snapshotBaseline(candidate, next)
	}
	return next, nil
}

func statusAuthName(in map[string]any, id string) string {
	if id == "" || text(in["type"]) != "vless" || len(array(in["users"])) != 1 {
		return ""
	}
	return text(object(array(in["users"])[0])["name"])
}
