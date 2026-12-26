package control

import (
	"fmt"
	"sort"
	"strings"
	"tzsingbox/internal/model"
)

// InboundBindingInfo describes a concrete inbound identity bound to an outbound.
type InboundBindingInfo struct {
	InboundTag string `json:"inbound_tag"`
	AuthID     string `json:"auth_id,omitempty"`
	AuthName   string `json:"auth_name,omitempty"`
	NodeTag    string `json:"node_tag"`
}

// RouteHealthReport summarizes legacy selector wrappers, duplicate rules, and outbound bindings.
type RouteHealthReport struct {
	NeedsNormalize      bool                            `json:"needs_normalize"`
	DuplicateRuleCount  int                             `json:"duplicate_rule_count"`
	LegacySelectorCount int                             `json:"legacy_selector_count"`
	DetourChainCount    int                             `json:"detour_chain_count"`
	LegacySelectors     []string                        `json:"legacy_selectors"`
	OutboundBindings    map[string][]InboundBindingInfo `json:"outbound_bindings"`
}

func isLegacySelector(o map[string]any) bool {
	if text(o["type"]) != "selector" {
		return false
	}
	tag := text(o["tag"])
	members := array(o["outbounds"])
	return strings.HasPrefix(tag, "sbbot-user-") || len(members) == 1
}

// resolveSelectorTarget unwraps single-target / sbbot-user-* selector wrappers to their concrete outbound tag.
func resolveSelectorTarget(outsByTag map[string]map[string]any, tag string) string {
	seen := map[string]bool{}
	cur := tag
	for cur != "" && !seen[cur] {
		seen[cur] = true
		o := outsByTag[cur]
		if o == nil {
			return cur
		}
		if text(o["type"]) == "selector" {
			members := array(o["outbounds"])
			if len(members) == 1 {
				cur = text(members[0])
				continue
			}
			if def := text(o["default"]); def != "" {
				cur = def
				continue
			}
		}
		return cur
	}
	return cur
}

func ruleSingleInbound(r map[string]any) (string, bool) {
	if s := text(r["inbound"]); s != "" {
		return s, true
	}
	arr := array(r["inbound"])
	if len(arr) == 1 && text(arr[0]) != "" {
		return text(arr[0]), true
	}
	return "", false
}

func ruleSingleAuthUser(r map[string]any) (string, bool) {
	if s := text(r["auth_user"]); s != "" {
		return s, true
	}
	arr := array(r["auth_user"])
	if len(arr) == 1 && text(arr[0]) != "" {
		return text(arr[0]), true
	}
	return "", false
}

func isSimpleUserRouteRule(r map[string]any) (inboundTag, authUser, outboundTag string, ok bool) {
	if r["invert"] == true || text(r["type"]) == "logical" {
		return "", "", "", false
	}
	action := text(r["action"])
	if action != "" && action != "route" {
		return "", "", "", false
	}
	ob := text(r["outbound"])
	if ob == "" {
		return "", "", "", false
	}
	// Ensure no extra destination/protocol predicates are present (only inbound, auth_user, action, outbound).
	for k := range r {
		if k != "inbound" && k != "auth_user" && k != "action" && k != "outbound" {
			return "", "", "", false
		}
	}
	inTag, ok1 := ruleSingleInbound(r)
	uName, ok2 := ruleSingleAuthUser(r)
	if !ok1 || !ok2 {
		return "", "", "", false
	}
	return inTag, uName, ob, true
}

func indexInboundUsers(config map[string]any) map[string]InboundBindingInfo {
	// Key: inboundTag + "\x00" + authName
	idx := map[string]InboundBindingInfo{}
	for _, v := range array(config["inbounds"]) {
		in := object(v)
		inTag := text(in["tag"])
		inType := text(in["type"])
		for _, uv := range array(in["users"]) {
			u := object(uv)
			aname := userName(u)
			if aname == "" {
				continue
			}
			aid := model.AuthID(aname)
			if inType == "vless" && uuid(text(u["uuid"])) {
				aid = model.UUIDAuthID(text(u["uuid"]))
			}
			idx[inTag+"\x00"+aname] = InboundBindingInfo{
				InboundTag: inTag,
				AuthID:     aid,
				AuthName:   aname,
				NodeTag:    model.IdentityName(inTag, aid),
			}
		}
	}
	return idx
}

// AnalyzeRouteHealth inspects the sing-box config for duplicate user rules, legacy selectors,
// nested detours, and computes accurate 1-to-1 effective outbound bindings.
func AnalyzeRouteHealth(config map[string]any) RouteHealthReport {
	rep := RouteHealthReport{
		LegacySelectors:  []string{},
		OutboundBindings: map[string][]InboundBindingInfo{},
	}
	outsByTag := map[string]map[string]any{}
	for _, v := range array(config["outbounds"]) {
		o := object(v)
		tag := text(o["tag"])
		if tag == "" {
			continue
		}
		outsByTag[tag] = o
		if isLegacySelector(o) {
			rep.LegacySelectorCount++
			rep.LegacySelectors = append(rep.LegacySelectors, tag)
		}
		if text(o["detour"]) != "" {
			rep.DetourChainCount++
		}
	}
	userIdx := indexInboundUsers(config)
	seenEffective := map[string]string{} // "in\x00user" -> effective outbound tag
	for _, rv := range array(object(config["route"])["rules"]) {
		r := object(rv)
		inTag, uName, ob, ok := isSimpleUserRouteRule(r)
		if !ok {
			continue
		}
		key := inTag + "\x00" + uName
		resolved := resolveSelectorTarget(outsByTag, ob)
		if _, exists := seenEffective[key]; exists {
			rep.DuplicateRuleCount++
			continue
		}
		seenEffective[key] = resolved
		if info, found := userIdx[key]; found {
			rep.OutboundBindings[resolved] = append(rep.OutboundBindings[resolved], info)
		}
	}
	for tag := range rep.OutboundBindings {
		sort.Slice(rep.OutboundBindings[tag], func(i, j int) bool {
			return rep.OutboundBindings[tag][i].AuthName < rep.OutboundBindings[tag][j].AuthName
		})
	}
	rep.NeedsNormalize = rep.DuplicateRuleCount > 0 || rep.LegacySelectorCount > 0 || rep.DetourChainCount > 0
	return rep
}

// NormalizeRoutes cleanly converts all user routes into the strict binary model:
// - Unwraps single-target / sbbot-user-* selector wrappers to their real actual outbound
// - Deduplicates per-(inbound, auth_user) rules keeping strictly the first effective route
// - Strips nested detour chains on actual relay outbounds
// - Removes orphaned sbbot-user-* selector outbounds
// Existing UUIDs, ports, TLS/Reality keys, and reject/block rules remain untouched.
func NormalizeRoutes(raw []byte) ([]byte, map[string]any, error) {
	c := candidateMap(raw)
	if c == nil {
		return nil, nil, ErrScope
	}
	outsByTag := map[string]map[string]any{}
	for _, v := range array(c["outbounds"]) {
		o := object(v)
		if tag := text(o["tag"]); tag != "" {
			outsByTag[tag] = o
		}
	}

	unwrappedCount := 0
	removedDupRules := 0
	detoursRemoved := 0
	seenUser := map[string]bool{}

	route := object(c["route"])
	newRules := []any{}
	for _, rv := range array(route["rules"]) {
		r := object(rv)
		inTag, uName, ob, ok := isSimpleUserRouteRule(r)
		if !ok {
			// Also unwrap legacy selector inside non-user rules if pointing to sbbot-user-*.
			if ob2 := text(r["outbound"]); ob2 != "" {
				if target := outsByTag[ob2]; target != nil && isLegacySelector(target) {
					resolved := resolveSelectorTarget(outsByTag, ob2)
					if resolved != "" && resolved != ob2 && outsByTag[resolved] != nil {
						r["outbound"] = resolved
						unwrappedCount++
					}
				}
			}
			newRules = append(newRules, rv)
			continue
		}
		key := inTag + "\x00" + uName
		if seenUser[key] {
			removedDupRules++
			continue
		}
		seenUser[key] = true
		resolved := resolveSelectorTarget(outsByTag, ob)
		if resolved != ob && resolved != "" && outsByTag[resolved] != nil {
			unwrappedCount++
			ob = resolved
		}
		// Keep clean canonical single-rule format.
		newRules = append(newRules, map[string]any{
			"inbound":   []any{inTag},
			"auth_user": []any{uName},
			"action":    "route",
			"outbound":  ob,
		})
	}
	if _, hasRules := route["rules"]; hasRules {
		route["rules"] = newRules
		c["route"] = route
	}

	// Strip nested detours (no relay-over-relay) and drop unreferenced legacy selectors.
	keptOuts := []any{}
	removedSelectors := []string{}
	for _, v := range array(c["outbounds"]) {
		o := object(v)
		tag := text(o["tag"])
		if isLegacySelector(o) && len(outboundRefs(c, tag)) == 0 {
			removedSelectors = append(removedSelectors, tag)
			continue
		}
		kind, _ := model.OutboundType(text(o["type"]))
		if kind == "actual" && text(o["detour"]) != "" {
			delete(o, "detour")
			detoursRemoved++
		}
		keptOuts = append(keptOuts, o)
	}
	c["outbounds"] = keptOuts

	candidate := configBytes(c)
	changed := removedDupRules > 0 || unwrappedCount > 0 || len(removedSelectors) > 0 || detoursRemoved > 0
	return candidate, map[string]any{
		"changed":                 changed,
		"normalized_users":        len(seenUser),
		"unwrapped_selectors":     unwrappedCount,
		"removed_duplicate_rules": removedDupRules,
		"removed_selectors":       removedSelectors,
		"removed_detours":         detoursRemoved,
	}, nil
}

// RebindIdentityBinary replaces all exclusive route rules for (inbound, auth_user) with ONE
// clean binary route rule pointing either to "direct" or to a single actual relay outbound.
// Optionally inserts newOutbound atomically in the same candidate config.
func RebindIdentityBinary(raw []byte, tag, authID, outboundTag string, newOutbound map[string]any) ([]byte, error) {
	c := candidateMap(raw)
	if c == nil {
		return nil, ErrScope
	}
	u, err := identityUser(c, tag, authID)
	if err != nil {
		return nil, err
	}
	uName := text(u["name"])

	if newOutbound != nil {
		newTag := text(newOutbound["tag"])
		if newTag == "" || newTag == "direct" {
			return nil, fmt.Errorf("新建出站缺少有效 Tag")
		}
		if collectAllConfigTags(c)[newTag] {
			return nil, fmt.Errorf("出站 Tag %q 已存在", newTag)
		}
		kind, _ := model.OutboundType(text(newOutbound["type"]))
		if kind != "actual" || !safeOutbound(newOutbound) {
			return nil, ErrLink
		}
		c["outbounds"] = append(array(c["outbounds"]), newOutbound)
		outboundTag = newTag
	}

	if outboundTag == "" {
		outboundTag = "direct"
	}
	// Verify target outbound exists and is direct or an actual relay (never a selector/urltest wrapper).
	targetObj := findOutbound(c, outboundTag)
	if targetObj == nil {
		return nil, fmt.Errorf("目标出站 %q 不存在", outboundTag)
	}
	targetKind, _ := model.OutboundType(text(targetObj["type"]))
	if targetKind != "actual" {
		return nil, fmt.Errorf("严禁绑定到逻辑包装出站（%s），请选择直连或实际中转出站", text(targetObj["type"]))
	}
	if text(targetObj["detour"]) != "" {
		return nil, fmt.Errorf("禁止中转套中转：所选出站包含嵌套 detour")
	}

	route := object(c["route"])
	rules := array(route["rules"])
	kept := []any{}
	insertPos := -1
	for _, rv := range rules {
		r := object(rv)
		// Preserve reject (disabled) rules intact.
		if text(r["action"]) == "reject" {
			if insertPos < 0 && len(r) == 2 && string(canonical(r["inbound"])) == string(canonical([]string{tag})) {
				insertPos = len(kept)
			}
			kept = append(kept, rv)
			continue
		}
		// Drop all existing exclusive route rules for this (inbound, auth_user).
		if inTag, un, _, ok := isSimpleUserRouteRule(r); ok && inTag == tag && un == uName {
			if insertPos < 0 {
				insertPos = len(kept)
			}
			continue
		}
		kept = append(kept, rv)
	}
	newRule := map[string]any{
		"inbound":   []any{tag},
		"auth_user": []any{uName},
		"action":    "route",
		"outbound":  outboundTag,
	}
	if insertPos < 0 || insertPos > len(kept) {
		insertPos = len(kept)
	}
	finalRules := append([]any{}, kept[:insertPos]...)
	finalRules = append(finalRules, newRule)
	finalRules = append(finalRules, kept[insertPos:]...)
	route["rules"] = finalRules
	c["route"] = route

	// Clean any newly orphaned legacy sbbot-user-* selectors.
	keptOuts := []any{}
	for _, v := range array(c["outbounds"]) {
		o := object(v)
		if isLegacySelector(o) && len(outboundRefs(c, text(o["tag"]))) == 0 {
			continue
		}
		keptOuts = append(keptOuts, o)
	}
	c["outbounds"] = keptOuts
	return configBytes(c), nil
}

// DeleteOutboundsCascade atomically deletes one or more actual relay outbounds and disposes
// of all referenced inbound identities according to strategy:
//   - "to_direct": rebind referenced inbounds to "direct"
//   - "migrate": rebind referenced inbounds to migrateTo
//   - "delete_inbounds": delete referenced inbound user entries and their route rules
func DeleteOutboundsCascade(raw []byte, tags []string, strategy, migrateTo string) ([]byte, map[string]any, error) {
	if len(tags) == 0 {
		return nil, nil, fmt.Errorf("请至少选择一个出站")
	}
	if strategy == "" {
		strategy = "to_direct"
	}
	if strategy != "to_direct" && strategy != "migrate" && strategy != "delete_inbounds" {
		return nil, nil, fmt.Errorf("不支持的关联入站处置策略：%s", strategy)
	}

	c := candidateMap(raw)
	if c == nil {
		return nil, nil, ErrScope
	}
	delSet := map[string]bool{}
	skippedTags := []string{}
	seenInput := map[string]bool{}
	for _, t := range tags {
		t = strings.TrimSpace(t)
		if t == "" || seenInput[t] {
			continue
		}
		seenInput[t] = true
		o := findOutbound(c, t)
		if o == nil {
			// Idempotent: already deleted in a previous request or retry.
			skippedTags = append(skippedTags, t)
			continue
		}
		if text(o["type"]) == "direct" || text(o["type"]) == "block" {
			return nil, nil, fmt.Errorf("系统保留出站 %q 不能删除", t)
		}
		kind, _ := model.OutboundType(text(o["type"]))
		if kind != "actual" {
			return nil, nil, fmt.Errorf("逻辑出站 %q 不能直接删除", t)
		}
		delSet[t] = true
	}
	if len(delSet) == 0 {
		if len(skippedTags) > 0 {
			sort.Strings(skippedTags)
			return raw, map[string]any{
				"deleted_tags":      []string{},
				"skipped_tags":      skippedTags,
				"affected_inbounds": []InboundBindingInfo{},
				"affected_count":    0,
				"removed_node_tags": []string{},
				"strategy":          strategy,
				"migrate_to":        migrateTo,
				"changed":           false,
			}, nil
		}
		return nil, nil, fmt.Errorf("未指定有效出站")
	}

	// Validate migrate target if strategy == "migrate".
	if strategy == "migrate" {
		migrateTo = strings.TrimSpace(migrateTo)
		if migrateTo == "" || delSet[migrateTo] {
			return nil, nil, fmt.Errorf("请选择有效的目标备用出站")
		}
		mo := findOutbound(c, migrateTo)
		if mo == nil {
			return nil, nil, fmt.Errorf("目标备用出站 %q 不存在", migrateTo)
		}
		mkind, _ := model.OutboundType(text(mo["type"]))
		if mkind != "actual" {
			return nil, nil, fmt.Errorf("目标备用出站必须为直连或实际中转出站")
		}
	}

	// Build outbound lookup to also catch any legacy sbbot-user-* selector pointing to deleted tags.
	outsByTag := map[string]map[string]any{}
	for _, v := range array(c["outbounds"]) {
		o := object(v)
		if tag := text(o["tag"]); tag != "" {
			outsByTag[tag] = o
		}
	}
	isTargetDeleted := func(obTag string) bool {
		if delSet[obTag] {
			return true
		}
		resolved := resolveSelectorTarget(outsByTag, obTag)
		return delSet[resolved]
	}

	// Find affected (inbound, auth_user) identities and rewrite/remove rules.
	userIdx := indexInboundUsers(c)
	affectedKeys := map[string]bool{}
	affectedUsers := []InboundBindingInfo{}
	seenUserRoute := map[string]bool{}

	route := object(c["route"])
	newRules := []any{}
	for _, rv := range array(route["rules"]) {
		r := object(rv)
		inTag, uName, ob, isUserRule := isSimpleUserRouteRule(r)
		if isUserRule {
			key := inTag + "\x00" + uName
			if isTargetDeleted(ob) {
				if !affectedKeys[key] {
					affectedKeys[key] = true
					if info, ok := userIdx[key]; ok {
						affectedUsers = append(affectedUsers, info)
					}
				}
				if strategy == "delete_inbounds" {
					continue
				}
				if seenUserRoute[key] {
					continue
				}
				seenUserRoute[key] = true
				target := "direct"
				if strategy == "migrate" {
					target = migrateTo
				}
				newRules = append(newRules, map[string]any{
					"inbound":   []any{inTag},
					"auth_user": []any{uName},
					"action":    "route",
					"outbound":  target,
				})
				continue
			}
			// If this user is being deleted via another matching rule, skip remaining rules too.
			if strategy == "delete_inbounds" && affectedKeys[key] {
				continue
			}
			if seenUserRoute[key] {
				continue
			}
			seenUserRoute[key] = true
			newRules = append(newRules, rv)
			continue
		}
		// Non-user rule referencing deleted outbound -> rewrite or drop safely.
		if ob2 := text(r["outbound"]); ob2 != "" && isTargetDeleted(ob2) {
			if strategy == "migrate" {
				r["outbound"] = migrateTo
				newRules = append(newRules, r)
			} else {
				r["outbound"] = "direct"
				newRules = append(newRules, r)
			}
			continue
		}
		newRules = append(newRules, rv)
	}

	// If strategy == "delete_inbounds", remove second-pass rules & inbound users & stats users.
	removedNames := map[string]bool{}
	removedNodeTags := []string{}
	if strategy == "delete_inbounds" && len(affectedKeys) > 0 {
		// Remove any remaining rules (including reject/disabled rules) for deleted auth_users.
		cleanedRules := []any{}
		for _, rv := range newRules {
			r := object(rv)
			inTag, ok1 := ruleSingleInbound(r)
			uName, ok2 := ruleSingleAuthUser(r)
			if ok1 && ok2 && affectedKeys[inTag+"\x00"+uName] {
				continue
			}
			cleanedRules = append(cleanedRules, rv)
		}
		newRules = cleanedRules

		for _, iv := range array(c["inbounds"]) {
			in := object(iv)
			inTag := text(in["tag"])
			users := array(in["users"])
			if len(users) == 0 {
				continue
			}
			keptUsers := []any{}
			for _, uv := range users {
				u := object(uv)
				un := userName(u)
				if affectedKeys[inTag+"\x00"+un] {
					removedNames[un] = true
					if info, ok := userIdx[inTag+"\x00"+un]; ok {
						removedNodeTags = append(removedNodeTags, info.NodeTag)
					}
					continue
				}
				keptUsers = append(keptUsers, uv)
			}
			in["users"] = keptUsers
		}
		stats := object(object(object(c["experimental"])["v2ray_api"])["stats"])
		if _, ok := stats["users"]; ok {
			keptStats := []any{}
			for _, sv := range array(stats["users"]) {
				if !removedNames[text(sv)] {
					keptStats = append(keptStats, sv)
				}
			}
			stats["users"] = keptStats
		}
	}

	if _, hasRules := route["rules"]; hasRules {
		route["rules"] = newRules
		c["route"] = route
	}
	if routeFinal := text(route["final"]); isTargetDeleted(routeFinal) {
		if strategy == "migrate" {
			route["final"] = migrateTo
		} else {
			route["final"] = "direct"
		}
		c["route"] = route
	}

	// Remove deleted outbounds and any legacy selector wrapping them.
	deletedTags := []string{}
	keptOuts := []any{}
	for _, v := range array(c["outbounds"]) {
		o := object(v)
		tag := text(o["tag"])
		if delSet[tag] {
			deletedTags = append(deletedTags, tag)
			continue
		}
		if isLegacySelector(o) && isTargetDeleted(tag) {
			continue
		}
		keptOuts = append(keptOuts, o)
	}
	c["outbounds"] = keptOuts
	sort.Strings(deletedTags)
	sort.Strings(skippedTags)

	return configBytes(c), map[string]any{
		"deleted_tags":      deletedTags,
		"skipped_tags":      skippedTags,
		"affected_inbounds": affectedUsers,
		"affected_count":    len(affectedUsers),
		"removed_node_tags": removedNodeTags,
		"strategy":          strategy,
		"migrate_to":        migrateTo,
		"changed":           true,
	}, nil
}
