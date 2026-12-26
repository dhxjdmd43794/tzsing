package server

import (
	"context"
	"net/http"
	"strings"
	"time"
	"tzsingbox/internal/auth"
	"tzsingbox/internal/control"
	"tzsingbox/internal/store"
)

func (a *App) outboundAdmin(w http.ResponseWriter, r *http.Request, u store.User) {
	w.Header().Set("Cache-Control", "no-store")
	if u.Role != "admin" || !a.controlPermission(u, "change") {
		fail(w, 403)
		return
	}
	if a.ControlSocket == "" {
		reply(w, 503, map[string]string{"error": "受限控制服务未配置"})
		return
	}
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(180 * time.Second))
	if r.Method == "GET" {
		out, status := a.hostControl(r.Context(), "outbound-catalog", map[string]string{})
		if status == 200 {
			healthMap, _ := a.DB.ListOutboundHealth(a.ControlServer)
			// Map inbound display names from current views.
			nodeNames := map[string]string{}
			if mviews, err := a.DB.ManagementViews(u); err == nil {
				for _, sv := range mviews {
					if sv.Report == nil {
						continue
					}
					for _, t := range sv.Report.Tags {
						if t.Identity == "inbound" {
							if t.RawTag != "" {
								nodeNames[t.RawTag] = t.Name
							}
							if t.AuthID != "" && t.InboundTag != "" {
								nodeNames["identity:"+t.InboundTag+":"+t.AuthID] = t.Name
							}
						}
					}
				}
			}
			if items, ok := out["items"].([]any); ok {
				activeTags := map[string]bool{}
				for _, v := range items {
					o, ok := v.(map[string]any)
					if !ok {
						continue
					}
					tag, _ := o["tag"].(string)
					if tag != "" {
						activeTags[tag] = true
					}
					o["name"] = a.DB.OutboundDisplayName(a.ControlServer, tag)
					if h, has := healthMap[tag]; has {
						o["health_status"] = h.Status
						o["latency_ms"] = h.LatencyMs
						o["exit_ip"] = h.ExitIP
						o["health_error"] = h.Error
						o["checked_at"] = h.CheckedAt
					} else if proto, _ := o["protocol"].(string); proto == "direct" {
						o["health_status"] = "ok"
					} else {
						o["health_status"] = "unknown"
					}
					ip, _ := o["exit_ip"].(string)
					if !isPublicIP(ip) {
						ip, _ = o["server"].(string)
					}
					if isPublicIP(ip) {
						if rec, found := a.DB.GetGeoIP(ip); found {
							o["country"] = rec.Country
							o["country_code"] = rec.CountryCode
							o["city"] = rec.City
							o["isp"] = rec.ISP
						}
					}
					if rawBindings, ok := o["inbound_bindings"].([]any); ok {
						for _, rb := range rawBindings {
							if bm, ok := rb.(map[string]any); ok {
								nt, _ := bm["node_tag"].(string)
								if nm := nodeNames[nt]; nm != "" {
									bm["display_name"] = nm
								} else if an, _ := bm["auth_name"].(string); an != "" {
									bm["display_name"] = an
								}
							}
						}
					}
				}
				// Prune orphaned outbound_health rows whose outbound was already deleted.
				for htag := range healthMap {
					if !activeTags[htag] {
						_, _ = a.DB.Exec("DELETE FROM outbound_health WHERE server=? AND tag=?", a.ControlServer, htag)
					}
				}
			}
		}
		reply(w, status, out)
		return
	}
	if r.Method != "POST" {
		fail(w, 405)
		return
	}
	var v struct {
		EditVersion     string                      `json:"edit_version"`
		Action          string                      `json:"action"`
		Name            string                      `json:"name"`
		DefaultProtocol string                      `json:"default_protocol,omitempty"`
		Tags            []string                    `json:"tags,omitempty"`
		Strategy        string                      `json:"strategy,omitempty"`
		MigrateTo       string                      `json:"migrate_to,omitempty"`
		Node            control.OutboundNodeRequest `json:"node"`
		Nonce           string                      `json:"nonce"`
	}
	if !read(w, r, &v) {
		return
	}
	if !a.rate("outbounds:"+u.Name, 60) {
		fail(w, 429)
		return
	}
	if v.Action == "parse-link" {
		out, status := a.hostControl(r.Context(), "parse-link", map[string]any{
			"link":             v.Node.Link,
			"default_protocol": firstNonEmpty(v.DefaultProtocol, v.Node.DefaultProtocol),
			"tag":              firstNonEmpty(v.Node.CreateTag, v.Node.Tag),
		})
		reply(w, status, out)
		return
	}
	if v.Action == "test-inline" {
		out, status := a.hostControl(r.Context(), "outbound-test-inline", map[string]any{
			"outbound_node": v.Node,
			"retry":         true,
		})
		if status == 200 {
			if ip, _ := out["ip"].(string); isPublicIP(ip) {
				if rec, ok := a.LookupGeoIP(r.Context(), ip); ok {
					out["country"] = rec.Country
					out["country_code"] = rec.CountryCode
					out["city"] = rec.City
					out["isp"] = rec.ISP
				}
			}
		}
		reply(w, status, out)
		return
	}
	if v.Action == "batch-test" {
		tags := v.Tags
		if len(tags) == 0 {
			if catalog, st := a.hostControl(r.Context(), "outbound-catalog", map[string]string{}); st == 200 {
				if items, ok := catalog["items"].([]any); ok {
					for _, x := range items {
						if m, ok := x.(map[string]any); ok {
							proto, _ := m["protocol"].(string)
							tag, _ := m["tag"].(string)
							if tag != "" && proto != "direct" {
								tags = append(tags, tag)
							}
						}
					}
				}
			}
		}
		jobID := a.startOutboundBatchTest(tags)
		reply(w, 202, map[string]any{"job_id": jobID, "total": len(tags), "state": "running"})
		return
	}
	if v.Action == "normalize-preview" {
		out, status := a.hostControl(r.Context(), "normalize-routes-preview", map[string]any{})
		reply(w, status, out)
		return
	}
	if v.Action == "normalize-apply" {
		out, status := a.hostControl(r.Context(), "normalize-routes-apply", map[string]any{})
		if status == 200 {
			_, _ = a.DB.Exec("INSERT INTO audit(at,name,ip,event) VALUES(?,?,?,?)", time.Now().Unix(), u.Name, "local", "normalize_routes")
		}
		reply(w, status, out)
		return
	}
	if v.Action == "cascade-delete" {
		tags := v.Tags
		if len(tags) == 0 && v.Node.Tag != "" {
			tags = []string{v.Node.Tag}
		}
		reqNode := control.OutboundNodeRequest{
			Tags:      tags,
			Strategy:  firstNonEmpty(v.Strategy, v.Node.Strategy, "to_direct"),
			MigrateTo: firstNonEmpty(v.MigrateTo, v.Node.MigrateTo),
		}
		// Use a detached context so DB cleanup and audit always commit even if a client
		// reconnects while sing-box reloads asynchronously.
		bgCtx, bgCancel := context.WithTimeout(context.WithoutCancel(r.Context()), 60*time.Second)
		defer bgCancel()
		out, status := a.hostControl(bgCtx, "outbound-cascade-apply", map[string]any{"outbound_node": reqNode})
		if status == 200 && out["ok"] == true {
			tx, err := a.DB.Begin()
			if err == nil {
				for _, t := range tags {
					if t = strings.TrimSpace(t); t != "" {
						_, _ = tx.Exec("DELETE FROM outbound_health WHERE server=? AND tag=?", a.ControlServer, t)
					}
				}
				if dtags, ok := out["deleted_tags"].([]any); ok {
					for _, dt := range dtags {
						if tagStr, ok := dt.(string); ok && tagStr != "" {
							_, _ = tx.Exec("DELETE FROM outbound_health WHERE server=? AND tag=?", a.ControlServer, tagStr)
							_, _ = tx.Exec("DELETE FROM nodes WHERE server=? AND tag=?", a.ControlServer, tagStr)
							_, _ = tx.Exec("DELETE FROM outbound_registry WHERE server=? AND tag=?", a.ControlServer, tagStr)
						}
					}
				}
				if rnodes, ok := out["removed_node_tags"].([]any); ok {
					for _, rn := range rnodes {
						if ntag, ok := rn.(string); ok && ntag != "" {
							_, _ = tx.Exec("DELETE FROM nodes WHERE server=? AND tag=?", a.ControlServer, ntag)
						}
					}
				}
				_, _ = tx.Exec("INSERT INTO audit(at,name,ip,event) VALUES(?,?,?,?)", time.Now().Unix(), u.Name, "local", "outbound_cascade_delete:"+reqNode.Strategy)
				_ = tx.Commit()
			}
		}
		reply(w, status, out)
		return
	}
	if v.Action == "rename" {
		v.Name = strings.TrimSpace(v.Name)
		if v.Name != "" && !validTag(v.Name) {
			fail(w, 422)
			return
		}
		catalog, status := a.hostControl(r.Context(), "outbound-catalog", map[string]string{})
		if status != 200 {
			reply(w, status, catalog)
			return
		}
		found := false
		if items, ok := catalog["items"].([]any); ok {
			for _, v2 := range items {
				o, ok := v2.(map[string]any)
				if ok && o["tag"] == v.Node.Tag {
					found = true
				}
			}
		}
		if !found {
			fail(w, 404)
			return
		}
		tx, e := a.DB.Begin()
		if e != nil {
			fail(w, 500)
			return
		}
		defer tx.Rollback()
		_, e = tx.Exec("INSERT INTO nodes(id,server,tag,name) VALUES(?,?,?,?) ON CONFLICT(server,tag) DO UPDATE SET name=excluded.name", auth.Random(), a.ControlServer, v.Node.Tag, v.Name)
		if e == nil {
			_, e = tx.Exec("UPDATE outbound_registry SET name=? WHERE server=? AND tag=?", v.Name, a.ControlServer, v.Node.Tag)
		}
		if e == nil {
			_, e = tx.Exec("INSERT INTO audit(at,name,ip,event) VALUES(?,?,?,?)", time.Now().Unix(), u.Name, "local", "outbound_rename")
		}
		if e == nil {
			e = tx.Commit()
		}
		if e != nil {
			fail(w, 500)
			return
		}
		reply(w, 200, map[string]bool{"ok": true})
		return
	}
	if v.Action == "retag" {
		for _, table := range outboundRenameTables {
			var count int
			if err := a.DB.QueryRow("SELECT count(*) FROM "+table+" WHERE server=? AND tag=?", a.ControlServer, v.Node.NewTag).Scan(&count); err != nil {
				fail(w, 500)
				return
			}
			if count != 0 {
				reply(w, 409, map[string]string{"error": "新 TAG 已存在管理或历史记录，请使用其他 TAG"})
				return
			}
		}
		var count int
		if err := a.DB.QueryRow("SELECT count(*) FROM outbound_registry WHERE server=? AND tag=?", a.ControlServer, v.Node.NewTag).Scan(&count); err != nil {
			fail(w, 500)
			return
		}
		if count != 0 {
			reply(w, 409, map[string]string{"error": "新 TAG 已存在管理记录"})
			return
		}
	}
	if v.Action == "test" {
		out, status := a.hostControl(r.Context(), "outbound-test", map[string]any{"outbound": v.Node.Tag, "retry": true})
		h := store.OutboundHealth{
			Server:    a.ControlServer,
			Tag:       v.Node.Tag,
			CheckedAt: time.Now().Unix(),
		}
		if status == 200 && out["ok"] == true {
			h.Status = "ok"
			h.ExitIP, _ = out["ip"].(string)
			if lm, ok := out["latency_ms"].(float64); ok {
				h.LatencyMs = int64(lm)
			}
			if isPublicIP(h.ExitIP) {
				if rec, ok := a.LookupGeoIP(r.Context(), h.ExitIP); ok {
					out["country"] = rec.Country
					out["country_code"] = rec.CountryCode
					out["city"] = rec.City
					out["isp"] = rec.ISP
				}
			}
		} else {
			h.Status = "failed"
			if msg, ok := out["error"].(string); ok {
				h.Error = msg
			}
		}
		_ = a.DB.SaveOutboundHealth(h)
		reply(w, status, out)
		return
	}
	cookie, e := r.Cookie("tz_session")
	if e != nil {
		fail(w, 401)
		return
	}
	if v.Action == "apply" {
		if a.replayConfigOperation(w, r, u, v.Nonce, "outbound-apply", "") {
			return
		}
		a.mu.Lock()
		n, ok := a.controlNonces[auth.Digest(v.Nonce)]
		delete(a.controlNonces, auth.Digest(v.Nonce))
		a.mu.Unlock()
		if !ok || n.User != u.ID || n.Session != auth.Digest(cookie.Value) || n.Action != "outbound" || time.Now().After(n.Expires) {
			fail(w, 409)
			return
		}
		if e = a.saveConfigOperation(v.Nonce, u, "outbound-apply", "", n.Node, map[string]string{"plan": n.Plan}, false); e != nil {
			fail(w, 500)
			return
		}
		a.runConfigOperation(auth.Digest(v.Nonce))
		a.configOperationStatus(w, r, u, v.Nonce)
		return
	}
	if v.Action != "save" && v.Action != "delete" && v.Action != "retag" {
		fail(w, 400)
		return
	}
	v.Name = strings.TrimSpace(v.Name)
	if v.Action == "save" && v.Name != "" && !validTag(v.Name) {
		reply(w, 422, map[string]string{"error": "请输入有效显示名称"})
		return
	}
	if _, e = a.DB.Exec("INSERT INTO audit(at,name,ip,event) VALUES(?,?,?,?)", time.Now().Unix(), u.Name, "local", "outbound_preview:"+v.Action); e != nil {
		fail(w, 500)
		return
	}
	out, status := a.hostControl(r.Context(), "outbound-preview", map[string]any{"action": v.Action, "outbound_node": v.Node, "hash": v.EditVersion})
	if status == 200 {
		plan, _ := out["plan"].(string)
		delete(out, "plan")
		if plan == "" {
			fail(w, 502)
			return
		}
		token := auth.Random()
		a.mu.Lock()
		if a.controlNonces == nil {
			a.controlNonces = map[string]controlNonce{}
		}
		for k, n := range a.controlNonces {
			if time.Now().After(n.Expires) {
				delete(a.controlNonces, k)
			}
		}
		if len(a.controlNonces) >= 1024 {
			a.mu.Unlock()
			fail(w, 429)
			return
		}
		a.controlNonces[auth.Digest(token)] = controlNonce{User: u.ID, Session: auth.Digest(cookie.Value), Action: "outbound", Node: v.Name, Plan: plan, Expires: time.Now().Add(2 * time.Minute)}
		a.mu.Unlock()
		out["nonce"] = token
	}
	reply(w, status, out)
}

var outboundRenameTables = []string{"nodes", "grants", "history", "counters", "daily_flow", "monthly_flow", "monthly", "billing_usage", "exit_cache"}
