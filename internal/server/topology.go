package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
	"tzsingbox/internal/store"
)

func (a *App) topologyAPI(w http.ResponseWriter, r *http.Request, u store.User) {
	if r.Method != http.MethodGet {
		fail(w, 405)
		return
	}
	views, err := a.DB.Views(u)
	if err != nil {
		fail(w, 500)
		return
	}

	sshConfigs, _ := a.DB.ListServerSSHConfigs()
	healthMap, _ := a.DB.ListOutboundHealth(a.ControlServer)

	// Load controller outbound catalog for admins (and to enrich relay IPs).
	var catalogItems []map[string]any
	if a.ControlSocket != "" && u.Role == "admin" {
		if out, st := a.hostControl(r.Context(), "outbound-catalog", map[string]string{}); st == 200 {
			if arr, ok := out["items"].([]any); ok {
				for _, x := range arr {
					if m, ok := x.(map[string]any); ok {
						catalogItems = append(catalogItems, m)
					}
				}
			}
		}
	}

	// Collect all unique public IPs to resolve GeoIP in bounded parallel batches.
	ipSet := map[string]bool{}
	addIP := func(ip string) {
		ip = strings.TrimSpace(ip)
		if isPublicIP(ip) {
			ipSet[ip] = true
		}
	}

	// Derive each server's primary public IP (SSH config -> direct exit IP -> any direct tag IP).
	serverIP := map[string]string{}
	for _, sv := range views {
		if sc, ok := sshConfigs[sv.ID]; ok && isPublicIP(sc.PublicIP) {
			serverIP[sv.ID] = sc.PublicIP
		} else if sc, ok := sshConfigs[sv.ID]; ok && isPublicIP(sc.Host) {
			serverIP[sv.ID] = sc.Host
		}
		if serverIP[sv.ID] == "" && sv.Report != nil {
			for _, t := range sv.Report.Tags {
				if t.IP != nil && isPublicIP(t.IP.IPv4) && (t.Egress == "direct" || t.EgressType == "direct") {
					serverIP[sv.ID] = t.IP.IPv4
					break
				}
				for _, eg := range t.Egresses {
					if eg.Type == "direct" && eg.IP != nil && isPublicIP(eg.IP.IPv4) {
						serverIP[sv.ID] = eg.IP.IPv4
						break
					}
				}
				if serverIP[sv.ID] != "" {
					break
				}
			}
		}
		// Fallback to direct outbound health exit IP for control server.
		if serverIP[sv.ID] == "" && sv.ID == a.ControlServer {
			if dh, ok := healthMap["direct"]; ok && isPublicIP(dh.ExitIP) {
				serverIP[sv.ID] = dh.ExitIP
			}
		}
		addIP(serverIP[sv.ID])
		if sv.Report != nil {
			for _, t := range sv.Report.Tags {
				if t.IP != nil {
					addIP(t.IP.IPv4)
				}
				for _, eg := range t.Egresses {
					if eg.IP != nil {
						addIP(eg.IP.IPv4)
					}
				}
			}
		}
	}
	for _, ob := range catalogItems {
		tag, _ := ob["tag"].(string)
		srv, _ := ob["server"].(string)
		if h, ok := healthMap[tag]; ok && isPublicIP(h.ExitIP) {
			addIP(h.ExitIP)
		}
		addIP(srv)
	}

	// Resolve missing GeoIPs concurrently with an overall 6s budget so the page stays snappy.
	geoMap := map[string]store.GeoIPRecord{}
	var geoMu sync.Mutex
	lookupCtx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	missing := []string{}
	for ip := range ipSet {
		if rec, ok := a.DB.GetGeoIP(ip); ok && (rec.Lat != 0 || rec.Lon != 0) {
			geoMap[ip] = rec
		} else {
			missing = append(missing, ip)
		}
	}
	// Resolve up to 16 uncached IPs synchronously on first load; warm the rest in background.
	syncLimit := 16
	if len(missing) < syncLimit {
		syncLimit = len(missing)
	}
	for i := 0; i < syncLimit; i++ {
		ip := missing[i]
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			if rec, ok := a.LookupGeoIP(lookupCtx, target); ok {
				geoMu.Lock()
				geoMap[target] = rec
				geoMu.Unlock()
			}
		}(ip)
	}
	wg.Wait()
	if len(missing) > syncLimit {
		rest := append([]string(nil), missing[syncLimit:]...)
		go func() {
			bgCtx, bgCancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer bgCancel()
			for _, ip := range rest {
				a.LookupGeoIP(bgCtx, ip)
			}
		}()
	}

	coordSlots := map[string]int{}
	place := func(lat, lon float64) (float64, float64) {
		if lat == 0 && lon == 0 {
			return 0, 0
		}
		key := fmt.Sprintf("%.2f,%.2f", lat, lon)
		slot := coordSlots[key]
		coordSlots[key] = slot + 1
		return jitterCoordinates(lat, lon, slot)
	}

	countries := map[string]bool{}
	serversOut := []map[string]any{}
	serverCoords := map[string][2]float64{}
	serverLabels := map[string]string{}
	onlineServers := 0

	for _, sv := range views {
		if sv.Online {
			onlineServers++
		}
		ip := serverIP[sv.ID]
		geo := geoMap[ip]
		lat, lon := place(geo.Lat, geo.Lon)
		if lat != 0 || lon != 0 {
			serverCoords[sv.ID] = [2]float64{lat, lon}
		}
		serverLabels[sv.ID] = sv.Name
		if geo.Country != "" {
			countries[geo.Country] = true
		}
		var cpu, memPct float64
		var load string
		var uptime float64
		var singBox bool
		if sv.Report != nil && sv.Report.Host != nil {
			h := sv.Report.Host
			if h.CPU != nil {
				cpu = *h.CPU
			}
			if h.MemoryTotal > 0 {
				memPct = float64(h.MemoryUsed) / float64(h.MemoryTotal) * 100
			}
			load = h.Load
			uptime = h.Uptime
			singBox = h.SingBox
		}
		serversOut = append(serversOut, map[string]any{
			"id":           sv.ID,
			"name":         sv.Name,
			"online":       sv.Online,
			"status":       boolStatus(sv.Online),
			"ip":           ip,
			"lat":          lat,
			"lon":          lon,
			"country":      geo.Country,
			"country_code": geo.CountryCode,
			"city":         geo.City,
			"isp":          geo.ISP,
			"asn":          geo.ASN,
			"cpu":          cpu,
			"mem_pct":      memPct,
			"load":         load,
			"uptime":       uptime,
			"sing_box":     singBox,
			"seen":         sv.Seen,
		})
	}

	// Build outbound markers and map inbound node display names.
	nodeNameByRaw := map[string]string{}
	for _, sv := range views {
		if sv.Report == nil {
			continue
		}
		for _, t := range sv.Report.Tags {
			if t.Identity == "inbound" {
				if t.RawTag != "" {
					nodeNameByRaw[t.RawTag] = t.Name
				}
				if t.AuthID != "" && t.InboundTag != "" {
					nodeNameByRaw["identity:"+t.InboundTag+":"+t.AuthID] = t.Name
				}
			}
		}
	}

	outboundsOut := []map[string]any{}
	outboundByTag := map[string]map[string]any{}
	obOK, obFailed, obUnknown := 0, 0, 0

	for _, ob := range catalogItems {
		tag, _ := ob["tag"].(string)
		proto, _ := ob["protocol"].(string)
		srvHost, _ := ob["server"].(string)
		h := healthMap[tag]
		status := h.Status
		if status == "" {
			if proto == "direct" {
				status = "ok"
			} else {
				status = "unknown"
			}
		}
		switch status {
		case "ok":
			obOK++
		case "failed":
			obFailed++
		default:
			obUnknown++
		}
		ip := h.ExitIP
		if !isPublicIP(ip) {
			ip = srvHost
		}
		if !isPublicIP(ip) && proto == "direct" {
			ip = serverIP[a.ControlServer]
		}
		geo := geoMap[ip]
		lat, lon := place(geo.Lat, geo.Lon)
		if geo.Country != "" {
			countries[geo.Country] = true
		}
		dispName := a.DB.OutboundDisplayName(a.ControlServer, tag)
		if dispName == "" {
			dispName = tag
		}
		boundNames := []string{}
		if rawBindings, ok := ob["inbound_bindings"].([]any); ok {
			for _, rb := range rawBindings {
				if bm, ok := rb.(map[string]any); ok {
					nt, _ := bm["node_tag"].(string)
					an, _ := bm["auth_name"].(string)
					if nm := nodeNameByRaw[nt]; nm != "" {
						boundNames = append(boundNames, nm)
					} else if an != "" {
						boundNames = append(boundNames, an)
					}
				}
			}
		}
		entry := map[string]any{
			"tag":            tag,
			"name":           dispName,
			"protocol":       proto,
			"server":         srvHost,
			"port":           ob["port"],
			"exit_ip":        ip,
			"lat":            lat,
			"lon":            lon,
			"country":        geo.Country,
			"country_code":   geo.CountryCode,
			"city":           geo.City,
			"isp":            geo.ISP,
			"asn":            geo.ASN,
			"status":         status,
			"latency_ms":     h.LatencyMs,
			"error":          h.Error,
			"checked_at":     h.CheckedAt,
			"bound_inbounds": boundNames,
			"bound_count":    len(boundNames),
		}
		outboundsOut = append(outboundsOut, entry)
		outboundByTag[tag] = entry
	}

	// Build inbound list and relay arcs (relay server -> exit outbound).
	inboundsOut := []map[string]any{}
	arcAgg := map[string]int{} // outboundTag -> bound inbound count
	for _, sv := range views {
		if sv.Report == nil {
			continue
		}
		eCoord := serverCoords[sv.ID]
		eIP := serverIP[sv.ID]
		eGeo := geoMap[eIP]
		for _, t := range sv.Report.Tags {
			if t.Identity != "inbound" || !t.DisplayEligible {
				continue
			}
			obTag := t.Egress
			obName := t.EgressName
			routeMode := "direct"
			if len(t.Egresses) > 0 {
				// Use first effective non-direct outbound if present; otherwise first.
				chosen := t.Egresses[0]
				for _, eg := range t.Egresses {
					if eg.Type != "direct" {
						chosen = eg
						break
					}
				}
				obTag = chosen.Tag
				if chosen.Name != "" {
					obName = chosen.Name
				}
				if chosen.Type != "direct" {
					routeMode = "relay"
				}
			} else if obTag != "" && obTag != "direct" && t.EgressType != "direct" {
				routeMode = "relay"
			}
			if obName == "" && obTag != "" {
				obName = a.DB.OutboundDisplayName(sv.ID, obTag)
			}
			var exitIP, exitCountry string
			var exitLat, exitLon float64
			status := boolStatus(sv.Online)
			var latencyMs int64
			if routeMode == "relay" {
				arcAgg[obTag]++
				if ob, ok := outboundByTag[obTag]; ok {
					exitIP, _ = ob["exit_ip"].(string)
					exitCountry, _ = ob["country"].(string)
					exitLat, _ = ob["lat"].(float64)
					exitLon, _ = ob["lon"].(float64)
					if st, _ := ob["status"].(string); st != "" {
						status = st
					}
					latencyMs, _ = ob["latency_ms"].(int64)
				}
			} else {
				exitIP = eIP
				exitCountry = eGeo.Country
				exitLat = eCoord[0]
				exitLon = eCoord[1]
			}
			var upRate, downRate float64
			var activeConn int
			if t.Up != nil {
				upRate = *t.Up
			}
			if t.Down != nil {
				downRate = *t.Down
			}
			if t.Active != nil {
				activeConn = *t.Active
			}
			inboundsOut = append(inboundsOut, map[string]any{
				"id":            t.ID,
				"name":          t.Name,
				"server_id":     sv.ID,
				"server_name":   sv.Name,
				"protocol":      t.Type,
				"route_mode":    routeMode,
				"outbound_tag":  obTag,
				"outbound_name": obName,
				"entry_ip":      eIP,
				"entry_lat":     eCoord[0],
				"entry_lon":     eCoord[1],
				"entry_country": eGeo.Country,
				"exit_ip":       exitIP,
				"exit_lat":      exitLat,
				"exit_lon":      exitLon,
				"exit_country":  exitCountry,
				"status":        status,
				"latency_ms":    latencyMs,
				"active":        activeConn,
				"up":            upRate,
				"down":          downRate,
			})
		}
	}

	arcs := []map[string]any{}
	ctrlCoord := serverCoords[a.ControlServer]
	ctrlLabel := serverLabels[a.ControlServer]
	if ctrlLabel == "" {
		ctrlLabel = a.ControlServer
	}
	for _, ob := range outboundsOut {
		proto, _ := ob["protocol"].(string)
		if proto == "direct" {
			continue
		}
		toLat, _ := ob["lat"].(float64)
		toLon, _ := ob["lon"].(float64)
		if (ctrlCoord[0] == 0 && ctrlCoord[1] == 0) || (toLat == 0 && toLon == 0) {
			continue
		}
		tag, _ := ob["tag"].(string)
		name, _ := ob["name"].(string)
		bc, _ := ob["bound_count"].(int)
		if c2 := arcAgg[tag]; c2 > bc {
			bc = c2
		}
		arcs = append(arcs, map[string]any{
			"id":            a.ControlServer + "->" + tag,
			"from_server":   a.ControlServer,
			"from_label":    ctrlLabel,
			"from_lat":      ctrlCoord[0],
			"from_lon":      ctrlCoord[1],
			"to_tag":        tag,
			"to_label":      name,
			"to_lat":        toLat,
			"to_lon":        toLon,
			"to_ip":         ob["exit_ip"],
			"to_country":    ob["country"],
			"status":        ob["status"],
			"latency_ms":    ob["latency_ms"],
			"inbound_count": bc,
		})
	}

	reply(w, 200, map[string]any{
		"summary": map[string]any{
			"servers_online":    onlineServers,
			"servers_total":     len(serversOut),
			"outbounds_ok":      obOK,
			"outbounds_failed":  obFailed,
			"outbounds_unknown": obUnknown,
			"outbounds_total":   len(outboundsOut),
			"inbounds_total":    len(inboundsOut),
			"countries_count":   len(countries),
			"arcs_count":        len(arcs),
		},
		"servers":   serversOut,
		"outbounds": outboundsOut,
		"inbounds":  inboundsOut,
		"arcs":      arcs,
	})
}

func boolStatus(ok bool) string {
	if ok {
		return "ok"
	}
	return "failed"
}
