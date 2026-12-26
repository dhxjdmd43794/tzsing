'use strict';
// Self-hosted, CSP-compliant 3D Spherical Globe Topology Visualization (zero external CDN).
const GlobeView = (() => {
  let active = false, worldLoaded = false, loadingWorld = false;
  let data = null, raf = 0, lastTs = 0;
  let viewMode = 'all';      // all | servers | inbounds | outbounds
  let statusFilter = 'all';  // all | ok | failed
  let searchText = '';
  let autoRotate = true;
  let rotLon = -110 * Math.PI / 180; // start facing Pacific / Asia-US corridor
  let rotLat = 22 * Math.PI / 180;
  let targetLon = rotLon, targetLat = rotLat, flying = false;
  let zoom = 1.0, targetZoom = 1.0;
  let dragging = false, dragX = 0, dragY = 0, vx = 0, vy = 0;
  let hovered = null, selected = null;
  let projectedMarkers = [];
  let projectedArcs = [];
  let pulsePhase = 0;

  const DEG = Math.PI / 180;
  const $id = (s) => document.getElementById(s);

  function loadWorldScript() {
    if (window.TZ_WORLD_LAND) { worldLoaded = true; return Promise.resolve(); }
    if (loadingWorld) return new Promise((res) => { const t = setInterval(() => { if (window.TZ_WORLD_LAND) { clearInterval(t); worldLoaded = true; res(); } }, 60); });
    loadingWorld = true;
    return new Promise((res) => {
      const s = document.createElement('script');
      s.src = 'world-land.js?v=20261226b';
      s.onload = () => { worldLoaded = true; loadingWorld = false; res(); };
      s.onerror = () => { loadingWorld = false; res(); };
      document.head.appendChild(s);
    });
  }

  function statusColor(status, dark) {
    if (status === 'ok') return dark ? '#34D399' : '#059669';
    if (status === 'failed') return dark ? '#FB7185' : '#DC2626';
    return dark ? '#38BDF8' : '#0284C7';
  }

  function statusGradient(ctx, x0, y0, x1, y1, status, dark) {
    const g = ctx.createLinearGradient(x0, y0, x1, y1);
    if (status === 'ok') {
      g.addColorStop(0, dark ? '#10B981' : '#059669');
      g.addColorStop(0.55, dark ? '#34D399' : '#10B981');
      g.addColorStop(1, dark ? '#22D3EE' : '#0EA5E9');
      return g;
    }
    if (status === 'failed') {
      g.addColorStop(0, '#EF4444');
      g.addColorStop(1, '#FB7185');
      return g;
    }
    // Untested: vibrant electric cyan -> tech indigo glow (distinct from green/red)
    g.addColorStop(0, dark ? '#38BDF8' : '#0284C7');
    g.addColorStop(1, dark ? '#818CF8' : '#6366F1');
    return g;
  }

  function statusText(status) {
    if (status === 'ok') return '正常在线';
    if (status === 'failed') return '异常 / 失效';
    return '未检测';
  }

  function matchStatus(st) {
    if (statusFilter === 'all') return true;
    if (statusFilter === 'ok') return st === 'ok';
    return st === 'failed' || st === 'unknown';
  }

  // Convert (lat, lon) degrees to 3D unit vector and rotate by camera (rotLon, rotLat)
  function project(latDeg, lonDeg, cx, cy, R, altitude = 1.0) {
    const lat = latDeg * DEG, lon = lonDeg * DEG;
    const x0 = Math.cos(lat) * Math.sin(lon);
    const y0 = Math.sin(lat);
    const z0 = Math.cos(lat) * Math.cos(lon);
    // Yaw around Y by -rotLon
    const cosY = Math.cos(-rotLon), sinY = Math.sin(-rotLon);
    const x1 = x0 * cosY + z0 * sinY;
    const z1 = -x0 * sinY + z0 * cosY;
    // Pitch around X by rotLat
    const cosX = Math.cos(rotLat), sinX = Math.sin(rotLat);
    const y2 = y0 * cosX - z1 * sinX;
    const z2 = y0 * sinX + z1 * cosX;
    return {
      x: cx + x1 * R * altitude,
      y: cy - y2 * R * altitude,
      z: z2,
      visible: z2 > -0.15
    };
  }

  function flyTo(lat, lon, zTarget = 1.32) {
    if (!Number.isFinite(lat) || !Number.isFinite(lon) || (lat === 0 && lon === 0)) return;
    targetLon = lon * DEG;
    targetLat = Math.max(-75, Math.min(75, lat)) * DEG;
    targetZoom = zTarget;
    flying = true;
    autoRotate = false;
    const btn = $id('globe-autorotate');
    if (btn) btn.setAttribute('aria-pressed', 'false');
  }

  function resetView() {
    targetLon = -110 * DEG;
    targetLat = 22 * DEG;
    targetZoom = 1.0;
    flying = true;
    selected = null;
    renderTooltip(null);
  }

  function buildMarkers() {
    if (!data) return { markers: [], arcs: [] };
    const markers = [];
    const arcs = [];
    const q = searchText.trim().toLowerCase();
    const matchesQ = (obj) => !q || [obj.name, obj.tag, obj.id, obj.ip, obj.exit_ip, obj.country, obj.city, obj.outbound_name].filter(Boolean).join(' ').toLowerCase().includes(q);

    if (viewMode === 'all' || viewMode === 'servers') {
      for (const s of data.servers || []) {
        if (!matchStatus(s.status) || !matchesQ(s)) continue;
        markers.push({
          kind: 'server', id: 'srv:' + s.id, raw: s,
          label: s.name, sub: (s.country || '未知地区') + (s.ip ? ' · ' + s.ip : ''),
          lat: s.lat, lon: s.lon, status: s.status, radius: 7
        });
      }
    }
    if (viewMode === 'all' || viewMode === 'outbounds') {
      for (const o of data.outbounds || []) {
        if (o.protocol === 'direct' && viewMode === 'all') continue;
        if (!matchStatus(o.status) || !matchesQ(o)) continue;
        markers.push({
          kind: 'outbound', id: 'out:' + o.tag, raw: o,
          label: o.name || o.tag, sub: (o.country || '待解析') + (o.exit_ip ? ' · ' + o.exit_ip : ''),
          lat: o.lat, lon: o.lon, status: o.status, radius: 5.5
        });
      }
    }
    if (viewMode === 'inbounds') {
      for (const n of data.inbounds || []) {
        if (!matchStatus(n.status) || !matchesQ(n)) continue;
        const lat = n.exit_lat || n.entry_lat;
        const lon = n.exit_lon || n.entry_lon;
        markers.push({
          kind: 'inbound', id: 'in:' + n.id, raw: n,
          label: n.name, sub: (n.route_mode === 'relay' ? '中转 → ' + (n.outbound_name || n.outbound_tag) : '直连') + (n.exit_country ? ' · ' + n.exit_country : ''),
          lat, lon, status: n.status, radius: 5.2
        });
      }
    }
    if (viewMode === 'all' || viewMode === 'inbounds' || viewMode === 'outbounds') {
      for (const a of data.arcs || []) {
        if (!matchStatus(a.status)) continue;
        if (q && ![a.from_label, a.to_label, a.to_tag, a.to_ip, a.to_country].filter(Boolean).join(' ').toLowerCase().includes(q)) continue;
        arcs.push(a);
      }
    }
    return { markers, arcs };
  }

  function renderKPIs() {
    const host = $id('globe-kpis');
    if (!host || !data?.summary) return;
    const s = data.summary;
    const okN = s.outbounds_ok || 0;
    const failN = s.outbounds_failed || 0;
    const unknownN = s.outbounds_unknown ?? Math.max(0, (s.outbounds_total || 0) - okN - failN);
    const tested = okN + failN;
    const rateLabel = tested > 0 ? `${Math.round((okN / tested) * 100)}% 已测健康` : '待检测';
    const healthCls = failN > 0 ? 'is-warn' : (tested > 0 ? 'is-ok' : 'is-cyan');
    host.innerHTML = `
      <div class="globe-kpi"><span class="globe-kpi-lbl">在线服务器</span><strong class="globe-kpi-val is-ok">${s.servers_online} / ${s.servers_total}</strong></div>
      <div class="globe-kpi"><span class="globe-kpi-lbl">出站状态（${rateLabel}）</span><strong class="globe-kpi-val ${healthCls}">正常 ${okN} · 异常 ${failN} · 未测 ${unknownN}</strong></div>
      <div class="globe-kpi"><span class="globe-kpi-lbl">覆盖国家/地区</span><strong class="globe-kpi-val">${s.countries_count}</strong></div>
      <div class="globe-kpi"><span class="globe-kpi-lbl">中转飞线</span><strong class="globe-kpi-val is-cyan">${s.arcs_count} 条</strong></div>
    `;
  }

  function renderEntityList() {
    const list = $id('globe-entity-list');
    if (!list) return;
    const { markers } = buildMarkers();
    list.replaceChildren();
    if (!markers.length) {
      list.append(UI.make('p', 'muted globe-empty', '当前筛选条件下暂无地理点位'));
      return;
    }
    const kindLabel = { server: '服务器', outbound: '出站', inbound: '入站' };
    for (const m of markers) {
      const btn = UI.make('button', 'globe-entity-item' + (selected?.id === m.id ? ' is-selected' : ''));
      btn.type = 'button';
      const dot = UI.make('span', 'status-dot status-dot--' + (m.status === 'ok' ? 'online' : m.status === 'failed' ? 'offline' : 'untested'));
      const info = UI.make('div', 'globe-entity-info');
      const head = UI.make('div', 'globe-entity-head');
      head.append(UI.make('strong', '', m.label), UI.make('span', 'pill', kindLabel[m.kind] || m.kind));
      info.append(head, UI.make('small', 'muted', m.sub || '坐标解析中'));
      btn.append(dot, info);
      btn.onclick = (e) => {
        e.stopPropagation();
        selected = m;
        flyTo(m.lat, m.lon, 1.38);
        renderTooltip(m);
        renderEntityList();
      };
      list.append(btn);
    }
  }

  function closeTooltip() {
    selected = null;
    hovered = null;
    const card = $id('globe-tooltip');
    if (card) {
      card.hidden = true;
      card.replaceChildren();
    }
    renderEntityList();
  }

  function renderTooltip(item) {
    const card = $id('globe-tooltip');
    if (!card) return;
    if (!item) {
      card.hidden = true;
      card.replaceChildren();
      return;
    }
    card.hidden = false;
    card.replaceChildren();
    if (!card.dataset.stopBound) {
      card.dataset.stopBound = '1';
      card.addEventListener('pointerdown', (e) => e.stopPropagation());
      card.addEventListener('click', (e) => e.stopPropagation());
    }
    const r = item.raw;
    const head = UI.make('div', 'title-row globe-tip-head');
    const titleWrap = UI.make('div', 'globe-tip-title-wrap');
    const kindText = item.kind === 'server' ? '服务器' : item.kind === 'outbound' ? '落地出站' : item.kind === 'arc' ? '中转拓扑' : '入站节点';
    titleWrap.append(UI.make('strong', 'globe-tip-name', item.label), UI.make('span', 'pill', kindText));
    const closeBtn = UI.make('button', 'icon-button globe-tip-close', '✕');
    closeBtn.type = 'button';
    closeBtn.setAttribute('aria-label', '关闭浮窗');
    closeBtn.onclick = (e) => {
      e.preventDefault();
      e.stopPropagation();
      closeTooltip();
    };
    head.append(titleWrap, closeBtn);
    card.append(head);

    const bodyScroll = UI.make('div', 'globe-tip-body');
    const dl = UI.make('dl', 'detail-grid globe-tip-grid');
    const addRow = (k, v) => { if (!v && v !== 0) return; dl.append(UI.make('dt', '', k), UI.make('dd', '', String(v))); };
    addRow('状态', statusText(item.status));
    if (item.kind === 'server') {
      addRow('公网 IP', r.ip || '未知');
      addRow('归属地', [r.country, r.city].filter(Boolean).join(' · ') || '解析中');
      if (r.isp) addRow('运营商', r.isp);
      addRow('CPU / 内存', `${(r.cpu || 0).toFixed(1)}% / ${(r.mem_pct || 0).toFixed(1)}%`);
      if (r.load) addRow('系统负载', r.load);
      addRow('sing-box', r.sing_box ? '运行中' : '未检测到');
    } else if (item.kind === 'outbound') {
      addRow('Tag', r.tag);
      addRow('协议', (r.protocol || '').toUpperCase());
      addRow('落地 IP', r.exit_ip || r.server || '待检测');
      addRow('归属地', [r.country, r.city].filter(Boolean).join(' · ') || '解析中');
      if (r.isp || r.asn) addRow('运营商', r.isp || r.asn);
      if (r.latency_ms > 0) addRow('延迟', r.latency_ms + ' ms');
      if (r.bound_inbounds?.length) addRow('关联入站', `${r.bound_inbounds.length} 个（${r.bound_inbounds.slice(0, 4).join('、')}${r.bound_inbounds.length > 4 ? '…' : ''}）`);
      if (r.error) addRow('最近错误', r.error);
    } else if (item.kind === 'inbound') {
      addRow('所属服务器', r.server_name || r.server_id);
      addRow('路由模式', r.route_mode === 'relay' ? '中转 → ' + (r.outbound_name || r.outbound_tag) : '直连');
      addRow('入口 IP', r.entry_ip || '未知');
      addRow('落地 IP', r.exit_ip || '待检测');
      addRow('落地地区', r.exit_country || '未知');
      if (r.latency_ms > 0) addRow('延迟', r.latency_ms + ' ms');
    } else if (item.kind === 'arc') {
      addRow('路径', `${r.from_label} → ${r.to_label}`);
      addRow('落地 IP', r.to_ip || '待检测');
      addRow('落地地区', r.to_country || '未知');
      if (r.latency_ms > 0) addRow('延迟', r.latency_ms + ' ms');
      addRow('关联入站', (r.inbound_count || 0) + ' 个');
    }
    bodyScroll.append(dl);
    card.append(bodyScroll);

    const actions = UI.make('div', 'row-actions globe-tip-actions');
    if ((item.kind === 'outbound' || item.kind === 'arc') && me?.role === 'admin') {
      const tag = item.kind === 'arc' ? r.to_tag : r.tag;
      const probeBtn = UI.make('button', 'primary', '立即测活');
      probeBtn.type = 'button';
      probeBtn.onclick = async (e) => {
        e.stopPropagation();
        probeBtn.disabled = true; probeBtn.textContent = '测活中…';
        try {
          const out = await api('admin/outbounds', 'POST', { action: 'test', node: { tag } });
          UI.notify(`测活成功 · ${out.ip || ''} · ${out.latency_ms || 0}ms`, 'success');
          await refresh(true);
        } catch (err) {
          UI.notify('测活失败：' + err.message, 'error');
          await refresh(true);
        } finally {
          probeBtn.disabled = false; probeBtn.textContent = '立即测活';
        }
      };
      const editBtn = UI.make('button', '', '前往编辑');
      editBtn.type = 'button';
      editBtn.onclick = (e) => { e.stopPropagation(); closeTooltip(); navigate('nodes'); setTimeout(() => OutboundNodes.select('outbound'), 80); };
      actions.append(probeBtn, editBtn);
    } else if (item.kind === 'server' && me?.role === 'admin') {
      const manageBtn = UI.make('button', '', '管理服务器');
      manageBtn.type = 'button';
      manageBtn.onclick = (e) => { e.stopPropagation(); closeTooltip(); navigate('servers'); };
      actions.append(manageBtn);
    } else if (item.kind === 'inbound') {
      const detailBtn = UI.make('button', 'primary', '查看节点详情');
      detailBtn.type = 'button';
      detailBtn.onclick = (e) => { e.stopPropagation(); closeTooltip(); navigate('overview'); setTimeout(() => showHistory(r.id), 120); };
      actions.append(detailBtn);
    }
    if (actions.childElementCount) card.append(actions);
  }

  function draw(ts) {
    if (!active) { raf = 0; return; }
    const dt = lastTs ? Math.min(0.05, (ts - lastTs) / 1000) : 0.016;
    lastTs = ts;
    pulsePhase = (pulsePhase + dt * 1.4) % (Math.PI * 2);

    if (flying) {
      let dLon = targetLon - rotLon;
      while (dLon > Math.PI) dLon -= Math.PI * 2;
      while (dLon < -Math.PI) dLon += Math.PI * 2;
      const dLat = targetLat - rotLat;
      const dZoom = targetZoom - zoom;
      rotLon += dLon * 0.14;
      rotLat += dLat * 0.14;
      zoom += dZoom * 0.14;
      if (Math.abs(dLon) < 0.002 && Math.abs(dLat) < 0.002 && Math.abs(dZoom) < 0.004) {
        flying = false;
      }
    } else if (!dragging) {
      if (autoRotate && !Charts.reduced) rotLon += dt * 0.12;
      if (Math.abs(vx) > 0.0002 || Math.abs(vy) > 0.0002) {
        rotLon += vx;
        rotLat = Math.max(-1.25, Math.min(1.25, rotLat + vy));
        vx *= 0.92; vy *= 0.92;
      }
      zoom += (targetZoom - zoom) * 0.16;
    }

    const canvas = $id('globe-canvas');
    if (!canvas) { raf = 0; return; }
    const rect = canvas.getBoundingClientRect();
    if (rect.width < 10 || rect.height < 10) { raf = requestAnimationFrame(draw); return; }
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const W = Math.round(rect.width), H = Math.round(rect.height);
    if (canvas.width !== W * dpr || canvas.height !== H * dpr) {
      canvas.width = W * dpr; canvas.height = H * dpr;
    }
    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);

    const dark = currentDark();
    const cx = W / 2, cy = H / 2;
    const R = Math.min(W, H) * 0.41 * zoom;

    // 1. Atmospheric outer glow halo
    const halo = ctx.createRadialGradient(cx, cy, R * 0.85, cx, cy, R * 1.28);
    halo.addColorStop(0, dark ? 'rgba(72, 148, 255, 0.22)' : 'rgba(47, 100, 214, 0.14)');
    halo.addColorStop(0.55, dark ? 'rgba(56, 226, 140, 0.07)' : 'rgba(56, 152, 255, 0.05)');
    halo.addColorStop(1, 'rgba(0,0,0,0)');
    ctx.fillStyle = halo;
    ctx.beginPath(); ctx.arc(cx, cy, R * 1.28, 0, Math.PI * 2); ctx.fill();

    // 2. Sphere ocean body with 3D lighting gradient
    const ocean = ctx.createRadialGradient(cx - R * 0.32, cy - R * 0.32, R * 0.08, cx, cy, R);
    if (dark) {
      ocean.addColorStop(0, '#1d2d4e');
      ocean.addColorStop(0.55, '#0f182e');
      ocean.addColorStop(1, '#070b18');
    } else {
      ocean.addColorStop(0, '#eef5ff');
      ocean.addColorStop(0.6, '#d6e5fa');
      ocean.addColorStop(1, '#b6cdf0');
    }
    ctx.save();
    ctx.beginPath(); ctx.arc(cx, cy, R, 0, Math.PI * 2); ctx.fillStyle = ocean; ctx.fill();
    ctx.clip();

    // 3. Subtle lat/lon graticule grid
    ctx.strokeStyle = dark ? 'rgba(141, 170, 255, 0.11)' : 'rgba(30, 64, 140, 0.10)';
    ctx.lineWidth = 0.8;
    for (let lat = -60; lat <= 60; lat += 30) {
      ctx.beginPath(); let started = false;
      for (let lon = -180; lon <= 180; lon += 6) {
        const p = project(lat, lon, cx, cy, R);
        if (p.z > 0) { if (!started) { ctx.moveTo(p.x, p.y); started = true; } else ctx.lineTo(p.x, p.y); }
        else started = false;
      }
      ctx.stroke();
    }
    for (let lon = -180; lon < 180; lon += 30) {
      ctx.beginPath(); let started = false;
      for (let lat = -84; lat <= 84; lat += 6) {
        const p = project(lat, lon, cx, cy, R);
        if (p.z > 0) { if (!started) { ctx.moveTo(p.x, p.y); started = true; } else ctx.lineTo(p.x, p.y); }
        else started = false;
      }
      ctx.stroke();
    }

    // 4. World continents & islands polygons
    if (window.TZ_WORLD_LAND) {
      ctx.fillStyle = dark ? 'rgba(62, 102, 172, 0.34)' : 'rgba(47, 100, 214, 0.18)';
      ctx.strokeStyle = dark ? 'rgba(130, 185, 255, 0.48)' : 'rgba(47, 100, 214, 0.44)';
      ctx.lineWidth = 1.05;
      for (const poly of window.TZ_WORLD_LAND) {
        ctx.beginPath();
        let anyFront = false, started = false;
        for (let i = 0; i < poly.length; i++) {
          const p = project(poly[i][1], poly[i][0], cx, cy, R);
          if (p.z > -0.05) {
            if (p.z > 0) anyFront = true;
            if (!started) { ctx.moveTo(p.x, p.y); started = true; } else ctx.lineTo(p.x, p.y);
          } else {
            started = false;
          }
        }
        if (anyFront) {
          ctx.closePath();
          ctx.fill();
          ctx.stroke();
        }
      }
    }
    ctx.restore();

    // 5. Specular sphere rim border
    ctx.strokeStyle = dark ? 'rgba(155, 195, 255, 0.28)' : 'rgba(47, 100, 214, 0.30)';
    ctx.lineWidth = 1.3;
    ctx.beginPath(); ctx.arc(cx, cy, R, 0, Math.PI * 2); ctx.stroke();

    // 6. Elevated 3D Great-Circle Arcs with animated light pulses
    const { markers, arcs } = buildMarkers();
    projectedArcs = [];
    for (const a of arcs) {
      const steps = 28;
      const pts = [];
      // Spherical linear interpolation (SLERP) along great circle with altitude hump
      const p0 = [Math.cos(a.from_lat * DEG) * Math.sin(a.from_lon * DEG), Math.sin(a.from_lat * DEG), Math.cos(a.from_lat * DEG) * Math.cos(a.from_lon * DEG)];
      const p1 = [Math.cos(a.to_lat * DEG) * Math.sin(a.to_lon * DEG), Math.sin(a.to_lat * DEG), Math.cos(a.to_lat * DEG) * Math.cos(a.to_lon * DEG)];
      const dot = Math.max(-1, Math.min(1, p0[0] * p1[0] + p0[1] * p1[1] + p0[2] * p1[2]));
      const omega = Math.acos(dot);
      const sinO = Math.sin(omega) || 0.0001;
      const maxLift = Math.min(0.36, 0.08 + omega * 0.14);

      for (let i = 0; i <= steps; i++) {
        const t = i / steps;
        let vx0, vy0, vz0;
        if (omega < 0.01) {
          vx0 = p0[0] + (p1[0] - p0[0]) * t;
          vy0 = p0[1] + (p1[1] - p0[1]) * t;
          vz0 = p0[2] + (p1[2] - p0[2]) * t;
        } else {
          const w0 = Math.sin((1 - t) * omega) / sinO;
          const w1 = Math.sin(t * omega) / sinO;
          vx0 = p0[0] * w0 + p1[0] * w1;
          vy0 = p0[1] * w0 + p1[1] * w1;
          vz0 = p0[2] * w0 + p1[2] * w1;
        }
        const alt = 1 + Math.sin(Math.PI * t) * maxLift;
        // Rotate by camera
        const cosY = Math.cos(-rotLon), sinY = Math.sin(-rotLon);
        const x1 = vx0 * cosY + vz0 * sinY;
        const z1 = -vx0 * sinY + vz0 * cosY;
        const cosX = Math.cos(rotLat), sinX = Math.sin(rotLat);
        const y2 = vy0 * cosX - z1 * sinX;
        const z2 = vy0 * sinX + z1 * cosX;
        pts.push({ x: cx + x1 * R * alt, y: cy - y2 * R * alt, z: z2, t });
      }

      const color = statusColor(a.status, dark);
      const pStart = pts[0], pEnd = pts[steps];
      const grad = statusGradient(ctx, pStart.x, pStart.y, pEnd.x, pEnd.y, a.status, dark);
      const isSelected = selected?.id === 'arc:' + a.id || hovered?.id === 'arc:' + a.id;
      ctx.save();
      if (a.status === 'failed') ctx.setLineDash([6, 4]);
      ctx.strokeStyle = grad;
      ctx.shadowColor = color;
      ctx.shadowBlur = isSelected ? 14 : 7;
      ctx.globalAlpha = isSelected ? 0.98 : (a.status === 'unknown' ? 0.72 : 0.85);
      ctx.lineWidth = isSelected ? 3.0 : 2.1;
      ctx.beginPath();
      let drawing = false;
      for (const pt of pts) {
        if (pt.z > -0.1) {
          if (!drawing) { ctx.moveTo(pt.x, pt.y); drawing = true; }
          else ctx.lineTo(pt.x, pt.y);
        } else drawing = false;
      }
      ctx.stroke();

      // Animated traveling light pulse + short comet tail on ALL states (green / red / cyan)
      if (!Charts.reduced) {
        const seed = Math.abs((a.to_lon || 0) * 0.017 + (a.to_lat || 0) * 0.013);
        const speedMul = a.status === 'failed' ? 0.75 : a.status === 'unknown' ? 0.85 : 1.0;
        const prog = ((pulsePhase / (Math.PI * 2)) * speedMul + seed) % 1;
        const idx = Math.floor(prog * steps);
        const bead = pts[Math.min(steps, idx)];
        const tailStart = Math.max(0, idx - 3);
        if (bead && bead.z > 0) {
          ctx.setLineDash([]);
          ctx.strokeStyle = '#ffffff';
          ctx.globalAlpha = 0.75;
          ctx.lineWidth = 2.6;
          ctx.shadowColor = color;
          ctx.shadowBlur = 12;
          ctx.beginPath();
          let tDraw = false;
          for (let ti = tailStart; ti <= Math.min(steps, idx); ti++) {
            if (pts[ti].z > 0) {
              if (!tDraw) { ctx.moveTo(pts[ti].x, pts[ti].y); tDraw = true; }
              else ctx.lineTo(pts[ti].x, pts[ti].y);
            }
          }
          ctx.stroke();
          ctx.globalAlpha = 1;
          ctx.fillStyle = '#ffffff';
          ctx.beginPath(); ctx.arc(bead.x, bead.y, 3.1, 0, Math.PI * 2); ctx.fill();
        }
      }
      ctx.restore();
      const mid = pts[Math.floor(steps / 2)];
      if (mid && mid.z > 0) {
        projectedArcs.push({ id: 'arc:' + a.id, kind: 'arc', label: `${a.from_label} → ${a.to_label}`, status: a.status, raw: a, x: mid.x, y: mid.y });
      }
    }

    // 7. 3D Marker Pins with pulsing health rings (sorted back-to-front by z)
    projectedMarkers = [];
    const list = markers.map((m) => ({ m, p: project(m.lat, m.lon, cx, cy, R, 1.005) })).filter((x) => x.m.lat !== 0 || x.m.lon !== 0);
    list.sort((a, b) => a.p.z - b.p.z);

    for (const { m, p } of list) {
      if (p.z < -0.12) continue;
      const front = p.z >= 0;
      const color = statusColor(m.status, dark);
      const isFocus = selected?.id === m.id || hovered?.id === m.id;
      const r = m.radius * (isFocus ? 1.35 : 1);

      ctx.save();
      ctx.globalAlpha = front ? 1 : 0.28;
      // Pulsing outer ring (ok=green wave, failed=red alert ripple, unknown=soft cyan ring)
      if (front && !Charts.reduced) {
        const pr = r + 3 + ((pulsePhase / (Math.PI * 2)) * (m.status === 'failed' ? 16 : 10));
        ctx.strokeStyle = color;
        ctx.globalAlpha = (1 - (pulsePhase / (Math.PI * 2))) * (m.status === 'failed' ? 0.85 : m.status === 'unknown' ? 0.45 : 0.72);
        ctx.lineWidth = m.status === 'failed' ? 2.2 : 1.4;
        ctx.beginPath(); ctx.arc(p.x, p.y, pr, 0, Math.PI * 2); ctx.stroke();
        ctx.globalAlpha = 1;
      }
      // Glowing marker dot
      ctx.fillStyle = color;
      ctx.shadowColor = color;
      ctx.shadowBlur = isFocus ? 16 : 9;
      ctx.beginPath(); ctx.arc(p.x, p.y, r, 0, Math.PI * 2); ctx.fill();
      ctx.shadowBlur = 0;
      // Inner white core for servers / focused nodes
      if (m.kind === 'server' || isFocus) {
        ctx.fillStyle = '#fff';
        ctx.beginPath(); ctx.arc(p.x, p.y, r * 0.42, 0, Math.PI * 2); ctx.fill();
      }
      // Label for servers & focused nodes
      if (front && (m.kind === 'server' || isFocus)) {
        ctx.font = '600 11px -apple-system, BlinkMacSystemFont, "PingFang SC", sans-serif';
        ctx.fillStyle = dark ? '#f5f7fa' : '#15181f';
        ctx.fillText(m.label, p.x + r + 5, p.y + 4);
      }
      ctx.restore();

      if (front) projectedMarkers.push({ ...m, x: p.x, y: p.y, r: r + 7 });
    }

    raf = requestAnimationFrame(draw);
  }

  function hitTest(px, py) {
    for (let i = projectedMarkers.length - 1; i >= 0; i--) {
      const m = projectedMarkers[i];
      if (Math.hypot(px - m.x, py - m.y) <= Math.max(14, m.r)) return m;
    }
    for (const a of projectedArcs) {
      if (Math.hypot(px - a.x, py - a.y) <= 14) return a;
    }
    return null;
  }

  function bindCanvas() {
    const canvas = $id('globe-canvas');
    if (!canvas || canvas.dataset.bound) return;
    canvas.dataset.bound = '1';
    let downX = 0, downY = 0;

    canvas.addEventListener('pointerdown', (e) => {
      dragging = true; flying = false;
      dragX = downX = e.clientX; dragY = downY = e.clientY;
      vx = vy = 0;
      canvas.setPointerCapture(e.pointerId);
    });
    canvas.addEventListener('pointermove', (e) => {
      const rect = canvas.getBoundingClientRect();
      if (dragging) {
        const dx = e.clientX - dragX, dy = e.clientY - dragY;
        dragX = e.clientX; dragY = e.clientY;
        const speed = 0.006 / Math.max(0.7, zoom);
        rotLon -= dx * speed;
        rotLat = Math.max(-1.25, Math.min(1.25, rotLat + dy * speed));
        vx = -dx * speed * 0.5; vy = dy * speed * 0.5;
        return;
      }
      const hit = hitTest(e.clientX - rect.left, e.clientY - rect.top);
      hovered = hit;
      canvas.style.cursor = hit ? 'pointer' : 'grab';
      if (hit && !selected) renderTooltip(hit);
      else if (!hit && !selected) renderTooltip(null);
    });
    canvas.addEventListener('pointerup', (e) => {
      const moved = Math.hypot(e.clientX - downX, e.clientY - downY);
      dragging = false;
      if (moved < 6) {
        const rect = canvas.getBoundingClientRect();
        const hit = hitTest(e.clientX - rect.left, e.clientY - rect.top);
        selected = hit;
        if (hit) {
          if (hit.lat || hit.lon) flyTo(hit.lat, hit.lon, 1.35);
          renderTooltip(hit);
        } else {
          renderTooltip(null);
        }
        renderEntityList();
      }
    });
    canvas.addEventListener('wheel', (e) => {
      e.preventDefault();
      targetZoom = Math.max(0.72, Math.min(2.2, targetZoom * (e.deltaY > 0 ? 0.9 : 1.1)));
    }, { passive: false });
  }

  function bindControls() {
    const root = $id('globe-page');
    if (!root || root.dataset.wired) return;
    root.dataset.wired = '1';

    root.querySelectorAll('[data-globe-mode]').forEach((b) => {
      b.onclick = () => {
        viewMode = b.dataset.globeMode;
        root.querySelectorAll('[data-globe-mode]').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
        renderEntityList();
      };
    });
    root.querySelectorAll('[data-globe-status]').forEach((b) => {
      b.onclick = () => {
        statusFilter = b.dataset.globeStatus;
        root.querySelectorAll('[data-globe-status]').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
        renderEntityList();
      };
    });
    const search = $id('globe-search');
    if (search) search.oninput = () => { searchText = search.value; renderEntityList(); };
    const autoBtn = $id('globe-autorotate');
    if (autoBtn) autoBtn.onclick = () => { autoRotate = !autoRotate; autoBtn.setAttribute('aria-pressed', String(autoRotate)); };
    const resetBtn = $id('globe-reset');
    if (resetBtn) resetBtn.onclick = resetView;
    const refreshBtn = $id('globe-refresh');
    if (refreshBtn) refreshBtn.onclick = () => refresh(true);
    const probeBtn = $id('globe-batch-probe');
    if (probeBtn) probeBtn.onclick = async () => {
      if (probeBtn.disabled) return;
      probeBtn.disabled = true;
      probeBtn.setAttribute('aria-busy', 'true');
      probeBtn.textContent = '测活中…';
      try {
        const job = await api('admin/outbounds', 'POST', { action: 'batch-test' });
        const poll = async () => {
          if (!active) return;
          const st = await api('admin/outbounds/batch-status?id=' + encodeURIComponent(job.job_id));
          probeBtn.textContent = `测活 ${st.done || 0}/${st.total || 0}`;
          if (st.state === 'running') {
            setTimeout(() => poll().catch(() => {}), 900);
          } else {
            probeBtn.disabled = false;
            probeBtn.removeAttribute('aria-busy');
            probeBtn.textContent = '一键测活';
            UI.notify(`测活完成：${st.ok || 0} 正常，${st.failed || 0} 异常`, 'success');
            await refresh(true);
          }
        };
        await poll();
      } catch (e) {
        probeBtn.disabled = false;
        probeBtn.removeAttribute('aria-busy');
        probeBtn.textContent = '一键测活';
        UI.notify('测活失败：' + e.message, 'error');
      }
    };
    const toggleList = $id('globe-list-toggle');
    if (toggleList) toggleList.onclick = () => {
      const side = $id('globe-sidebar');
      if (!side) return;
      side.classList.toggle('is-collapsed');
      toggleList.textContent = side.classList.contains('is-collapsed') ? '展开节点列表' : '收起列表';
    };
  }

  function onKeyDown(e) {
    if (active && e.key === 'Escape' && selected) {
      e.preventDefault();
      closeTooltip();
    }
  }

  async function refresh(force = false) {
    if (!active && !force) return;
    try {
      data = await api('topology');
      renderKPIs();
      renderEntityList();
      if (selected) {
        const all = buildMarkers().markers;
        const updated = all.find((x) => x.id === selected.id);
        if (updated) { selected = updated; renderTooltip(updated); }
        else closeTooltip();
      }
    } catch (e) {
      UI.notify('加载 3D 拓扑失败：' + e.message, 'error');
    }
  }

  async function open() {
    active = true;
    bindControls();
    bindCanvas();
    document.addEventListener('keydown', onKeyDown);
    await loadWorldScript();
    await refresh(true);
    if (!raf) { lastTs = 0; raf = requestAnimationFrame(draw); }
  }

  function close() {
    active = false;
    if (raf) { cancelAnimationFrame(raf); raf = 0; }
    document.removeEventListener('keydown', onKeyDown);
    selected = null;
    hovered = null;
    projectedMarkers = [];
    projectedArcs = [];
    const card = $id('globe-tooltip');
    if (card) { card.hidden = true; card.replaceChildren(); }
    const kpis = $id('globe-kpis');
    if (kpis) kpis.replaceChildren();
    const list = $id('globe-entity-list');
    if (list) list.replaceChildren();
    const canvas = $id('globe-canvas');
    if (canvas) { canvas.width = 0; canvas.height = 0; }
  }

  return { open, close, refresh, flyTo };
})();
