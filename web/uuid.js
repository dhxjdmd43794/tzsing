'use strict';
// Add Inbound Node (strict binary routing: 直连 | 中转, with inline new outbound creation).
const UUIDEditor = (() => {
  let form = null, revision = 0, timer = null, checking = false, until = 0;
  const key = () => prefix + ':uuid-operation:' + me?.id;
  function pending() { try { return JSON.parse(localStorage.getItem(key()) || 'null'); } catch { return null; } }
  async function bounded(path, method = 'GET', body) { return api(path, method, body, { signal: AbortSignal.timeout(12000) }); }
  function pause() { clearTimeout(timer); timer = null; until = 0; }
  function resume() { if (me?.role !== 'admin' || !pending()) return; if (!until) until = Date.now() + 180000; check(); }

  async function check() {
    if (checking || me?.role !== 'admin') return;
    const op = pending(), storageKey = key(); if (!op) return;
    checking = true; clearTimeout(timer);
    try {
      let result;
      try { result = await bounded('admin/node-transaction?id=' + encodeURIComponent(op.id)); } catch (e) {
        if (e.status !== 404) throw e;
        await bounded('admin/node-create', 'POST', { server: op.server, nonce: op.id });
        return;
      }
      if (storageKey !== key() || me?.role !== 'admin') return;
      if (result.state === 'succeeded' || result.state === 'failed') {
        localStorage.removeItem(key()); until = 0;
        UI.notify(result.state === 'succeeded' ? '入站节点已创建并生效' : result.error || '添加未生效，已结束事务', result.state === 'succeeded' ? 'success' : 'error');
        await bounded('snapshot').then(update);
        if (currentPage === 'add-node') navigate('overview');
        return;
      }
      if (result.state === 'uncertain') { until = 0; UI.notify('正在确认：需要管理员检查控制器恢复状态；原事务已保留，请勿重复添加', 'info'); return; }
    } catch (e) {
      if (e.status === 401 || e.status === 403) { pause(); return; }
      if (e.status === 409 || e.status === 422) { localStorage.removeItem(key()); until = 0; UI.notify(e.message, 'error'); return; }
    } finally {
      checking = false;
      if (storageKey === key() && pending() && until) {
        if (Date.now() < until) timer = setTimeout(check, 2500);
        else { until = 0; UI.notify('正在确认：查询暂未完成，原事务已保留；恢复网络后自动查询，请勿重复添加', 'info'); }
      }
    }
  }
  window.addEventListener('online', resume);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) resume(); });

  function clear() { revision++; if (form) form.reset(); form = null; document.querySelector('#uuid-editor')?.replaceChildren(); }

  async function load() {
    clear();
    const rev = revision, host = document.querySelector('#uuid-editor');
    if (pending()) {
      const b = UI.make('button', '', '查询原添加事务'); b.onclick = resume;
      host.append(UI.make('p', 'notice', '已有入站节点添加事务等待确认，请勿重复提交。'), b);
      resume(); return;
    }
    host.append(UI.make('p', 'muted', '正在读取现有监听器与可用出站…'));
    try {
      const c = await bounded('admin/node-catalog');
      if (rev !== revision || me?.role !== 'admin') return;
      host.replaceChildren();
      const f = UI.make('form', 'uuid-form'); form = f;

      function group(title) { const fs = UI.make('fieldset', 'uuid-group'); fs.append(UI.make('legend', '', title)); f.append(fs); return fs; }
      function add(grp, k, label, type = 'text', value = '', disabled = false) {
        const l = UI.make('label', '', label), input = UI.make(type === 'select' ? 'select' : 'input');
        input.name = k; if (type !== 'select') input.type = type; input.value = value; input.disabled = disabled;
        l.append(input); grp.append(l); return input;
      }

      const basic = group('基础信息');
      const name = add(basic, 'name', '节点中文名称'); name.maxLength = 128; name.required = true; name.placeholder = '例如：美国住宅 01';
      const server = add(basic, 'server', '所属服务器', 'select'); server.add(new Option(c.server_id, c.server_id));
      const inbound = add(basic, 'inbound', '现有 VLESS REALITY 入站', 'select');
      for (const i of c.inbounds) inbound.add(new Option(`${i.tag} · ${i.users} 个 UUID`, i.tag));
      inbound.required = true;
      const listener = UI.make('p', 'muted'); basic.append(listener);
      const ipv6 = add(basic, 'ipv6', '兼容 IPv6 入站（同时提供 IPv6 节点链接）', 'checkbox'); ipv6.checked = true; ipv6.defaultChecked = true;
      const authName = add(basic, 'auth_name', 'NAME（可选，认证用户名称；留空自动生成）'); authName.maxLength = 128;
      const uuid = add(basic, 'uuid', 'UUID（留空由 Go 安全生成）'); uuid.autocomplete = 'off'; uuid.spellcheck = false; uuid.maxLength = 36; uuid.pattern = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}';

      const advBasic = UI.make('details', 'ssh-advanced');
      advBasic.append(UI.make('summary', '', '共享监听器只读信息（SNI / REALITY 握手目标）'));
      const sni = add(advBasic, 'sni', '共享客户端 SNI（只读）', 'text', '', true);
      const handshake = add(advBasic, 'handshake', '共享服务端 REALITY 握手目标（只读）', 'text', '', true);
      basic.append(advBasic);

      const describe = () => {
        const i = c.inbounds.find((x) => x.tag === inbound.value);
        ipv6.disabled = !i?.ipv6_ready; if (ipv6.disabled) ipv6.checked = false;
        sni.value = i?.sni || '未配置'; handshake.value = i?.handshake_server || '未配置';
        listener.textContent = i ? `复用现有监听端口 ${i.port}；外部 443 映射保持不变。` : '没有受支持的 REALITY 入站';
      };
      inbound.onchange = describe; describe();

      // Strict binary routing section: ONLY 直连 | 中转 (NO 原路由!)
      const routing = group('出站路由（直连 / 中转）');
      const modeTabs = UI.make('div', 'source-tabs');
      modeTabs.setAttribute('role', 'group'); modeTabs.setAttribute('aria-label', '出站路由模式');
      const directBtn = UI.make('button', '', '直连'); directBtn.type = 'button';
      const relayBtn = UI.make('button', '', '中转'); relayBtn.type = 'button';
      modeTabs.append(directBtn, relayBtn);
      routing.append(modeTabs);

      const directHint = UI.make('div', 'direct-route-callout');
      directHint.append(UI.make('span', 'status-dot status-dot--online'), UI.make('span', '', '流量将直接从当前服务器出口发出 (direct)'));
      routing.append(directHint);

      // Strict conditional slot: completely empty when direct mode is selected!
      const relaySlot = UI.make('div', 'relay-slot');
      routing.append(relaySlot);

      const relayPanel = UI.make('div', 'relay-sub-panel');
      const subTabs = UI.make('div', 'source-tabs relay-sub-tabs');
      const existingBtn = UI.make('button', '', '选择已有出站'); existingBtn.type = 'button';
      const inlineBtn = UI.make('button', '', '粘贴链接新建'); inlineBtn.type = 'button';
      subTabs.append(existingBtn, inlineBtn);
      relayPanel.append(subTabs);

      // Mode A: Searchable existing relay outbounds
      const existingBox = UI.make('div', 'relay-existing-box');
      const obSearch = UI.make('input'); obSearch.type = 'search'; obSearch.placeholder = '搜索已有出站名称、Tag、国家或 IP…';
      const outboundSel = UI.make('select'); outboundSel.name = 'outbound';
      const relayOutbounds = (c.outbounds || []).filter((o) => o.type !== 'direct');
      const fillRelayOptions = () => {
        const q = obSearch.value.trim().toLowerCase();
        const prev = outboundSel.value;
        outboundSel.replaceChildren();
        const matches = relayOutbounds.filter((o) => !q || [o.name, o.tag, o.type, o.country, o.exit_ip, o.server].filter(Boolean).join(' ').toLowerCase().includes(q));
        for (const o of matches) outboundSel.add(new Option(OutboundInlineBuilder.formatOptionLabel(o), o.tag));
        if (!matches.length) outboundSel.add(new Option(relayOutbounds.length ? '无匹配出站' : '暂无可用中转出站，请切换到「粘贴链接新建」', ''));
        if (prev && [...outboundSel.options].some((opt) => opt.value === prev)) outboundSel.value = prev;
      };
      obSearch.oninput = fillRelayOptions;
      fillRelayOptions();
      const selLabel = UI.make('label', '', '选择单个落地中转出站（名称 · 协议 · 国家/IP · 状态与延迟）');
      selLabel.append(obSearch, outboundSel);
      existingBox.append(selLabel);

      // Mode B: Inline create new outbound
      const inlineBox = UI.make('div', 'relay-inline-box');
      inlineBox.hidden = true;
      const inlineBuilder = OutboundInlineBuilder.create(inlineBox);

      relayPanel.append(existingBox, inlineBox);

      let routeMode = 'direct'; // direct | relay
      let relaySub = 'existing'; // existing | inline

      const syncMode = () => {
        directBtn.setAttribute('aria-pressed', String(routeMode === 'direct'));
        relayBtn.setAttribute('aria-pressed', String(routeMode === 'relay'));
        directHint.hidden = routeMode !== 'direct';
        if (routeMode === 'relay') {
          if (!relaySlot.contains(relayPanel)) relaySlot.replaceChildren(relayPanel);
          relaySlot.hidden = false;
          relayPanel.hidden = false;
        } else {
          relaySlot.replaceChildren();
          relaySlot.hidden = true;
          relayPanel.hidden = true;
        }
        existingBtn.setAttribute('aria-pressed', String(relaySub === 'existing'));
        inlineBtn.setAttribute('aria-pressed', String(relaySub === 'inline'));
        existingBox.hidden = relaySub !== 'existing';
        inlineBox.hidden = relaySub !== 'inline';
        outboundSel.required = routeMode === 'relay' && relaySub === 'existing';
      };
      directBtn.onclick = () => { routeMode = 'direct'; syncMode(); };
      relayBtn.onclick = () => { routeMode = 'relay'; syncMode(); };
      existingBtn.onclick = () => { relaySub = 'existing'; syncMode(); };
      inlineBtn.onclick = () => { relaySub = 'inline'; syncMode(); };
      syncMode();

      const limits = PolicyFields.create(f, {}, c.capabilities?.quota?.state === 'ready' && c.capabilities?.expires_at?.state === 'ready');
      const stateGroup = group('启用状态');
      const enabled = add(stateGroup, 'enabled', '添加后立即启用', 'checkbox'); enabled.checked = true;

      const actions = UI.make('div', 'row-actions uuid-actions');
      const preview = UI.make('button', 'primary', '添加入站节点');
      const cancel = UI.make('button', '', '取消'); cancel.type = 'button';
      const reset = UI.make('button', '', '重置'); reset.type = 'button';
      cancel.onclick = () => { clear(); navigate('overview'); };
      reset.onclick = () => { f.reset(); routeMode = 'direct'; relaySub = 'existing'; inlineBuilder.reset(); syncMode(); describe(); };
      actions.append(preview, cancel, reset);
      f.append(actions);
      host.append(UI.make('p', 'notice', c.reason), f);
      preview.disabled = !c.inbounds.length;

      f.onsubmit = async (e) => {
        e.preventDefault();
        if (preview.disabled || !f.reportValidity()) return;
        const nodeName = name.value.trim();
        let outboundVal = 'direct', inlineData = null, routeLabel = '直连 (direct)';
        if (routeMode === 'relay') {
          if (relaySub === 'existing') {
            if (!outboundSel.value) { UI.notify('请选择一个已有中转出站，或切换到「方式 B」粘贴链接新建', 'error'); return; }
            outboundVal = outboundSel.value;
            routeLabel = '中转 → ' + (outboundSel.selectedOptions[0]?.textContent || outboundVal);
          } else {
            try { inlineData = inlineBuilder.build(); } catch (err) { UI.notify(err.message, 'error'); return; }
            outboundVal = '';
            routeLabel = `中转 → 新建出站「${inlineData.new_outbound_name}」(${inlineData.new_outbound.create_tag})`;
          }
        }

        preview.disabled = true; preview.setAttribute('aria-busy', 'true');
        const controls = [...f.querySelectorAll('input,select,button,textarea')].filter((x) => x !== preview).map((x) => [x, x.disabled]);
        controls.forEach(([x]) => x.disabled = true);
        try {
          const nodePayload = {
            inbound: inbound.value, ipv6: ipv6.checked, name: nodeName,
            auth_name: authName.value.trim(), uuid: uuid.value.trim(),
            outbound: outboundVal, enabled: enabled.checked, ...limits.read(),
          };
          if (inlineData) {
            nodePayload.new_outbound = inlineData.new_outbound;
            nodePayload.new_outbound_name = inlineData.new_outbound_name;
          }
          const request = { server: server.value, node: nodePayload };
          let summary = await bounded('admin/node-preview', 'POST', request);
          if (rev !== revision || me?.role !== 'admin') return;
          if (!summary.writable) throw Error(summary.reason || c.reason || '生产写入未启用');
          const description = [
            `名称：${nodeName}`,
            `入站：${inbound.value}`,
            `路由：${routeLabel}`,
            summary.created_outbound_ip ? `新出站实测出口 IP：${summary.created_outbound_ip}` : '',
            `IPv6 链接：${ipv6.checked ? '提供' : '不提供'}`,
            '将在单次原子事务中完成：校验配置 -> 写入 -> 平滑重启 sing-box -> 健康检查；任一步失败自动回滚。'
          ].filter(Boolean).join('\n');
          if (!await UI.confirm('确认添加入站节点', description, '确认应用', {
            onConfirm: async () => {
              if (!summary) summary = await bounded('admin/node-preview', 'POST', request);
              if (!summary.writable) throw Error(summary.reason || '生产写入未启用');
              const nonce = summary.nonce; summary = null;
              localStorage.setItem(key(), JSON.stringify({ id: nonce, server: request.server }));
              try { await bounded('admin/node-create', 'POST', { server: request.server, nonce }); } catch (err) {
                if (err.status && err.status < 500) { localStorage.removeItem(key()); throw err; }
              }
              resume();
            }
          })) return;
          if (rev !== revision) return;
          uuid.value = ''; inlineBuilder.reset();
          UI.notify('添加事务已提交，正在确认配置应用结果', 'info');
          navigate('overview');
        } catch (err) {
          if (rev === revision) UI.notify(err.message, 'error');
        } finally {
          controls.forEach(([x, dis]) => x.disabled = dis);
          preview.disabled = false; preview.removeAttribute('aria-busy');
        }
      };
    } catch (e) {
      if (rev === revision) host.replaceChildren(UI.make('p', 'notice', e.message));
    }
  }
  return { load, clear, resume, pause };
})();
