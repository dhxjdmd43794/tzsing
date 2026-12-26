'use strict';
// Node menu, binary outbound editor (直连 | 中转 + inline new outbound), rename, policy & delete.
const NodeControl = (() => {
  let menu = null, editor = null, key = null;
  const deleting = new Set();
  function invalidate() { menu?.force(); editor?.force(); menu = null; editor = null; key = null; }
  function reconcile() { if (key && !rows.has(key)) invalidate(); }
  async function gate(id) { return api('control/status?' + new URLSearchParams({ node_id: id })); }

  async function share(id, action, trigger, family = '') {
    const r = rows.get(id); if (!r) return;
    const body = node('form', 'control-body'), notice = node('p', 'notice', r.t.accounting === 'unavailable' ? '仅读取当前身份的连接凭据；共享原有监听器。' : '仅在本次操作中读取连接凭据；请勿转发。'), label = node('label', '', '选择入站认证资料'), select = node('select'), confirm = node('button', 'primary', action === 'view' ? '查看节点链接' : '复制并' + (action === 'copy' ? '使用' : '从客户端剪贴板导入')), status = node('p', 'muted');
    label.append(select); body.append(notice, label, confirm, status); confirm.disabled = true;
    let live = true, busy = false, secret = '', shareGate = null;
    const m = UI.modal(action === 'copy' ? (family === 'ipv6' ? '复制 IPv6 节点链接' : '复制节点链接') : action === 'view' ? '查看节点链接' : action === 'import_shadowrocket' ? '导入 Shadowrocket' : '导入 v2rayN', body, { trigger, onClose: () => { live = false; secret = ''; body.replaceChildren(); if (editor === m) editor = null; } });
    editor = m;
    try {
      const g = await gate(id); if (!live) return;
      if (!g.share || !g.actions?.[action] || (family === 'ipv6' && !g.ipv6_share)) throw Error(g.reason || '此入站不支持该操作');
      shareGate = g; for (const p of g.profiles || []) select.add(new Option(p.label, p.id)); confirm.disabled = !select.options.length;
    } catch (e) { text(status, e.message); }
    body.onsubmit = async (e) => {
      e.preventDefault(); if (busy || !live) return; busy = true; confirm.disabled = true;
      try {
        if (!shareGate) throw Error('请重新打开菜单后操作');
        const nonce = shareGate.nonce; shareGate = null;
        const retrieve = async () => { const res = await api('control/share', 'POST', { node_id: id, nonce, action, family, profile: select.value }); if (!live) throw Error('操作已关闭'); return res.link; };
        if (action === 'view') { secret = await retrieve(); if (!live) return; }
        else { const copied = await UI.copyRequested(retrieve); if (live && copied) text(status, action === 'copy' ? '' : ('已复制，请在 ' + (action === 'import_shadowrocket' ? 'Shadowrocket' : 'v2rayN') + ' 中选择“从剪贴板导入”。')); }
        if (action === 'view') { let input = body.querySelector('textarea'); if (!input) { input = node('textarea'); input.readOnly = true; input.rows = 4; input.autocomplete = 'off'; input.spellcheck = false; body.append(input); } input.value = secret; text(status, '关闭后清除；请勿截图或转发。'); }
      } catch (err) { if (live) { text(status, ''); UI.notify(err.message, 'error'); } }
      finally { secret = ''; busy = false; if (live) { try { shareGate = await gate(id); } catch {} confirm.disabled = !shareGate; } }
    };
  }

  function detectCurrentOutbound(r) {
    if (r?.t?.egresses?.length) {
      const relay = r.t.egresses.find((p) => p.type !== 'direct');
      return relay ? relay.tag : (r.t.egresses[0].tag || 'direct');
    }
    return r?.t?.egress || 'direct';
  }

  async function edit(id, trigger, restoreOnly = false, readOnly = false) {
    if (!me) return;
    const r = rows.get(id); if (!r) return;
    const body = node('div', 'control-body');
    const info = node('p', '', r.t.name);
    const notice = node('p', 'notice', '正在获取出站路由配置…');
    const form = node('form', 'uuid-form');
    const status = node('p', 'muted');
    const saveBtn = node('button', 'primary', restoreOnly ? '恢复原始出站' : '保存出站路由');
    body.append(info, notice, form, status);

    let live = true, busy = false, editVersion = '', mode = 'direct', relaySub = 'existing';
    let inlineBuilder = null, relaySel = null, obSearch = null, allOutbounds = [];
    const curOb = detectCurrentOutbound(r);
    mode = curOb && curOb !== 'direct' ? 'relay' : 'direct';

    key = id;
    const m = UI.modal(restoreOnly ? '恢复原始出站' : '编辑入站出站路由', body, { trigger, onClose: () => { live = false; if (editor === m) editor = null; if (!menu && !editor) key = null; } });
    editor = m;

    const userChoice = me.role !== 'admin' && !restoreOnly && !readOnly;

    try {
      const g = await gate(id);
      if (!live) return;
      editVersion = g.edit_version || '';
      text(notice, g.reason);
      allOutbounds = g.outbounds || [];

      if (restoreOnly) {
        form.append(saveBtn);
        saveBtn.disabled = !g.restore;
      } else if (userChoice) {
        relaySel = node('select');
        for (const o of allOutbounds) relaySel.add(Object.assign(outboundOption(o, o.current ? ' · 当前出站' : ''), { selected: !!o.current }));
        const l = node('label', '', '可选出站'); l.append(relaySel);
        form.append(l, saveBtn);
        saveBtn.disabled = !g.apply || !relaySel.options.length;
      } else {
        // Admin binary route editor: 直连 | 中转 (Existing OR Inline New Outbound)
        const modeTabs = node('div', 'source-tabs');
        const directBtn = node('button', '', '直连'); directBtn.type = 'button';
        const relayBtn = node('button', '', '中转'); relayBtn.type = 'button';
        modeTabs.append(directBtn, relayBtn);
        form.append(modeTabs);

        const directHint = node('div', 'direct-route-callout');
        directHint.append(node('span', 'status-dot status-dot--online'), node('span', '', '流量将直接从当前服务器出口发出 (direct)'));
        form.append(directHint);

        const relaySlot = node('div', 'relay-slot');
        form.append(relaySlot);

        const relayPanel = node('div', 'relay-sub-panel');
        const subTabs = node('div', 'source-tabs relay-sub-tabs');
        const existBtn = node('button', '', '选择已有出站'); existBtn.type = 'button';
        const newBtn = node('button', '', '粘贴链接新建'); newBtn.type = 'button';
        subTabs.append(existBtn, newBtn);
        relayPanel.append(subTabs);

        const existBox = node('div', 'relay-existing-box');
        obSearch = node('input'); obSearch.type = 'search'; obSearch.placeholder = '搜索出站名称、Tag、国家或 IP…';
        relaySel = node('select');
        const relayOpts = allOutbounds.filter((o) => o.type !== 'direct');
        const renderRelayOpts = () => {
          const q = obSearch.value.trim().toLowerCase();
          const prev = relaySel.value || curOb;
          relaySel.replaceChildren();
          const matches = relayOpts.filter((o) => !q || [o.name, o.tag, o.type, o.country, o.exit_ip, o.server].filter(Boolean).join(' ').toLowerCase().includes(q));
          for (const o of matches) relaySel.add(new Option(OutboundInlineBuilder.formatOptionLabel(o), o.tag));
          if (!matches.length) relaySel.add(new Option('暂无匹配中转出站', ''));
          if (prev && [...relaySel.options].some((x) => x.value === prev)) relaySel.value = prev;
        };
        obSearch.oninput = renderRelayOpts; renderRelayOpts();
        const selL = node('label', '', '选择落地中转出站'); selL.append(obSearch, relaySel);
        existBox.append(selL);

        const inlineBox = node('div', 'relay-inline-box');
        inlineBuilder = OutboundInlineBuilder.create(inlineBox);
        relayPanel.append(existBox, inlineBox);
        form.append(saveBtn);

        const sync = () => {
          directBtn.setAttribute('aria-pressed', String(mode === 'direct'));
          relayBtn.setAttribute('aria-pressed', String(mode === 'relay'));
          directHint.hidden = mode !== 'direct';
          if (mode === 'relay') {
            if (!relaySlot.contains(relayPanel)) relaySlot.replaceChildren(relayPanel);
            relaySlot.hidden = false;
            relayPanel.hidden = false;
          } else {
            relaySlot.replaceChildren();
            relaySlot.hidden = true;
            relayPanel.hidden = true;
          }
          existBtn.setAttribute('aria-pressed', String(relaySub === 'existing'));
          newBtn.setAttribute('aria-pressed', String(relaySub === 'inline'));
          existBox.hidden = relaySub !== 'existing';
          inlineBox.hidden = relaySub !== 'inline';
        };
        directBtn.onclick = () => { mode = 'direct'; sync(); };
        relayBtn.onclick = () => { mode = 'relay'; sync(); };
        existBtn.onclick = () => { relaySub = 'existing'; sync(); };
        newBtn.onclick = () => { relaySub = 'inline'; sync(); };
        sync();
        saveBtn.disabled = !g.apply || readOnly;
      }
    } catch (e) { if (live) text(notice, e.message); }

    form.onsubmit = async (e) => {
      e.preventDefault();
      if (busy || saveBtn.disabled) return;
      busy = true; saveBtn.disabled = true; saveBtn.setAttribute('aria-busy', 'true');
      try {
        const g = await gate(id); if (!live) return;
        let payload = { node_id: id, nonce: g.nonce, edit_version: g.edit_version || editVersion };
        let changeSummary = '';
        if (restoreOnly) {
          changeSummary = '恢复原始出站';
        } else if (userChoice) {
          payload.outbound = relaySel.value;
          changeSummary = '绑定出站：' + (relaySel.selectedOptions[0]?.text || relaySel.value);
        } else {
          payload.binary_mode = true;
          if (mode === 'direct') {
            payload.outbound = 'direct';
            changeSummary = '切换为「直连 (direct)」';
          } else if (relaySub === 'existing') {
            if (!relaySel.value) throw Error('请选择一个已有中转出站');
            payload.outbound = relaySel.value;
            changeSummary = '切换为中转：' + (relaySel.selectedOptions[0]?.text || relaySel.value);
          } else {
            const built = inlineBuilder.build();
            payload.new_outbound = built.new_outbound;
            payload.new_outbound_name = built.new_outbound_name;
            changeSummary = `新建并绑定中转出站「${built.new_outbound_name}」(${built.new_outbound.create_tag})`;
          }
        }
        text(status, '正在校验配置与出站连通性…');
        const p = await api('control/' + (restoreOnly ? 'restore-preview' : 'preview'), 'POST', payload);
        if (!live) return;
        if (!p.writable || !p.effects) throw Error(p.reason || '配置写入条件未满足');
        if (!await UI.confirm(restoreOnly ? '确认恢复原始出站？' : '确认更新入站出站路由？', confirmationText(r, p.effects, changeSummary), '确认应用')) return;
        if (!live) return;
        text(status, '正在原子写入并重载 sing-box…');
        if (!await ConfigTransactions.submit('control/' + (restoreOnly ? 'restore' : 'apply'), { node_id: id, nonce: p.nonce }, restoreOnly ? '原始出站已恢复' : '入站出站路由已更新')) return;
        if (live) { m.force(); UI.notify(restoreOnly ? '原始出站已恢复' : '入站出站路由已更新', 'success'); update(await api('snapshot')); if (currentPage === 'nodes') await loadNodeAdmin(); }
      } catch (err) {
        if (live) { text(status, err.message); UI.notify(err.message, 'error'); }
      } finally {
        busy = false; if (live) { saveBtn.disabled = false; saveBtn.removeAttribute('aria-busy'); }
      }
    };
  }

  async function rename(id, trigger) {
    const r = rows.get(id); if (!r) return;
    const form = node('form'), label = node('label', '', '显示别名'), input = node('input'), save = node('button', 'primary', '保存名称');
    input.value = me?.role === 'admin' ? (r.t.global_name || '') : r.t.name; input.placeholder = r.t.name; input.maxLength = 128;
    label.append(input); form.append(node('p', 'notice', '只修改显示名称。留空恢复原名称。'), label, save);
    let saved = false; const original = input.value, m = UI.modal('重命名', form, { trigger, dirty: () => !saved && input.value !== original });
    editor = m;
    form.onsubmit = async (e) => {
      e.preventDefault(); if (save.disabled) return; save.disabled = true;
      try { await api(me?.role === 'admin' ? 'admin/nodes' : 'alias', me?.role === 'admin' ? 'PATCH' : 'PUT', { node_id: id, name: input.value }); saved = true; m.force(); update(await api('snapshot')); if (currentPage === 'nodes') await loadNodeAdmin(); message('显示名称已保存'); }
      catch (e) { message(e.message); } finally { save.disabled = false; }
    };
  }

  async function policy(id, trigger) {
    const r = rows.get(id); if (!r) return;
    let value = r.t, ready = false, reason = '';
    try { const p = await api('node-policy?' + new URLSearchParams({ node_id: id })); value = p.policy; ready = p.ready; } catch (e) { reason = e.message; }
    const f = node('form', 'control-body'), fields = PolicyFields.create(f, value, ready), state = node('p', 'notice', reason || ('当前状态：' + policyLabel(value.status || r.t.policy_state))), save = node('button', 'primary', '保存策略');
    save.disabled = !ready; f.append(state, save);
    let live = true; const m = UI.modal('额度与有效期', f, { trigger, onClose: () => live = false }); editor = m;
    f.onsubmit = async (e) => {
      e.preventDefault(); if (save.disabled || !f.reportValidity()) return; save.disabled = true;
      try {
        const values = fields.read();
        let p = await api('node-policy', 'POST', { node_id: id, action: 'preview', policy: values }); if (!live) return;
        if (!await UI.confirm('确认更新此 UUID 的策略', r.t.name + '\n月额度：' + (values.quota ? bytes(values.quota) : '不限') + '\n到期：' + (values.expires_at ? when(values.expires_at) + ' · ' + fields.zone : '未设置') + '\n重置：每月 ' + values.billing_day + ' 日 · ' + values.timezone, '确认保存', {
          onConfirm: async () => {
            if (!live) throw Error('编辑已关闭，请重新打开');
            if (!p) p = await api('node-policy', 'POST', { node_id: id, action: 'preview', policy: values });
            const nonce = p.nonce; p = null;
            await api('node-policy', 'POST', { node_id: id, action: 'apply', nonce });
          }
        })) return;
        if (live) { m.force(); UI.notify('策略已生效', 'success'); try { update(await api('snapshot')); if (currentPage === 'nodes') await loadNodeAdmin(); } catch {} }
      } catch (err) { if (live) UI.notify(err.message, 'error'); } finally { if (live) save.disabled = false; }
    };
  }

  async function show(id, trigger) {
    if (!me) return; menu?.force(); const r = rows.get(id); if (!r) return; key = id;
    const body = node('div', 'action-list'), items = []; let personal = null;
    for (const [title, action] of [['重命名显示名称', 'rename'], ['修改 NAME（认证用户名称）', 'auth-name'], ['编辑月流量额度', 'quota'], ['编辑到期时间', 'expiry'], ['启用 / 停用', 'state'], ['查看流量详情', 'details']]) {
      if (action === 'auth-name' && (!r.t.auth_id || r.t.type !== 'vless')) continue;
      if (me?.role !== 'admin' && action !== 'details' && (action !== 'rename' || !operations.rename)) continue;
      const b = node('button', 'action-item', ''); b.type = 'button';
      b.append(UI.icon(({ rename: 'edit', 'auth-name': 'edit', details: 'chart', quota: 'quota', expiry: 'calendar', state: 'power' })[action]), node('span', '', title));
      body.append(b);
      b.onclick = () => { m.force(); if (action === 'auth-name') authName(id, trigger); else if (action === 'rename') rename(id, trigger); else if (action === 'details') showHistory(id); else if (action === 'state') mutate(id, trigger); else policy(id, trigger); };
    }
    if (me.role !== 'admin') { personal = node('button', 'action-item'); personal.append(UI.icon('outbounds'), node('span', '', '管理个人出站')); personal.hidden = true; personal.type = 'button'; personal.onclick = () => { m.force(); PersonalOutbounds.open(id, trigger); }; body.append(personal); }
    for (const [title, icon, action] of [['导入 Shadowrocket', 'import', 'import_shadowrocket'], ['导入 v2rayN', 'import', 'import_v2rayn'], ['复制节点链接', 'copy', 'copy'], ['复制 IPv6 节点链接', 'copy', 'copy_ipv6'], ['查看节点链接', 'info', 'view'], ['编辑出站路由（直连 / 中转）', 'change', 'change']]) {
      const b = node('button', 'action-item'); b.type = 'button'; b.disabled = true;
      b.append(UI.icon(icon), node('span', '', title)); body.append(b);
      const family = action === 'copy_ipv6' ? 'ipv6' : ''; const permission = family ? 'copy' : action;
      items.push([b, permission, family]);
      if (me?.role !== 'admin') b.hidden = !operations[permission];
      b.onclick = () => { if (b.disabled) return; m.force(); if (action === 'change') edit(id, trigger, false); else share(id, permission, trigger, family); };
    }
    const status = node('p', 'notice', '正在检查独立权限与入站资料…'); body.append(status);
    const del = node('button', 'action-item danger'); del.hidden = me?.role !== 'admin'; del.type = 'button'; del.disabled = true; del.append(UI.icon('delete'), node('span', '', '删除节点')); del.onclick = () => { m.force(); mutate(id, trigger, 'delete'); }; body.append(del);
    const m = UI.modal(r.t.name, body, { trigger, variant: 'action-sheet', onClose: () => { if (menu === m) menu = null; if (!editor && !menu) key = null; } });
    menu = m;
    try {
      const g = await gate(id); if (menu !== m || !m.d.open) return;
      if (personal) personal.hidden = !operations.change || !g.actions?.change;
      del.disabled = !g.delete; del.title = g.delete_reason || '';
      for (const [b, action, family] of items) {
        if (me?.role !== 'admin') b.hidden = !g.actions?.[action];
        b.disabled = action === 'change' ? !g.apply || g.actions?.change === false : !g.share || !g.actions?.[action] || (family === 'ipv6' && !g.ipv6_share);
      }
      text(status, g.reason + (g.delete_reason ? '；删除：' + g.delete_reason : ''));
    } catch (e) { if (menu === m) text(status, e.message); }
  }

  function confirmationText(r, e, change) {
    if (!e) return '缺少可靠影响预览，请重新预览。';
    return r.t.name + ' · ' + (r.t.auth_name || r.t.auth_id?.slice(0, 12) || r.t.inbound_tag || '') + '\n修改：' + change + '\n将执行 sing-box check 校验并重启实例（端口 ' + e.shared_listener + '，影响 ' + e.instance_users + ' 个身份），失败自动回滚。';
  }

  async function remove(id, trigger) {
    const r = rows.get(id); if (!r || me?.role !== 'admin' || deleting.has(id)) return;
    deleting.add(id);
    try {
      const description = r.t.name + ' · ' + r.t.type + '\n删除当前 UUID 及独占路由规则；保留共享监听器及其他 UUID。\n应用前通过 sing-box check 校验，失败自动回滚。';
      if (!await UI.confirm('确认删除节点', description, '删除节点', {
        onConfirm: async () => {
          const g = await gate(id); if (!g.delete) throw Error(g.delete_reason || g.reason || '目标当前不能安全删除');
          const p = await api('control/preview', 'POST', { node_id: id, nonce: g.nonce, action: 'delete' });
          if (!p.writable || !p.effects) throw Error(p.reason || '缺少可靠删除预览');
          if (!await ConfigTransactions.submit('control/apply', { node_id: id, nonce: p.nonce }, '节点已删除')) return;
        }
      })) return;
      if (ConfigTransactions.pending()) return;
      UI.notify('节点已删除', 'success'); try { update(await api('snapshot')); if (currentPage === 'nodes') await loadNodeAdmin(); } catch {}
    } finally { deleting.delete(id); trigger?.focus(); }
  }

  async function mutate(id, trigger, action) {
    if (action === 'delete') return remove(id, trigger);
    const r = rows.get(id); if (!r || me?.role !== 'admin') return;
    const body = node('form', 'control-body'), select = node('select'), preview = node('p', 'notice'), save = node('button', 'primary', '配置预览'), cancel = node('button', '', '取消'), actions = node('div', 'row-actions');
    for (const [value, label] of [['disable', '停用当前 UUID'], ['enable', '启用当前 UUID']]) select.add(new Option(label, value));
    cancel.type = 'button'; actions.append(cancel, save); body.append(select, preview, actions);
    let live = true; const m = UI.modal('启用 / 停用 UUID', body, { trigger, onClose: () => live = false }); editor = m; cancel.onclick = () => m.close();
    body.onsubmit = async (e) => {
      e.preventDefault(); if (save.disabled) return; save.disabled = true;
      try {
        const g = await gate(id); let p = await api('control/preview', 'POST', { node_id: id, nonce: g.nonce, action: select.value }); if (!live) return;
        text(preview, p.reason || p.impact); if (!p.writable || !p.effects) throw Error(p.reason || '配置写入条件未满足');
        if (!await UI.confirm('确认应用', confirmationText(r, p.effects, select.selectedOptions[0].text), '确认应用', {
          onConfirm: async () => {
            if (!live) throw Error('操作已关闭');
            if (!p) { const g2 = await gate(id); p = await api('control/preview', 'POST', { node_id: id, nonce: g2.nonce, action: select.value }); }
            const nonce = p.nonce; p = null;
            await ConfigTransactions.submit('control/apply', { node_id: id, nonce }, '节点配置已应用');
          }
        })) return;
        if (ConfigTransactions.pending()) return;
        if (live) { m.force(); UI.notify('节点配置已应用', 'success'); try { update(await api('snapshot')); if (currentPage === 'nodes') await loadNodeAdmin(); } catch {} }
      } catch (err) { if (live) { text(preview, ''); UI.notify(err.message, 'error'); } } finally { if (live) save.disabled = false; }
    };
  }

  async function authName(id, trigger) {
    const r = rows.get(id); if (!r || me?.role !== 'admin') return;
    const f = node('form', 'control-body'), label = node('label', '', 'NAME（认证用户名称）'), input = node('input'), save = node('button', 'primary', '预览修改 NAME');
    input.value = r.t.auth_name || ''; input.required = true; input.maxLength = 128; label.append(input);
    f.append(node('p', 'notice', '修改真实认证名称并同步认证路由；UUID、监听端口、密钥、权限及流量历史保留。'), label, save);
    let live = true; const m = UI.modal('修改入站 NAME', f, { trigger, onClose: () => live = false }); editor = m; save.disabled = true;
    try { const g = await gate(id); if (!live) return; input.value = g.auth_name || ''; save.disabled = !g.auth_name; } catch (e) { if (live) UI.notify(e.message, 'error'); }
    f.onsubmit = async (e) => {
      e.preventDefault(); if (save.disabled || !f.reportValidity()) return; save.disabled = true; input.disabled = true;
      try {
        let p; const preview = async () => { const g = await gate(id); p = await api('control/preview', 'POST', { node_id: id, nonce: g.nonce, edit_version: g.edit_version, action: 'auth-name', auth_name: input.value.trim() }); if (!p.writable || !p.effects) throw Error(p.reason || '配置写入条件未满足'); };
        await preview(); if (!live) return;
        let result;
        if (!await UI.confirm('确认修改入站 NAME', confirmationText(r, p.effects, 'NAME：' + input.value.trim()), '确认应用', {
          onConfirm: async () => { if (!live) throw Error('编辑已关闭'); if (!p) await preview(); const nonce = p.nonce; p = null; result = await ConfigTransactions.submit('control/apply', { node_id: id, nonce }, '入站 NAME 已修改'); }
        })) return;
        if (!result || !live) return; m.force(); UI.notify('入站 NAME 已修改', 'success'); update(await api('snapshot')); if (currentPage === 'nodes') await loadNodeAdmin();
      } catch (e) { if (live) UI.notify(e.message, 'error'); } finally { if (live) { save.disabled = false; input.disabled = false; } }
    };
  }

  async function mount(id, host) {
    const r = rows.get(id); if (!r || me?.role !== 'admin') return;
    const nameForm = node('form'), name = node('input'), saveName = node('button', 'primary', '保存名称');
    name.value = r.t.global_name || r.t.name; name.maxLength = 128; const label = node('label', '', '显示名称'); label.append(name); nameForm.append(label, saveName); host.append(nameForm);
    nameForm.onsubmit = async (e) => {
      e.preventDefault(); if (saveName.disabled) return; saveName.disabled = true;
      try { await api('admin/nodes', 'PATCH', { node_id: id, name: name.value }); update(await api('snapshot')); UI.notify('名称已保存', 'success'); }
      catch (e) { UI.notify(e.message, 'error'); } finally { saveName.disabled = false; }
    };
    const tools = node('div', 'row-actions');
    for (const [title, fn, cls] of [
      ['编辑出站路由（直连 / 中转）', (b) => edit(id, b, false), 'primary'],
      ['修改 NAME', (b) => authName(id, b), ''],
      ['额度与有效期', (b) => policy(id, b), ''],
      ['启用 / 停用', (b) => mutate(id, b), ''],
      ['删除入站', (b) => mutate(id, b, 'delete'), 'danger'],
    ]) {
      const b = node('button', cls, title); b.type = 'button'; b.onclick = () => fn(b); tools.append(b);
    }
    host.append(tools);
  }

  return { show, reconcile, invalidate, mount };
})();
