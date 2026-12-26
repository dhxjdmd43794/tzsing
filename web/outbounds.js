'use strict';
// Shared inline outbound builder (used by Add Inbound & Edit Inbound) + Outbound Management Panel.
const OutboundInlineBuilder = (() => {
  const make = UI.make;

  function formatOptionLabel(o) {
    const dot = o.health_status === 'ok' ? '●' : o.health_status === 'failed' ? '✖' : '○';
    const proto = (o.type || o.protocol || '').toUpperCase();
    const loc = [o.country, o.exit_ip || o.server].filter(Boolean).join(' ');
    const lat = o.latency_ms > 0 ? `${o.latency_ms}ms` : '';
    const parts = [dot + ' ' + (o.name || o.tag), proto, loc, lat, `(${o.tag})`].filter(Boolean);
    return parts.join(' · ');
  }

  function create(host, opts = {}) {
    const wrap = make('div', 'inline-ob-builder');
    const linkLabel = make('label', '', '粘贴节点链接或家宽/独享代理（支持 socks/http/vless/vmess/trojan/ss/hy2/tuic 或 ip:port:user:pass）');
    const linkArea = make('textarea');
    linkArea.rows = 3;
    linkArea.placeholder = '例如：socks5://user:pass@1.2.3.4:1080#美国住宅 或 1.2.3.4:1080:user:pass';
    linkArea.autocomplete = 'off';
    linkArea.spellcheck = false;
    linkLabel.append(linkArea);

    const parseRow = make('div', 'inline-ob-parse-row');
    const defProto = make('select');
    defProto.setAttribute('aria-label', '无协议头默认类型');
    defProto.add(new Option('无协议头默认：SOCKS5', 'socks'));
    defProto.add(new Option('无协议头默认：HTTP', 'http'));
    const parseBtn = make('button', '', '解析链接');
    parseBtn.type = 'button';
    parseRow.append(defProto, parseBtn);

    const parsedBox = make('div', 'inline-ob-parsed');
    parsedBox.hidden = true;

    const metaGrid = make('div', 'inline-ob-grid');
    const nameL = make('label', '', '显示名称');
    const nameIn = make('input'); nameIn.maxLength = 128; nameIn.placeholder = '自动从备注/地址生成';
    nameL.append(nameIn);

    const tagL = make('label', '', '出站 Tag（唯一标识）');
    const tagIn = make('input'); tagIn.maxLength = 128; tagIn.pattern = '[a-zA-Z0-9_.@:\\-]{1,128}'; tagIn.placeholder = '英文/数字/连字符';
    const tagHint = make('small', 'muted');
    tagL.append(tagIn, tagHint);
    metaGrid.append(nameL, tagL);

    const summaryGrid = make('dl', 'detail-grid inline-ob-summary');
    const advDetails = make('details', 'inline-ob-adv');
    advDetails.append(make('summary', '', '核心参数微调（协议 / 地址 / 端口 / 认证 / SNI）'));
    const advGrid = make('div', 'inline-ob-grid');
    const srvIn = make('input'); srvIn.placeholder = '服务器地址';
    const portIn = make('input'); portIn.type = 'number'; portIn.min = 1; portIn.max = 65535;
    const userIn = make('input'); userIn.placeholder = '用户名（可选）'; userIn.autocomplete = 'off';
    const passIn = make('input'); passIn.type = 'password'; passIn.placeholder = '留空保持原链接认证'; passIn.autocomplete = 'new-password';
    const sniIn = make('input'); sniIn.placeholder = 'TLS SNI（可选）';
    for (const [lbl, el] of [['服务器地址', srvIn], ['端口', portIn], ['用户名', userIn], ['密码 / 密钥（覆盖）', passIn], ['TLS SNI', sniIn]]) {
      const l = make('label', '', lbl); l.append(el); advGrid.append(l);
    }
    advDetails.append(advGrid);

    const testRow = make('div', 'row-actions inline-ob-test-row');
    const testBtn = make('button', '', '测试连通性');
    testBtn.type = 'button';
    const testResult = make('span', 'muted', '保存前可先测试真实延迟与落地归属地');
    testRow.append(testBtn, testResult);

    parsedBox.append(metaGrid, summaryGrid, advDetails, testRow);
    const errBox = make('p', 'notice inline-ob-err');
    errBox.hidden = true;

    wrap.append(linkLabel, parseRow, errBox, parsedBox);
    host.append(wrap);

    let lastPreview = null, parseTimer = null, dirtyOverrides = false;

    const renderSummary = (p) => {
      summaryGrid.replaceChildren();
      const rows = [
        ['协议', (p.protocol || '').toUpperCase()],
        ['目标地址', `${p.server}:${p.port}`],
        ['传输 / 安全', `${p.transport || 'tcp'} · ${p.security || 'none'}`],
        ['认证', p.has_password ? (p.username ? `用户 ${p.username} + 密钥` : '已提供密码/UUID') : '无认证'],
      ];
      if (p.sni) rows.push(['SNI', p.sni]);
      for (const [k, v] of rows) summaryGrid.append(make('dt', '', k), make('dd', '', v));
    };

    const doParse = async (checkTagOnly = false) => {
      const raw = linkArea.value.trim();
      if (!raw) { parsedBox.hidden = true; errBox.hidden = true; lastPreview = null; opts.onChange?.(); return; }
      parseBtn.disabled = true;
      errBox.hidden = true;
      try {
        const res = await api('admin/outbounds', 'POST', {
          action: 'parse-link',
          default_protocol: defProto.value,
          node: { link: raw, create_tag: checkTagOnly ? tagIn.value.trim() : '' },
        });
        const p = res.preview;
        lastPreview = p;
        parsedBox.hidden = false;
        if (!checkTagOnly) {
          nameIn.value = p.suggested_name || '';
          tagIn.value = p.suggested_tag || '';
          srvIn.value = p.server || '';
          portIn.value = p.port || '';
          userIn.value = p.username || '';
          passIn.value = '';
          sniIn.value = p.sni || '';
          dirtyOverrides = false;
        }
        tagHint.textContent = p.tag_conflict ? '⚠ 此 Tag 已存在，请修改为不冲突的 Tag' : '✓ Tag 可用';
        tagHint.style.color = p.tag_conflict ? 'var(--red)' : 'var(--green)';
        renderSummary(p);
        opts.onChange?.();
      } catch (e) {
        lastPreview = null;
        if (!checkTagOnly) parsedBox.hidden = true;
        errBox.hidden = false;
        errBox.textContent = e.message;
        errBox.style.color = 'var(--red)';
      } finally {
        parseBtn.disabled = false;
      }
    };

    parseBtn.onclick = () => doParse(false);
    defProto.onchange = () => { if (linkArea.value.trim()) doParse(false); };
    linkArea.oninput = () => {
      clearTimeout(parseTimer);
      parseTimer = setTimeout(() => { if (linkArea.value.trim().length >= 8) doParse(false); }, 380);
    };
    tagIn.oninput = () => {
      clearTimeout(parseTimer);
      parseTimer = setTimeout(() => { if (linkArea.value.trim() && tagIn.value.trim()) doParse(true); }, 320);
    };
    for (const el of [srvIn, portIn, userIn, passIn, sniIn]) el.oninput = () => { dirtyOverrides = true; };

    const buildNodePayload = () => {
      const raw = linkArea.value.trim();
      if (!raw) throw Error('请先粘贴节点链接或代理文本');
      if (!lastPreview) throw Error('请先点击「解析链接」确认参数有效');
      if (lastPreview.tag_conflict) throw Error('出站 Tag 与现有配置重名，请修改');
      const createTag = tagIn.value.trim();
      if (!/^[a-zA-Z0-9_.@:-]{1,128}$/.test(createTag)) throw Error('出站 Tag 只能包含字母、数字或 _ . @ : -');
      const nodeReq = {
        create_tag: createTag,
        default_protocol: defProto.value,
      };
      // If user didn't tweak server/port/auth manually, pass original link for full fidelity (including Reality/VMess/TUIC).
      if (!dirtyOverrides) {
        nodeReq.link = raw;
      } else if (['socks', 'http', 'https'].includes(lastPreview.protocol)) {
        const cfg = {
          type: lastPreview.protocol === 'https' ? 'http' : lastPreview.protocol,
          server: srvIn.value.trim(),
          server_port: Number(portIn.value),
        };
        if (userIn.value.trim()) cfg.username = userIn.value.trim();
        if (passIn.value) cfg.password = passIn.value;
        if (lastPreview.protocol === 'https' || sniIn.value.trim()) {
          cfg.tls = { enabled: true, server_name: sniIn.value.trim() || cfg.server };
        }
        nodeReq.config = cfg;
      } else {
        nodeReq.link = raw;
      }
      return {
        new_outbound: nodeReq,
        new_outbound_name: nameIn.value.trim() || createTag,
      };
    };

    testBtn.onclick = async () => {
      let built;
      try { built = buildNodePayload(); } catch (e) { UI.notify(e.message, 'error'); return; }
      testBtn.disabled = true; testBtn.setAttribute('aria-busy', 'true');
      testResult.textContent = '正在隔离拉起 sing-box 检测连通性与真实落地 IP…';
      testResult.style.color = 'var(--muted)';
      try {
        const res = await api('admin/outbounds', 'POST', { action: 'test-inline', node: built.new_outbound });
        const loc = [res.country, res.city, res.isp].filter(Boolean).join(' · ');
        testResult.textContent = `✓ 可用 · ${res.latency_ms || 0} ms · 落地 ${res.ip || '未知'}${loc ? '（' + loc + '）' : ''}`;
        testResult.style.color = 'var(--green)';
        UI.notify('新建出站连通性检测通过', 'success');
      } catch (e) {
        testResult.textContent = '✖ 不可用：' + e.message;
        testResult.style.color = 'var(--red)';
        UI.notify(e.message, 'error');
      } finally {
        testBtn.disabled = false; testBtn.removeAttribute('aria-busy');
      }
    };

    return {
      el: wrap,
      build: buildNodePayload,
      reset: () => { linkArea.value = ''; parsedBox.hidden = true; errBox.hidden = true; lastPreview = null; },
      isReady: () => Boolean(lastPreview && !lastPreview.tag_conflict),
    };
  }

  return { create, formatOptionLabel };
})();

const OutboundNodes = (() => {
  let epoch = 0, catalogItems = [], editVersion = '', routeHealth = null;
  let statusFilter = 'all'; // all | ok | failed | unknown
  let typeFilter = 'all';   // all | direct | relay
  let searchQuery = '';
  let batchTimer = null;
  const make = UI.make;

  function countryFlag(code) {
    if (!code || code.length !== 2) return '';
    return String.fromCodePoint(...[...code.toUpperCase()].map((c) => 127397 + c.charCodeAt(0)));
  }

  function form(host, item = {}) {
    const f = make('form', 'uuid-form'), name = make('input'), tag = make('input'), mode = make('select'), link = make('textarea'), defProto = make('select'), protocol = make('select'), server = make('input'), port = make('input'), user = make('input'), password = make('input'), method = make('input'), json = make('textarea'), manual = make('fieldset', 'uuid-group'), status = make('p', 'notice'), test = make('button', '', '测试连接'), save = make('button', 'primary', '保存出站节点');
    let busy = false, plan = null, live = true;
    function field(parent, label, input) { const l = make('label', '', label); input.setAttribute('aria-label', label); l.append(input); parent.append(l); }
    name.value = item.name || ''; name.maxLength = 128; field(f, '显示名称（留空使用真实 Tag）', name);
    tag.value = item.tag || ''; tag.maxLength = 128; tag.pattern = '[a-zA-Z0-9_.@:\\-]{1,128}'; tag.readOnly = !!item.tag; field(f, 'TAG（可选，留空自动生成）', tag);
    if (item.tag) { const change = make('button', '', '修改 TAG'); change.type = 'button'; change.onclick = () => retag(item, change); f.append(change); }
    for (const [v, t] of [['link', '粘贴节点链接 / 住宅代理'], ['manual', '手动配置'], ['json', 'sing-box 出站 JSON']]) mode.add(new Option(t, v));
    if (item.tag) mode.value = ['direct', 'http', 'socks', 'shadowsocks'].includes(item.protocol) ? 'manual' : 'link';
    field(f, '配置方式', mode);
    link.rows = 3; link.autocomplete = 'off'; link.spellcheck = false;
    link.placeholder = '支持 socks5:// / http:// / vless:// / vmess:// / trojan:// / ss:// / hy2:// / tuic:// 或 ip:port:user:pass';
    field(f, '节点链接或代理文本', link);
    defProto.add(new Option('无协议头默认：SOCKS5', 'socks'));
    defProto.add(new Option('无协议头默认：HTTP', 'http'));
    field(f, '无协议头格式默认协议', defProto);
    for (const [v, t] of [['socks', 'SOCKS5'], ['http', 'HTTP 代理'], ['https', 'HTTPS 代理'], ['shadowsocks', 'Shadowsocks'], ['direct', 'Direct']]) protocol.add(new Option(t, v));
    protocol.value = item.tls && item.protocol === 'http' ? 'https' : ['direct', 'http', 'socks', 'shadowsocks'].includes(item.protocol) ? item.protocol : 'socks';
    field(manual, '协议', protocol);
    server.value = item.server || ''; server.autocomplete = 'off'; field(manual, '服务器（IPv6 可省略方括号）', server);
    port.type = 'number'; port.min = 1; port.max = 65535; port.value = item.port || ''; field(manual, '端口', port);
    user.autocomplete = 'off'; field(manual, '用户名', user);
    password.type = 'password'; password.autocomplete = 'new-password'; field(manual, '密码', password);
    method.value = item.method || 'aes-128-gcm'; field(manual, 'Shadowsocks 加密方法', method);
    f.append(manual);
    json.rows = 8; json.autocomplete = 'off'; json.spellcheck = false; field(f, '单个出站配置（敏感字段仅用于本次提交）', json);
    const applyMode = () => {
      link.parentElement.hidden = mode.value !== 'link';
      defProto.parentElement.hidden = mode.value !== 'link';
      manual.hidden = mode.value !== 'manual';
      json.parentElement.hidden = mode.value !== 'json';
      for (const input of [server, port, user, password]) input.parentElement.hidden = protocol.value === 'direct';
      server.required = port.required = mode.value === 'manual' && protocol.value !== 'direct';
      user.parentElement.hidden = ['direct', 'shadowsocks'].includes(protocol.value);
      method.parentElement.hidden = protocol.value !== 'shadowsocks';
      method.required = mode.value === 'manual' && protocol.value === 'shadowsocks';
      password.required = mode.value === 'manual' && (protocol.value === 'shadowsocks' || !!item.credentials_present && protocol.value !== 'direct');
      user.required = false; link.required = mode.value === 'link'; json.required = mode.value === 'json';
    };
    mode.onchange = protocol.onchange = applyMode; applyMode();
    if (item.tag) f.append(make('p', 'muted', '认证信息不会回传。修改代理配置时请重新填写完整认证；仅修改名称可使用卡片内的“重命名”。'));
    const actions = make('div', 'row-actions'); test.type = 'button'; actions.append(test, save); f.append(status, actions); host.append(f);
    f.oninput = () => plan = null;
    function payload() {
      const node = { tag: item.tag || '', ...(!item.tag ? { create_tag: tag.value.trim() } : {}) };
      if (mode.value === 'link') { node.link = link.value.trim(); node.default_protocol = defProto.value; }
      else if (mode.value === 'json') { try { node.config = JSON.parse(json.value); } catch { throw Error('出站 JSON 格式无效'); } }
      else {
        const kind = protocol.value; node.config = { type: kind === 'https' ? 'http' : kind };
        if (kind !== 'direct') {
          node.config.server = server.value.replace(/^\[|\]$/g, '').trim();
          node.config.server_port = Number(port.value);
          if (kind === 'shadowsocks') node.config.method = method.value.trim();
          else if (user.value) node.config.username = user.value;
          if (password.value) node.config.password = password.value;
          if (kind === 'https') node.config.tls = { enabled: true, server_name: node.config.server };
        }
      }
      return { action: 'save', name: name.value.trim(), node, edit_version: item.edit_version || '' };
    }
    async function run(apply) {
      if (busy || !f.reportValidity()) return;
      busy = true; test.disabled = save.disabled = true;
      const inputs = [...f.querySelectorAll('input,select,textarea')]; inputs.forEach((e) => e.disabled = true);
      try {
        async function preview() { status.textContent = '正在通过 sing-box 实际出站检测 HTTPS…'; plan = await api('admin/outbounds', 'POST', payload()); }
        if (!plan) await preview();
        if (!live) return;
        status.textContent = '连接成功 · 出口 IP：' + (plan.ip || '未返回');
        if (!apply) { UI.notify(status.textContent, 'success'); return; }
        let out;
        const confirmed = await UI.confirm('确认保存出站节点', (name.value || tag.value || '新出站') + '\n' + plan.reason, '确认保存', {
          onConfirm: async () => {
            if (!plan) await preview();
            const nonce = plan.nonce; plan = null;
            out = await ConfigTransactions.submit('admin/outbounds', { action: 'apply', nonce }, '出站已保存并通过健康检查');
            if (!out) return;
            if (!out.ok) throw Error('执行器未确认保存，请刷新后核实');
          }
        });
        if (!confirmed || !live) return;
        if (!out) { status.textContent = '正在确认原出站事务，请勿重复提交'; return; }
        link.value = password.value = json.value = user.value = '';
        UI.notify(out.warning || '出站已保存并通过健康检查', 'success');
        if (currentPage === 'add-outbound') { navigate('nodes'); select('outbound'); }
        else await load();
      } catch (e) { plan = null; if (live) { status.textContent = e.message; UI.notify(e.message, 'error'); } }
      finally { busy = false; inputs.forEach((e) => e.disabled = false); test.disabled = save.disabled = false; }
    }
    test.onclick = () => run(false);
    f.onsubmit = (e) => { e.preventDefault(); run(true); };
    return () => { live = false; plan = null; link.value = password.value = json.value = user.value = ''; f.remove(); };
  }

  async function retag(item, trigger) {
    const f = make('form', 'uuid-form'), label = make('label', '', '新 TAG'), input = make('input'), save = make('button', 'primary', '预览修改 TAG');
    input.value = item.tag; input.required = true; input.maxLength = 128; input.pattern = '[a-zA-Z0-9_.@:\\-]{1,128}'; label.append(input);
    f.append(make('p', 'notice', '仅修改 TAG 并同步路由引用；保留服务器、端口、密码及其他代理参数。保存需重启 sing-box。'), label, save);
    let live = true; const m = UI.modal('修改出站 TAG', f, { trigger, onClose: () => live = false });
    f.onsubmit = async (e) => {
      e.preventDefault(); if (save.disabled || !f.reportValidity()) return; save.disabled = true; input.disabled = true;
      try {
        let p; const preview = async () => { p = await api('admin/outbounds', 'POST', { action: 'retag', name: item.name, node: { tag: item.tag, new_tag: input.value.trim() }, edit_version: item.edit_version }); };
        await preview(); if (!live) return;
        let result;
        if (!await UI.confirm('确认修改出站 TAG', item.tag + ' → ' + input.value.trim() + '\n' + p.reason, '确认应用', {
          onConfirm: async () => {
            if (!live) throw Error('编辑已关闭');
            if (!p) await preview();
            const nonce = p.nonce; p = null;
            result = await ConfigTransactions.submit('admin/outbounds', { action: 'apply', nonce }, '出站 TAG 已修改');
          }
        })) return;
        if (!result || !live) return;
        m.force(); UI.notify('出站 TAG 已修改', 'success'); update(await api('snapshot')); if (currentPage === 'nodes') await loadNodeAdmin(); await load();
      } catch (e) { if (live) UI.notify(e.message, 'error'); } finally { if (live) { save.disabled = false; input.disabled = false; } }
    };
  }

  // 3.1 Single Outbound Delete with Reference Disposition Modal
  async function openDeleteDisposition(item, trigger) {
    const bindings = item.inbound_bindings || [];
    const hasRefs = bindings.length > 0 || (item.references || []).length > 0;
    if (!hasRefs) {
      if (!await UI.confirm('删除出站节点', `确认删除无引用的出站「${item.name || item.tag}」(${item.tag})？\n将校验配置并重启 sing-box，失败自动回滚。`, '确认删除')) return;
      try {
        await api('admin/outbounds', 'POST', { action: 'cascade-delete', tags: [item.tag], strategy: 'to_direct' });
        UI.notify('出站已安全删除', 'success');
        update(await api('snapshot')); await load();
      } catch (e) { UI.notify(e.message, 'error'); }
      return;
    }

    const body = make('form', 'uuid-form cascade-modal');
    const summary = make('div', 'cascade-affected');
    summary.append(make('strong', '', `该出站当前被 ${bindings.length || item.references.length} 个入站 / 规则引用：`));
    const chips = make('div', 'binding-chips');
    for (const b of bindings) chips.append(make('span', 'pill', b.display_name || b.auth_name || b.inbound_tag));
    if (!bindings.length) for (const r of item.references) chips.append(make('span', 'pill', r));
    summary.append(chips);
    body.append(summary);

    const strategyBox = make('fieldset', 'uuid-group');
    strategyBox.append(make('legend', '', '选择关联入站节点的处置方式'));

    const mkRadio = (val, title, desc, danger = false, checked = false) => {
      const lbl = make('label', 'cascade-radio' + (danger ? ' is-danger' : ''));
      const r = make('input'); r.type = 'radio'; r.name = 'strategy'; r.value = val; r.checked = checked;
      const txt = make('div'); txt.append(make('strong', '', title), make('small', 'muted', desc));
      lbl.append(r, txt);
      return { lbl, r };
    };
    const rDirect = mkRadio('to_direct', '将关联入站全部改为「直连 (direct)」（推荐）', '保留所有入站节点与客户端配置，仅将流量切回服务器直连。', false, true);
    const rMigrate = mkRadio('migrate', '将关联入站迁移到其他可用出站', '无感切换至下方选择的备用健康出站。', false, false);
    const migrateSel = make('select'); migrateSel.disabled = true;
    const candidates = catalogItems.filter((x) => x.tag !== item.tag && x.protocol !== 'direct');
    for (const o of candidates) migrateSel.add(new Option(OutboundInlineBuilder.formatOptionLabel(o), o.tag));
    if (!candidates.length) { rMigrate.r.disabled = true; migrateSel.add(new Option('暂无其他可用中转出站', '')); }
    const rDelete = mkRadio('delete_inbounds', '连同关联的入站节点一并删除（危险）', '同时移除这些入站 UUID 与路由规则，客户端将无法继续连接。', true, false);

    strategyBox.append(rDirect.lbl, rMigrate.lbl, migrateSel, rDelete.lbl);
    body.append(strategyBox);

    const updateSel = () => { migrateSel.disabled = !rMigrate.r.checked || !candidates.length; };
    rDirect.r.onchange = rMigrate.r.onchange = rDelete.r.onchange = updateSel;

    const actions = make('div', 'row-actions');
    const cancel = make('button', '', '取消'); cancel.type = 'button';
    const confirmBtn = make('button', 'danger', '确认执行原子删除');
    actions.append(cancel, confirmBtn);
    body.append(actions);

    const m = UI.modal(`出站删除与关联入站处置 · ${item.name || item.tag}`, body, { trigger });
    cancel.onclick = () => m.close();
    body.onsubmit = async (e) => {
      e.preventDefault();
      const strategy = body.elements.strategy.value;
      if (strategy === 'migrate' && !migrateSel.value) { UI.notify('请选择目标备用出站', 'error'); return; }
      confirmBtn.disabled = true; confirmBtn.setAttribute('aria-busy', 'true');
      try {
        const res = await api('admin/outbounds', 'POST', {
          action: 'cascade-delete',
          tags: [item.tag],
          strategy,
          migrate_to: strategy === 'migrate' ? migrateSel.value : '',
        });
        m.force();
        UI.notify(`已删除出站 ${item.tag}，同步处理 ${res.affected_count || 0} 个关联入站`, 'success');
        if (res.reloading) await new Promise((r) => setTimeout(r, 900));
        try { update(await api('snapshot')); } catch {}
        if (currentPage === 'nodes') { try { await loadNodeAdmin(); } catch {} }
        try { await load(); } catch {}
      } catch (err) {
        UI.notify(err.message, 'error');
      } finally {
        confirmBtn.disabled = false; confirmBtn.removeAttribute('aria-busy');
      }
    };
  }

  // 3.2 One-Click Batch Clean Dead Outbounds Modal
  function openBatchCleanModal(trigger) {
    const failed = catalogItems.filter((x) => x.protocol !== 'direct' && x.health_status === 'failed');
    const unchecked = catalogItems.filter((x) => x.protocol !== 'direct' && x.health_status === 'unknown');
    if (!failed.length) {
      const hint = unchecked.length
        ? `当前没有已判定为失效的出站（另有 ${unchecked.length} 个出站尚未检测）。请先点击「批量检测」进行全面测活！`
        : '太棒了！当前所有已检测出站均为可用状态，无需清理。';
      UI.notify(hint, 'info');
      return;
    }

    const body = make('form', 'uuid-form batch-clean-modal');
    const topBar = make('div', 'batch-clean-toolbar');
    const selAll = make('button', '', '全选'); selAll.type = 'button';
    const invSel = make('button', '', '反选'); invSel.type = 'button';
    const errFilter = make('input'); errFilter.type = 'search'; errFilter.placeholder = '按名称 / Tag / 错误原因筛选…';
    topBar.append(selAll, invSel, errFilter);
    body.append(topBar);

    const listWrap = make('div', 'batch-clean-list');
    const checks = new Map();
    const renderRows = () => {
      const q = errFilter.value.trim().toLowerCase();
      listWrap.replaceChildren();
      for (const item of failed) {
        if (q && ![item.name, item.tag, item.server, item.health_error].filter(Boolean).join(' ').toLowerCase().includes(q)) continue;
        const row = make('label', 'batch-clean-row');
        const cb = make('input'); cb.type = 'checkbox'; cb.checked = checks.has(item.tag) ? checks.get(item.tag) : true;
        checks.set(item.tag, cb.checked);
        cb.onchange = () => { checks.set(item.tag, cb.checked); updateSummary(); };
        const info = make('div', 'batch-clean-info');
        const head = make('div', 'batch-clean-head');
        head.append(make('strong', '', item.name || item.tag), make('span', 'tag-code', item.tag), make('span', 'pill', (item.protocol || '').toUpperCase()));
        const binds = item.inbound_bindings || [];
        if (binds.length) head.append(make('span', 'pill is-warn', `绑定 ${binds.length} 个入站`));
        const detail = make('small', 'muted', `${item.server || ''}:${item.port || ''} · 失败原因：${item.health_error || '连接超时/不可达'} · 检测于 ${item.checked_at ? when(item.checked_at) : '刚刚'}`);
        info.append(head, detail);
        if (binds.length) info.append(make('small', 'muted', '关联入站：' + binds.map((b) => b.display_name || b.auth_name).join('、')));
        row.append(cb, info);
        listWrap.append(row);
      }
    };
    body.append(listWrap);

    const stratField = make('fieldset', 'uuid-group');
    stratField.append(make('legend', '', '关联入站批量处置策略'));
    const mkStratCard = (val, title, desc, badgeText, badgeCls, danger, checked) => {
      const lbl = make('label', 'cascade-radio' + (danger ? ' is-danger' : ''));
      const r = make('input'); r.type = 'radio'; r.name = 'batch_strategy'; r.value = val; r.checked = checked;
      const txt = make('div', 'cascade-radio-body');
      const headRow = make('div', 'cascade-radio-head');
      headRow.append(make('strong', '', title), make('span', 'pill ' + badgeCls, badgeText));
      txt.append(headRow, make('small', 'muted', desc));
      lbl.append(r, txt);
      return { lbl, r };
    };
    const sDirect = mkStratCard('to_direct', '将关联入站改为「直连 (direct)」', '保留全部入站 UUID 与客户端配置，仅将流量切回服务器直连。', '推荐', 'is-ok', false, true);
    const sMigrate = mkStratCard('migrate', '将关联入站统一迁移到备用健康出站', '无感切换至下方选择的可用落地出站，不中断客户端配置。', '平滑迁移', 'category', false, false);
    const migrateSel = make('select'); migrateSel.hidden = true;
    const healthyBackups = catalogItems.filter((x) => x.protocol !== 'direct' && x.health_status !== 'failed');
    for (const o of healthyBackups) migrateSel.add(new Option(OutboundInlineBuilder.formatOptionLabel(o), o.tag));
    if (!healthyBackups.length) { sMigrate.r.disabled = true; migrateSel.add(new Option('暂无健康备用出站', '')); }
    const sDelete = mkStratCard('delete_inbounds', '连同关联入站节点一并删除', '同时删除对应入站 UUID 与路由规则，客户端将无法继续连接。', '高风险', 'is-danger-pill', true, false);

    const currentStrat = () => body.querySelector('input[name="batch_strategy"]:checked')?.value || 'to_direct';
    const onStratChange = () => {
      migrateSel.hidden = currentStrat() !== 'migrate';
      updateSummary();
    };
    sDirect.r.onchange = sMigrate.r.onchange = sDelete.r.onchange = onStratChange;
    migrateSel.onchange = () => updateSummary();
    stratField.append(sDirect.lbl, sMigrate.lbl, migrateSel, sDelete.lbl);
    body.append(stratField);

    const summaryBar = make('p', 'notice batch-clean-summary');
    body.append(summaryBar);

    const actions = make('div', 'row-actions modal-sticky-actions');
    const cancel = make('button', '', '取消'); cancel.type = 'button';
    const execBtn = make('button', 'danger', '确认批量清理');
    actions.append(cancel, execBtn);
    body.append(actions);

    const getSelected = () => failed.filter((x) => checks.get(x.tag));
    const updateSummary = () => {
      const sel = getSelected();
      const affCount = sel.reduce((acc, x) => acc + (x.inbound_bindings?.length || 0), 0);
      const st = currentStrat();
      const stratLabel = { to_direct: '全部转直连 (direct)', migrate: '统一迁移至 ' + (migrateSel.value || '未选择'), delete_inbounds: '连同入站一并删除' }[st];
      summaryBar.textContent = `即将删除 ${sel.length} 个失效出站，同步处理 ${affCount} 个关联入站（策略：${stratLabel}）。`;
      execBtn.disabled = sel.length === 0;
    };

    selAll.onclick = () => { failed.forEach((x) => checks.set(x.tag, true)); renderRows(); updateSummary(); };
    invSel.onclick = () => { failed.forEach((x) => checks.set(x.tag, !checks.get(x.tag))); renderRows(); updateSummary(); };
    errFilter.oninput = renderRows;

    renderRows();
    updateSummary();

    const m = UI.modal(`一键清理失效出站（共发现 ${failed.length} 个）`, body, { trigger });
    cancel.onclick = () => m.close();
    body.onsubmit = async (e) => {
      e.preventDefault();
      const sel = getSelected();
      if (!sel.length) return;
      const strategy = currentStrat();
      if (strategy === 'migrate' && !migrateSel.value) { UI.notify('请选择有效的备用出站', 'error'); return; }
      const affCount = sel.reduce((acc, x) => acc + (x.inbound_bindings?.length || 0), 0);
      if (!await UI.confirm('二次确认批量清理', `即将删除 ${sel.length} 个失效出站，同步处理 ${affCount} 个关联入站。\n将执行 sing-box 校验、原子写入与平滑重载，任何异常自动回滚。`, '立即清理')) return;
      execBtn.disabled = true; execBtn.setAttribute('aria-busy', 'true');
      try {
        const res = await api('admin/outbounds', 'POST', {
          action: 'cascade-delete',
          tags: sel.map((x) => x.tag),
          strategy,
          migrate_to: strategy === 'migrate' ? migrateSel.value : '',
        });
        m.force();
        const delCount = res.deleted_tags?.length ?? sel.length;
        const skipCount = res.skipped_tags?.length || 0;
        UI.notify(`批量清理完成：已删除 ${delCount} 个失效出站，处理 ${res.affected_count || 0} 个关联入站${skipCount ? `（跳过已清理 ${skipCount} 个）` : ''}`, 'success');
        if (res.reloading) await new Promise((r) => setTimeout(r, 900));
        try { update(await api('snapshot')); } catch {}
        if (currentPage === 'nodes') { try { await loadNodeAdmin(); } catch {} }
        try { await load(); } catch {}
      } catch (err) {
        UI.notify(err.message, 'error');
      } finally {
        execBtn.disabled = false; execBtn.removeAttribute('aria-busy');
      }
    };
  }

  function renderList(host) {
    host.replaceChildren();

    // Legacy route normalization alert banner (when duplicates or sbbot-user-* selectors exist)
    if (routeHealth?.needs_normalize) {
      const banner = make('div', 'normalize-banner');
      const txt = make('div');
      txt.append(
        make('strong', '', '检测到历史冗余路由或中转包装层'),
        make('p', 'muted', `发现 ${routeHealth.duplicate_rule_count} 条重复路由规则、${routeHealth.legacy_selector_count} 个 sbbot-user-* selector 包装层${routeHealth.detour_chain_count ? `、${routeHealth.detour_chain_count} 条嵌套中转` : ''}。规范化后所有节点将严格保持单一「直连」或「单中转出站」路径，且保留全部 UUID 与端口。`)
      );
      const normBtn = make('button', 'primary', '规范化历史路由');
      normBtn.type = 'button';
      normBtn.onclick = async () => {
        if (!await UI.confirm('确认规范化历史路由', '将拆解多余的 sbbot-user-* selector 包装、清理被覆盖的重复直连/中转规则，不修改任何 UUID、端口或 Reality 密钥。\n应用前将通过 sing-box check 校验，失败自动回滚。', '立即规范化')) return;
        normBtn.disabled = true; normBtn.setAttribute('aria-busy', 'true');
        try {
          const res = await api('admin/outbounds', 'POST', { action: 'normalize-apply' });
          UI.notify(`规范化完成：整理 ${res.normalized_users || 0} 个入站，移除 ${res.removed_duplicate_rules || 0} 条重复规则与 ${res.removed_selectors?.length || 0} 个旧 selector`, 'success');
          update(await api('snapshot'));
          await load();
        } catch (e) { UI.notify(e.message, 'error'); }
        finally { normBtn.disabled = false; normBtn.removeAttribute('aria-busy'); }
      };
      banner.append(txt, normBtn);
      host.append(banner);
    }

    // Action Toolbar + Quick Filter Bar
    const toolbar = make('div', 'outbound-toolbar');
    const actionBtns = make('div', 'outbound-toolbar-actions');
    const batchTestBtn = make('button', 'primary', '批量检测');
    batchTestBtn.type = 'button';
    const cleanBtn = make('button', 'danger', '一键清理失效出站');
    cleanBtn.type = 'button';
    const failedCount = catalogItems.filter((x) => x.protocol !== 'direct' && x.health_status === 'failed').length;
    if (failedCount > 0) cleanBtn.textContent = `一键清理失效出站 (${failedCount})`;
    const refreshBtn = make('button', '', '刷新'); refreshBtn.type = 'button'; refreshBtn.onclick = () => load();
    actionBtns.append(batchTestBtn, cleanBtn, refreshBtn);

    const progressWrap = make('div', 'batch-progress');
    progressWrap.hidden = true;
    const progLabel = make('small', 'muted');
    const progBar = make('progress'); progBar.max = 100; progBar.value = 0;
    progressWrap.append(progLabel, progBar);

    batchTestBtn.onclick = async () => {
      batchTestBtn.disabled = true; batchTestBtn.setAttribute('aria-busy', 'true');
      try {
        const res = await api('admin/outbounds', 'POST', { action: 'batch-test' });
        if (!res.total) { UI.notify('暂无需要检测的中转出站', 'info'); batchTestBtn.disabled = false; batchTestBtn.removeAttribute('aria-busy'); return; }
        progressWrap.hidden = false;
        const pollBatch = async () => {
          try {
            const st = await api('admin/outbounds/batch-status?id=' + encodeURIComponent(res.job_id));
            const pct = st.total ? Math.round((st.done / st.total) * 100) : 100;
            progBar.value = pct;
            progLabel.textContent = `批量测活进度：${st.done} / ${st.total}（可用 ${st.ok_count} · 失效 ${st.fail_count}）`;
            if (st.state === 'done') {
              clearTimeout(batchTimer);
              UI.notify(`批量检测完成：可用 ${st.ok_count} 个，失效 ${st.fail_count} 个`, st.fail_count ? 'info' : 'success');
              await load();
              return;
            }
            batchTimer = setTimeout(pollBatch, 1100);
          } catch {
            batchTestBtn.disabled = false; batchTestBtn.removeAttribute('aria-busy');
          }
        };
        pollBatch();
      } catch (e) {
        UI.notify(e.message, 'error');
        batchTestBtn.disabled = false; batchTestBtn.removeAttribute('aria-busy');
      }
    };
    cleanBtn.onclick = () => openBatchCleanModal(cleanBtn);

    // Quick Filters: Status + Type + Search
    const filterRow = make('div', 'outbound-filter-row');
    const stTabs = make('div', 'chip-group');
    for (const [val, lbl] of [['all', '全部'], ['ok', '正常'], ['failed', '失效'], ['unknown', '未检测']]) {
      const b = make('button', 'filter-chip' + (statusFilter === val ? ' is-active' : ''), lbl);
      b.type = 'button';
      b.onclick = () => { statusFilter = val; renderList(host); };
      stTabs.append(b);
    }
    const typeTabs = make('div', 'chip-group');
    for (const [val, lbl] of [['all', '全部类型'], ['direct', '直连'], ['relay', '中转']]) {
      const b = make('button', 'filter-chip' + (typeFilter === val ? ' is-active' : ''), lbl);
      b.type = 'button';
      b.onclick = () => { typeFilter = val; renderList(host); };
      typeTabs.append(b);
    }
    const searchIn = make('input');
    searchIn.type = 'search'; searchIn.value = searchQuery; searchIn.placeholder = '搜索名称、Tag、IP、国家…';
    searchIn.oninput = () => { searchQuery = searchIn.value; renderList(host); };
    filterRow.append(stTabs, typeTabs, searchIn);

    toolbar.append(actionBtns, progressWrap, filterRow);
    host.append(toolbar);

    const q = searchQuery.trim().toLowerCase();
    const filtered = catalogItems.filter((item) => {
      const st = item.health_status || 'unknown';
      if (statusFilter !== 'all' && st !== statusFilter) return false;
      const isDirect = item.protocol === 'direct';
      if (typeFilter === 'direct' && !isDirect) return false;
      if (typeFilter === 'relay' && isDirect) return false;
      if (q && ![item.name, item.tag, item.server, item.exit_ip, item.country, item.city, item.protocol].filter(Boolean).join(' ').toLowerCase().includes(q)) return false;
      return true;
    });

    if (!filtered.length) {
      host.append(make('p', 'muted', '当前筛选条件下暂无出站节点'));
      return;
    }

    const listGrid = make('div', 'outbound-cards-grid');
    for (const item of filtered) {
      const card = make('article', 'card outbound-card');
      const st = item.health_status || 'unknown';
      const head = make('div', 'outbound-card-head');
      const titleBox = make('div', 'outbound-card-title');
      const dot = make('span', 'status-dot status-dot--' + (st === 'ok' ? 'online' : st === 'failed' ? 'offline' : 'unknown'));
      const fullName = make('strong', 'outbound-full-name', item.name || item.tag);
      const tagBadge = make('span', 'tag-code', item.tag);
      titleBox.append(dot, fullName, tagBadge);

      const badges = make('div', 'outbound-card-badges');
      badges.append(make('span', 'pill category', item.tls && item.protocol === 'http' ? 'HTTPS' : (item.protocol || '').toUpperCase()));
      const healthPill = make('span', 'pill', st === 'ok' ? (item.latency_ms > 0 ? `可用 · ${item.latency_ms}ms` : '可用') : st === 'failed' ? '失效' : '未检测');
      healthPill.dataset.state = st === 'ok' ? 'online' : st === 'failed' ? 'offline' : '';
      badges.append(healthPill);
      head.append(titleBox, badges);

      const meta = make('div', 'outbound-card-meta');
      const endpoint = item.protocol === 'direct' ? '本机直连' : [item.server, item.port].filter(Boolean).join(':');
      const exitInfo = [countryFlag(item.country_code), item.country, item.city, item.exit_ip || (item.protocol === 'direct' ? '本机公网' : '')].filter(Boolean).join(' ');
      meta.append(
        make('span', 'muted', '目标：' + endpoint),
        make('span', 'muted', '落地：' + (exitInfo || '待检测'))
      );

      const bindings = item.inbound_bindings || [];
      const bindBtn = make('button', 'pill bind-count-btn', `关联入站：${bindings.length} 个`);
      bindBtn.type = 'button';
      const bindDrawer = make('div', 'outbound-bindings-box');
      bindDrawer.hidden = true;
      if (bindings.length) {
        bindDrawer.append(make('small', 'muted', '绑定入站列表：' + bindings.map((b) => b.display_name || b.auth_name || b.inbound_tag).join('、')));
      } else {
        bindDrawer.append(make('small', 'muted', '当前无入站节点绑定此出站'));
      }
      bindBtn.onclick = () => { bindDrawer.hidden = !bindDrawer.hidden; };
      meta.append(bindBtn);

      const errLine = make('p', 'notice outbound-err-line', item.health_error || '');
      errLine.hidden = !item.health_error;

      const tools = make('div', 'row-actions outbound-card-actions');
      const test = make('button', '', '检测连接'); test.type = 'button';
      const rename = make('button', '', '重命名'); rename.type = 'button';
      const changeTag = make('button', '', '修改 TAG'); changeTag.type = 'button';
      const edit = make('button', '', '编辑配置'); edit.type = 'button';
      const del = make('button', 'danger', '删除'); del.type = 'button';
      if (item.protocol === 'direct') { del.hidden = true; changeTag.hidden = true; }
      tools.append(test, rename, changeTag, edit, del);

      test.onclick = async () => {
        if (test.disabled) return;
        test.disabled = true; test.setAttribute('aria-busy', 'true');
        try {
          const out = await api('admin/outbounds', 'POST', { action: 'test', node: { tag: item.tag } });
          UI.notify(`连接成功 · ${out.ip || ''} · ${out.latency_ms || 0}ms`, 'success');
          await load();
        } catch (e) {
          UI.notify('检测失败：' + e.message, 'error');
          await load();
        } finally { test.disabled = false; test.removeAttribute('aria-busy'); }
      };
      rename.onclick = () => {
        const f = make('form'), input = make('input'), save = make('button', 'primary', '保存名称');
        input.value = item.name || ''; input.maxLength = 128;
        const l = make('label', '', '显示名称'); l.append(input); f.append(l, save);
        const m = UI.modal('重命名出站', f, { trigger: rename });
        f.onsubmit = async (e) => {
          e.preventDefault(); if (save.disabled) return; save.disabled = true;
          try {
            await api('admin/outbounds', 'POST', { action: 'rename', name: input.value, node: { tag: item.tag } });
            m.force(); refreshOutboundName(item.tag, input.value.trim() || item.tag);
            UI.notify('名称已保存', 'success'); update(await api('snapshot')); if (currentPage === 'nodes') await loadNodeAdmin(); await load();
          } catch (e) { UI.notify(e.message, 'error'); } finally { save.disabled = false; }
        };
      };
      changeTag.onclick = () => retag({ ...item, edit_version: editVersion }, changeTag);
      edit.onclick = () => { const body = make('div'); let cleanup; UI.modal('编辑出站', body, { trigger: edit, onClose: () => cleanup?.() }); cleanup = form(body, { ...item, edit_version: editVersion }); };
      del.onclick = () => openDeleteDisposition(item, del);

      card.append(head, meta, bindDrawer, errLine, tools);
      listGrid.append(card);
    }
    host.append(listGrid);
  }

  let dispose = null;
  function clear() { epoch++; clearTimeout(batchTimer); dispose?.(); dispose = null; document.querySelector('#outbound-editor')?.replaceChildren(); }
  function add() { clear(); dispose = form(document.querySelector('#outbound-editor')); }

  async function load() {
    const rev = ++epoch, host = document.querySelector('#outbound-admin-list');
    if (!host) return;
    try {
      const c = await api('admin/outbounds');
      if (rev !== epoch) return;
      catalogItems = c.items || [];
      editVersion = c.edit_version || '';
      routeHealth = c.route_health || null;
      renderList(host);
    } catch (e) {
      if (rev === epoch) host.replaceChildren(make('p', 'notice', e.message));
    }
  }

  function select(value) {
    document.querySelector('#inbound-admin').hidden = value !== 'inbound';
    document.querySelector('#outbound-admin-list').hidden = value !== 'outbound';
    document.querySelectorAll('[data-node-kind]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.nodeKind === value)));
    if (value === 'outbound') load();
  }
  document.addEventListener('DOMContentLoaded', () => document.querySelectorAll('[data-node-kind]').forEach((b) => b.onclick = () => select(b.dataset.nodeKind)));
  return { add, load, clear, select };
})();
