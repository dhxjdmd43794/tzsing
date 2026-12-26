'use strict';
// One-click SSH server onboarding, live deployment progress & remote agent lifecycle.
const ServerManager = (() => {
  const make = UI.make;

  function renderSSHForm(host) {
    if (!host) return;
    host.replaceChildren();
    const f = make('form', 'uuid-form ssh-onboard-form');
    const grid = make('div', 'ssh-grid');

    const mkField = (label, name, type = 'text', opts = {}) => {
      const l = make('label', '', label);
      const inp = make(type === 'textarea' ? 'textarea' : 'input');
      inp.name = name;
      if (type !== 'textarea') inp.type = type;
      Object.assign(inp, opts);
      l.append(inp);
      return { l, inp };
    };

    const hostF = mkField('服务器 IP / 域名', 'host', 'text', { required: true, placeholder: '例如：1.2.3.4 或 hk.example.com', autocomplete: 'off' });
    const portF = mkField('SSH 端口', 'port', 'number', { value: '22', min: 1, max: 65535, required: true });
    const userF = mkField('SSH 用户名', 'username', 'text', { value: 'root', required: true, autocomplete: 'off' });
    const passF = mkField('SSH 密码', 'password', 'password', { placeholder: '用于本次 SSH 认证与自动部署', autocomplete: 'new-password' });
    grid.append(hostF.l, portF.l, userF.l, passF.l);
    f.append(grid);

    const adv = make('details', 'ssh-advanced');
    adv.append(make('summary', '', '高级选项（自定义名称 / SSH 私钥 / 加密保存凭据）'));
    const advBody = make('div', 'ssh-adv-body');
    const nameF = mkField('显示名称（留空自动取 hostname + 国家）', 'display_name', 'text', { maxlength: 128, placeholder: '留空自动生成' });
    const keyF = mkField('SSH 私钥（可选，与密码二选一）', 'private_key', 'textarea', { rows: 3, placeholder: '-----BEGIN OPENSSH PRIVATE KEY-----', spellcheck: false });
    const saveCredLabel = make('label', 'switch-row', '使用 AES-256-GCM 加密保存 SSH 凭据（用于后续一键重装/卸载）');
    const saveCred = make('input');
    saveCred.type = 'checkbox'; saveCred.name = 'save_credentials'; saveCred.setAttribute('role', 'switch');
    saveCredLabel.append(saveCred);
    advBody.append(nameF.l, keyF.l, saveCredLabel);
    adv.append(advBody);
    f.append(adv);

    const probeBox = make('div', 'ssh-probe-result');
    probeBox.hidden = true;
    f.append(probeBox);

    const actions = make('div', 'row-actions');
    const testBtn = make('button', '', '测试 SSH 连接');
    testBtn.type = 'button';
    const deployBtn = make('button', 'primary', '添加并自动部署监控');
    deployBtn.type = 'submit';
    actions.append(testBtn, deployBtn);
    f.append(actions);
    host.append(f);

    const collectPayload = () => ({
      host: hostF.inp.value.trim(),
      port: Number(portF.inp.value) || 22,
      username: userF.inp.value.trim() || 'root',
      password: passF.inp.value,
      private_key: keyF.inp.value.trim(),
      display_name: nameF.inp.value.trim(),
      save_credentials: saveCred.checked,
    });

    testBtn.onclick = async () => {
      if (!hostF.inp.value.trim()) { UI.notify('请先填写服务器 IP 或域名', 'error'); return; }
      testBtn.disabled = true; testBtn.setAttribute('aria-busy', 'true');
      probeBox.hidden = false; probeBox.className = 'ssh-probe-result'; probeBox.textContent = '正在连接目标服务器并探测系统架构…';
      try {
        const res = await api('admin/servers/ssh-test', 'POST', collectPayload());
        if (!nameF.inp.value.trim() && res.suggested_name) nameF.inp.value = res.suggested_name;
        probeBox.className = 'ssh-probe-result is-ok';
        probeBox.textContent = `连接成功 · ${res.os || 'Linux'} (${res.arch}) · 主机 ${res.hostname} · 公网 ${res.public_ip || '未知'}${res.country ? ' (' + res.country + ')' : ''} · sing-box ${res.sing_box ? '运行中' : '未运行'}`;
        UI.notify('SSH 连接测试成功', 'success');
      } catch (e) {
        probeBox.className = 'ssh-probe-result is-error';
        probeBox.textContent = e.message;
        UI.notify(e.message, 'error');
      } finally {
        testBtn.disabled = false; testBtn.removeAttribute('aria-busy');
      }
    };

    f.onsubmit = async (e) => {
      e.preventDefault();
      if (deployBtn.disabled) return;
      const payload = collectPayload();
      if (!payload.password && !payload.private_key) {
        UI.notify('请输入 SSH 密码或填写 SSH 私钥', 'error');
        return;
      }
      deployBtn.disabled = true; testBtn.disabled = true;
      try {
        const res = await api('admin/servers/ssh-deploy', 'POST', payload);
        passF.inp.value = ''; keyF.inp.value = '';
        await watchDeployJob(res.job_id, `自动部署监控 Agent · ${payload.host}`, deployBtn);
        f.reset(); portF.inp.value = '22'; userF.inp.value = 'root'; probeBox.hidden = true;
        if (typeof loadAdmin === 'function') await loadAdmin();
      } catch (err) {
        UI.notify(err.message, 'error');
      } finally {
        deployBtn.disabled = false; testBtn.disabled = false;
      }
    };
  }

  function watchDeployJob(jobId, title, trigger) {
    return new Promise((resolve) => {
      const box = make('div', 'ssh-job-modal');
      const statusPill = make('span', 'pill', '部署进行中…');
      const stepsEl = make('div', 'ssh-step-pills');
      const logPre = make('pre', 'ssh-log-terminal', '正在初始化远程部署任务…\n');
      const closeBtn = make('button', 'primary', '关闭');
      closeBtn.type = 'button'; closeBtn.disabled = true;
      box.append(statusPill, stepsEl, logPre, closeBtn);

      let stopped = false;
      const m = UI.modal(title, box, { trigger, onClose: () => { stopped = true; resolve(); } });
      closeBtn.onclick = () => m.force();

      const stepNames = {
        connect: 'SSH 连接', probe: '系统探测', detected: '架构确认',
        identity: '创建身份', uploaded: '上传 Agent', systemd: '注册服务',
        heartbeat: '心跳验证', ready: '部署完成'
      };

      const poll = async () => {
        if (stopped) return;
        try {
          const st = await api('admin/servers/ssh-job?id=' + encodeURIComponent(jobId));
          stepsEl.replaceChildren();
          for (const code of st.steps || []) {
            stepsEl.append(make('span', 'pill is-ok', '✓ ' + (stepNames[code] || code)));
          }
          logPre.textContent = (st.logs || []).join('\n') || '执行中…';
          logPre.scrollTop = logPre.scrollHeight;
          if (st.state === 'succeeded') {
            statusPill.textContent = '部署成功';
            statusPill.dataset.state = 'online';
            closeBtn.disabled = false;
            UI.notify('服务器监控 Agent 已自动部署上线', 'success');
            return;
          }
          if (st.state === 'failed') {
            statusPill.textContent = '部署失败';
            statusPill.dataset.state = 'offline';
            closeBtn.disabled = false;
            UI.notify(st.error || '部署失败', 'error');
            return;
          }
        } catch (e) {
          logPre.textContent += '\n[轮询异常] ' + e.message;
        }
        if (!stopped) setTimeout(poll, 1200);
      };
      poll();
    });
  }

  function renderServerList(host, servers) {
    if (!host) return;
    host.replaceChildren();
    if (!servers.length) {
      host.append(make('p', 'muted', '暂无纳管服务器'));
      return;
    }
    for (const s of servers) {
      const card = make('div', 'server-admin-card');
      const head = make('div', 'server-admin-head');
      const left = make('div', 'server-admin-title');
      const dot = make('span', 'status-dot status-dot--' + (s.online ? 'online' : 'offline'));
      left.append(dot, make('strong', '', s.name), make('span', 'tag-code', s.id));
      if (s.local) left.append(make('span', 'pill category', '主控本机'));
      const statePill = make('span', 'pill', s.online ? '在线' : (s.enabled ? '离线' : '已停用'));
      statePill.dataset.state = s.online ? 'online' : 'offline';
      head.append(left, statePill);

      const meta = make('div', 'server-admin-meta muted');
      const bits = [];
      if (s.ssh?.host) bits.push(`SSH ${s.ssh.username || 'root'}@${s.ssh.host}:${s.ssh.port || 22}`);
      if (s.ssh?.os_info) bits.push(s.ssh.os_info);
      if (s.ssh?.arch) bits.push(s.ssh.arch);
      if (s.ssh?.public_ip) bits.push('公网 ' + s.ssh.public_ip);
      if (s.seen) bits.push('最近心跳 ' + when(s.seen));
      meta.textContent = bits.join(' · ') || '手动接入服务器';

      const tools = make('div', 'row-actions');
      if (s.ssh?.host) {
        const redeploy = make('button', '', '重新部署 Agent');
        redeploy.type = 'button';
        redeploy.onclick = async () => {
          let password = '';
          if (!s.ssh.has_cred) {
            password = await UI.password(`输入 ${s.ssh.host} 的 SSH 密码以重新部署 Agent`);
            if (!password) return;
          }
          try {
            const res = await api('admin/servers/ssh-redeploy', 'POST', { server_id: s.id, password });
            await watchDeployJob(res.job_id, `重新部署 Agent · ${s.name}`, redeploy);
            await loadAdmin();
          } catch (e) { UI.notify(e.message, 'error'); }
        };
        tools.append(redeploy);
      }

      const toggle = make('button', '', s.enabled ? '停用' : '启用');
      toggle.type = 'button';
      toggle.onclick = () => action(() => api('admin/servers', 'PATCH', { id: s.id, name: s.name, enabled: !s.enabled }));
      tools.append(toggle);

      if (!s.local) {
        const del = make('button', 'danger', s.ssh?.host ? '卸载并移除' : '删除');
        del.type = 'button';
        del.onclick = async () => {
          const msg = s.ssh?.host
            ? `将在远程主机 ${s.ssh.host} 停止并卸载 tzsingbox-agent 服务，同时移除控制端记录与历史流量，确认继续？`
            : `删除服务器身份及其历史数据 ${s.id}？`;
          if (!await UI.confirm('移除服务器', msg, '确认移除')) return;
          if (s.ssh?.host) {
            let password = '';
            if (!s.ssh.has_cred) {
              password = await UI.password(`可选：输入 ${s.ssh.host} SSH 密码以远程卸载 Agent（留空仅移除控制端记录）`) || '';
            }
            await action(async () => {
              const res = await api('admin/servers/ssh-uninstall', 'POST', { server_id: s.id, password });
              if (res.note) UI.notify(res.note, 'info');
            });
          } else {
            await action(() => api('admin/servers', 'DELETE', { id: s.id }));
          }
        };
        tools.append(del);
      }

      card.append(head, meta, tools);
      host.append(card);
    }
  }

  return { renderSSHForm, renderServerList };
})();
