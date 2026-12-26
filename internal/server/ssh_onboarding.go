package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
	"tzsingbox/internal/auth"
	"tzsingbox/internal/store"

	"golang.org/x/crypto/ssh"
)

type sshDeployJob struct {
	mu       sync.Mutex
	ID       string   `json:"id"`
	State    string   `json:"state"` // running | succeeded | failed
	ServerID string   `json:"server_id"`
	Steps    []string `json:"steps"`
	Logs     []string `json:"logs"`
	Error    string   `json:"error,omitempty"`
	Updated  int64    `json:"updated_at"`
}

func (j *sshDeployJob) addLog(step, msg string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if step != "" {
		j.Steps = append(j.Steps, step)
	}
	j.Logs = append(j.Logs, fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), msg))
	j.Updated = time.Now().Unix()
}

func (j *sshDeployJob) finish(state, errMsg string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.State = state
	j.Error = errMsg
	if errMsg != "" {
		j.Logs = append(j.Logs, fmt.Sprintf("[%s] 错误：%s", time.Now().Format("15:04:05"), errMsg))
	}
	j.Updated = time.Now().Unix()
}

func (j *sshDeployJob) snapshot() map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	return map[string]any{
		"id":         j.ID,
		"state":      j.State,
		"server_id":  j.ServerID,
		"steps":      append([]string(nil), j.Steps...),
		"logs":       append([]string(nil), j.Logs...),
		"error":      j.Error,
		"updated_at": j.Updated,
	}
}

type sshConnReq struct {
	ServerID        string `json:"server_id,omitempty"`
	Host            string `json:"host"`
	Port            int    `json:"port"`
	Username        string `json:"username"`
	Password        string `json:"password,omitempty"`
	PrivateKey      string `json:"private_key,omitempty"`
	DisplayName     string `json:"display_name,omitempty"`
	SaveCredentials bool   `json:"save_credentials,omitempty"`
}

func dialSSH(host string, port int, username, password, privateKey string) (*ssh.Client, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, errors.New("请输入服务器 IP 或域名")
	}
	if port <= 0 || port > 65535 {
		port = 22
	}
	if strings.TrimSpace(username) == "" {
		username = "root"
	}
	auths := []ssh.AuthMethod{}
	if strings.TrimSpace(privateKey) != "" {
		signer, err := ssh.ParsePrivateKey([]byte(privateKey))
		if err != nil {
			return nil, fmt.Errorf("SSH 私钥格式无效：%v", err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
	}
	if password != "" {
		auths = append(auths, ssh.Password(password))
		auths = append(auths, ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
			ans := make([]string, len(questions))
			for i := range questions {
				ans[i] = password
			}
			return ans, nil
		}))
	}
	if len(auths) == 0 {
		return nil, errors.New("请提供 SSH 密码或私钥")
	}
	cfg := &ssh.ClientConfig{
		User:            username,
		Auth:            auths,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         12 * time.Second,
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("SSH 网络连接失败（%s）：%v", addr, err)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("SSH 认证失败：%v", err)
	}
	return ssh.NewClient(c, chans, reqs), nil
}

func sshRunCmd(cli *ssh.Client, cmd string, stdin io.Reader) (string, string, error) {
	sess, err := cli.NewSession()
	if err != nil {
		return "", "", err
	}
	defer sess.Close()
	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	if stdin != nil {
		sess.Stdin = stdin
	}
	err = sess.Run(cmd)
	return strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String()), err
}

func normalizeArch(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

var nonIDChars = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func slugServerID(hostname, host string) string {
	base := strings.ToLower(strings.TrimSpace(hostname))
	if idx := strings.Index(base, "."); idx > 0 {
		base = base[:idx]
	}
	base = nonIDChars.ReplaceAllString(base, "-")
	base = strings.Trim(base, "-._")
	if base == "" || base == "localhost" {
		base = "srv-" + nonIDChars.ReplaceAllString(host, "-")
		base = strings.Trim(base, "-._")
	}
	if len(base) > 36 {
		base = base[:36]
	}
	return base
}

func (a *App) sshProbeRemote(cli *ssh.Client, host string) (hostname, osInfo, arch, publicIP string, hasSingBox bool) {
	script := `echo "HOST=$(hostname 2>/dev/null || echo unknown)"
echo "ARCH=$(uname -m 2>/dev/null || echo unknown)"
echo "OS=$(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME" || uname -s)"
if systemctl is-active --quiet sing-box 2>/dev/null || pgrep -x sing-box >/dev/null 2>&1; then echo "SINGBOX=1"; else echo "SINGBOX=0"; fi
echo "PUBIP=$(curl -4s --max-time 4 https://api.ipify.org 2>/dev/null || curl -4s --max-time 4 https://api.ip.cc 2>/dev/null | tr -dc '0-9.' || true)"`
	out, _, _ := sshRunCmd(cli, script, nil)
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "HOST":
			hostname = v
		case "ARCH":
			arch = normalizeArch(v)
		case "OS":
			osInfo = v
		case "SINGBOX":
			hasSingBox = v == "1"
		case "PUBIP":
			if isPublicIP(v) {
				publicIP = v
			}
		}
	}
	if publicIP == "" && isPublicIP(host) {
		publicIP = host
	}
	return
}

func (a *App) sshTestAPI(w http.ResponseWriter, r *http.Request, u store.User) {
	if r.Method != http.MethodPost {
		fail(w, 405)
		return
	}
	var req sshConnReq
	if !read(w, r, &req) {
		return
	}
	if !a.rate("ssh-test:"+u.Name, 15) {
		fail(w, 429)
		return
	}
	cli, err := dialSSH(req.Host, req.Port, req.Username, req.Password, req.PrivateKey)
	if err != nil {
		reply(w, 422, map[string]string{"error": err.Error()})
		return
	}
	defer cli.Close()
	hostname, osInfo, arch, pubIP, hasSingBox := a.sshProbeRemote(cli, req.Host)
	country := ""
	if pubIP != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()
		if rec, ok := a.LookupGeoIP(ctx, pubIP); ok {
			country = rec.Country
		}
	}
	suggName := hostname
	if country != "" && hostname != "" {
		suggName = fmt.Sprintf("%s · %s", hostname, country)
	} else if suggName == "" {
		suggName = req.Host
	}
	reply(w, 200, map[string]any{
		"ok":             true,
		"hostname":       hostname,
		"os":             osInfo,
		"arch":           arch,
		"sing_box":       hasSingBox,
		"public_ip":      pubIP,
		"country":        country,
		"suggested_name": suggName,
	})
}

func (a *App) sshDeployAPI(w http.ResponseWriter, r *http.Request, u store.User) {
	if r.Method != http.MethodPost {
		fail(w, 405)
		return
	}
	var req sshConnReq
	if !read(w, r, &req) {
		return
	}
	if !a.rate("ssh-deploy:"+u.Name, 10) {
		fail(w, 429)
		return
	}
	if req.Port <= 0 {
		req.Port = 22
	}
	if strings.TrimSpace(req.Username) == "" {
		req.Username = "root"
	}

	jobID := auth.Random()[:20]
	job := &sshDeployJob{
		ID:      jobID,
		State:   "running",
		Steps:   []string{},
		Logs:    []string{},
		Updated: time.Now().Unix(),
	}
	a.mu.Lock()
	if a.sshJobs == nil {
		a.sshJobs = map[string]*sshDeployJob{}
	}
	// Evict stale jobs > 30m
	now := time.Now().Unix()
	for k, old := range a.sshJobs {
		if now-old.Updated > 1800 {
			delete(a.sshJobs, k)
		}
	}
	a.sshJobs[jobID] = job
	a.mu.Unlock()

	go a.executeSSHDeploy(job, req, u.Name, false)
	reply(w, 202, map[string]any{"job_id": jobID, "state": "running"})
}

func (a *App) sshRedeployAPI(w http.ResponseWriter, r *http.Request, u store.User) {
	if r.Method != http.MethodPost {
		fail(w, 405)
		return
	}
	var req sshConnReq
	if !read(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.ServerID) == "" {
		reply(w, 400, map[string]string{"error": "缺少服务器 ID"})
		return
	}
	saved, err := a.DB.GetServerSSHConfig(req.ServerID)
	if err != nil {
		reply(w, 404, map[string]string{"error": "该服务器未配置 SSH 纳管信息"})
		return
	}
	if req.Host == "" {
		req.Host = saved.Host
	}
	if req.Port <= 0 {
		req.Port = saved.Port
	}
	if req.Username == "" {
		req.Username = saved.Username
	}
	if req.Password == "" && req.PrivateKey == "" {
		secret, err := a.DB.OpenSSHSecret(req.ServerID, saved.CredEncrypted)
		if err != nil {
			reply(w, 422, map[string]string{"error": "未保存 SSH 凭据，请在弹窗中临时输入密码后重新部署"})
			return
		}
		if saved.AuthType == "key" {
			req.PrivateKey = secret
		} else {
			req.Password = secret
		}
	}

	jobID := auth.Random()[:20]
	job := &sshDeployJob{
		ID:       jobID,
		State:    "running",
		ServerID: req.ServerID,
		Steps:    []string{},
		Logs:     []string{},
		Updated:  time.Now().Unix(),
	}
	a.mu.Lock()
	if a.sshJobs == nil {
		a.sshJobs = map[string]*sshDeployJob{}
	}
	a.sshJobs[jobID] = job
	a.mu.Unlock()

	go a.executeSSHDeploy(job, req, u.Name, true)
	reply(w, 202, map[string]any{"job_id": jobID, "state": "running"})
}

func (a *App) sshUninstallAPI(w http.ResponseWriter, r *http.Request, u store.User) {
	if r.Method != http.MethodPost {
		fail(w, 405)
		return
	}
	var req sshConnReq
	if !read(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.ServerID) == "" {
		reply(w, 400, map[string]string{"error": "缺少服务器 ID"})
		return
	}
	if req.ServerID == a.ControlServer {
		reply(w, 409, map[string]string{"error": "禁止卸载主控本机服务器"})
		return
	}
	saved, err := a.DB.GetServerSSHConfig(req.ServerID)
	sshCleaned := false
	sshNote := ""
	if err == nil {
		host := firstNonEmpty(req.Host, saved.Host)
		port := req.Port
		if port <= 0 {
			port = saved.Port
		}
		user := firstNonEmpty(req.Username, saved.Username)
		pass, key := req.Password, req.PrivateKey
		if pass == "" && key == "" && saved.CredEncrypted != "" {
			if sec, serr := a.DB.OpenSSHSecret(req.ServerID, saved.CredEncrypted); serr == nil {
				if saved.AuthType == "key" {
					key = sec
				} else {
					pass = sec
				}
			}
		}
		if cli, derr := dialSSH(host, port, user, pass, key); derr == nil {
			defer cli.Close()
			_, _, _ = sshRunCmd(cli, `systemctl stop tzsingbox-agent.service 2>/dev/null || true
systemctl disable tzsingbox-agent.service 2>/dev/null || true
rm -f /etc/systemd/system/tzsingbox-agent.service /usr/local/lib/tzsingbox/tzsingbox /etc/tzsingbox/agent.json
systemctl daemon-reload 2>/dev/null || true`, nil)
			sshCleaned = true
		} else {
			sshNote = "远程 SSH 卸载跳过：" + derr.Error()
		}
	}
	tx, err := a.DB.Begin()
	if err != nil {
		fail(w, 500)
		return
	}
	defer tx.Rollback()
	_, _ = tx.Exec("DELETE FROM history WHERE server=?", req.ServerID)
	_, _ = tx.Exec("DELETE FROM counters WHERE server=?", req.ServerID)
	_, _ = tx.Exec("DELETE FROM monthly WHERE server=?", req.ServerID)
	_, _ = tx.Exec("DELETE FROM outbound_health WHERE server=?", req.ServerID)
	_, _ = tx.Exec("DELETE FROM servers WHERE id=?", req.ServerID)
	_, _ = tx.Exec("INSERT INTO audit(at,name,ip,event) VALUES(?,?,?,?)", time.Now().Unix(), u.Name, "local", "ssh_server_uninstall:"+req.ServerID)
	if err := tx.Commit(); err != nil {
		fail(w, 500)
		return
	}
	for id := range a.sockets {
		a.disconnect(id)
	}
	reply(w, 200, map[string]any{"ok": true, "ssh_cleaned": sshCleaned, "note": sshNote})
}

func (a *App) sshJobAPI(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	a.mu.Lock()
	job := a.sshJobs[id]
	a.mu.Unlock()
	if job == nil {
		fail(w, 404)
		return
	}
	reply(w, 200, job.snapshot())
}

func findAgentBinary(arch string) (string, error) {
	candidates := []string{
		fmt.Sprintf("/data/agent-bins/tzsingbox-linux-%s", arch),
		fmt.Sprintf("/app/bin/tzsingbox-linux-%s", arch),
		fmt.Sprintf("bin/tzsingbox-linux-%s", arch),
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Size() > 1<<20 {
			return p, nil
		}
	}
	return "", fmt.Errorf("控制端缺少 %s 架构的 Agent 二进制文件（tzsingbox-linux-%s）", arch, arch)
}

func (a *App) executeSSHDeploy(job *sshDeployJob, req sshConnReq, actor string, redeploy bool) {
	job.addLog("connect", fmt.Sprintf("正在连接 SSH %s@%s:%d …", req.Username, req.Host, req.Port))
	cli, err := dialSSH(req.Host, req.Port, req.Username, req.Password, req.PrivateKey)
	if err != nil {
		job.finish("failed", err.Error())
		return
	}
	defer cli.Close()
	job.addLog("probe", "SSH 连接成功，正在检测操作系统、CPU 架构与 sing-box 状态…")

	hostname, osInfo, arch, pubIP, hasSingBox := a.sshProbeRemote(cli, req.Host)
	if arch != "amd64" && arch != "arm64" {
		job.finish("failed", fmt.Sprintf("暂不支持目标架构：%s（仅支持 amd64 / arm64）", arch))
		return
	}
	job.addLog("detected", fmt.Sprintf("系统：%s · 架构：%s · 主机名：%s · 公网IP：%s · sing-box：%v", osInfo, arch, hostname, firstNonEmpty(pubIP, "待检测"), hasSingBox))

	binPath, err := findAgentBinary(arch)
	if err != nil {
		job.finish("failed", err.Error())
		return
	}

	// Determine server ID & display name & token.
	serverID := strings.TrimSpace(req.ServerID)
	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		country := ""
		if pubIP != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			if rec, ok := a.LookupGeoIP(ctx, pubIP); ok {
				country = rec.Country
			}
			cancel()
		}
		if country != "" && hostname != "" {
			displayName = fmt.Sprintf("%s · %s", hostname, country)
		} else {
			displayName = firstNonEmpty(hostname, req.Host)
		}
	}

	token := auth.Random()
	if !redeploy {
		if serverID == "" {
			base := slugServerID(hostname, req.Host)
			serverID = base
			var cnt int
			if a.DB.QueryRow("SELECT COUNT(*) FROM servers WHERE id=?", serverID).Scan(&cnt) == nil && cnt > 0 {
				serverID = base + "-" + auth.Random()[:4]
			}
		}
		if _, err := a.DB.Exec("INSERT INTO servers(id,name,token,enabled) VALUES(?,?,?,1)", serverID, displayName, auth.Digest(token)); err != nil {
			job.finish("failed", "创建服务器身份失败："+err.Error())
			return
		}
	} else {
		if _, err := a.DB.Exec("UPDATE servers SET token=?,enabled=1 WHERE id=?", auth.Digest(token), serverID); err != nil {
			job.finish("failed", "刷新服务器 Token 失败："+err.Error())
			return
		}
	}
	job.mu.Lock()
	job.ServerID = serverID
	job.mu.Unlock()

	// Persist SSH metadata (encrypt credentials with AES-256-GCM only if save_credentials requested).
	credEnc := ""
	authType := "password"
	if strings.TrimSpace(req.PrivateKey) != "" {
		authType = "key"
	}
	if req.SaveCredentials {
		plain := req.Password
		if authType == "key" {
			plain = req.PrivateKey
		}
		if enc, serr := a.DB.SealSSHSecret(serverID, plain); serr == nil {
			credEnc = enc
		}
	}
	_ = a.DB.SaveServerSSHConfig(store.ServerSSHConfig{
		ServerID:      serverID,
		Host:          req.Host,
		Port:          req.Port,
		Username:      req.Username,
		AuthType:      authType,
		CredEncrypted: credEnc,
		OSInfo:        osInfo,
		Arch:          arch,
		PublicIP:      pubIP,
	})
	job.addLog("identity", fmt.Sprintf("已生成控制端身份 %s（%s），正在上传 %s Agent 二进制…", serverID, displayName, arch))

	// Upload agent binary cleanly via stdin stream.
	_, stderr, err := sshRunCmd(cli, "mkdir -p /usr/local/lib/tzsingbox /etc/tzsingbox && chmod 755 /usr/local/lib/tzsingbox", nil)
	if err != nil {
		job.finish("failed", "创建目标目录失败："+firstNonEmpty(stderr, err.Error()))
		return
	}
	binFile, err := os.Open(binPath)
	if err != nil {
		job.finish("failed", "读取本地 Agent 二进制失败："+err.Error())
		return
	}
	_, stderr, err = sshRunCmd(cli, "cat > /usr/local/lib/tzsingbox/tzsingbox.new && chmod 755 /usr/local/lib/tzsingbox/tzsingbox.new && mv /usr/local/lib/tzsingbox/tzsingbox.new /usr/local/lib/tzsingbox/tzsingbox", binFile)
	binFile.Close()
	if err != nil {
		job.finish("failed", "上传 Agent 二进制失败："+firstNonEmpty(stderr, err.Error()))
		return
	}
	job.addLog("uploaded", "Agent 二进制上传完成，正在写入受限配置（chmod 600）…")

	// Detect remote sing-box Clash API if present.
	clashURL, clashSecret := "", ""
	clashOut, _, _ := sshRunCmd(cli, `python3 -c '
import json
try:
    c = json.load(open("/etc/sing-box/config.json"))
    api = c.get("experimental", {}).get("clash_api", {})
    ctrl = api.get("external_controller", "")
    sec = api.get("secret", "")
    if ctrl:
        print("URL=http://" + ctrl.lstrip("http://").lstrip("https://"))
    if sec:
        print("SEC=" + sec)
except Exception:
    pass
' 2>/dev/null || true`, nil)
	for _, ln := range strings.Split(clashOut, "\n") {
		if strings.HasPrefix(ln, "URL=") {
			clashURL = strings.TrimPrefix(ln, "URL=")
		} else if strings.HasPrefix(ln, "SEC=") {
			clashSecret = strings.TrimPrefix(ln, "SEC=")
		}
	}

	reportURL := strings.TrimRight(a.Origin, "/") + a.Prefix + "/api/agent/report"
	agentCfg := map[string]any{
		"server_id":      serverID,
		"token":          token,
		"url":            reportURL,
		"sample_seconds": 5,
		"exit_seconds":   1800,
	}
	if clashURL != "" {
		agentCfg["clash_url"] = clashURL
		agentCfg["clash_secret"] = clashSecret
	}
	cfgBytes, _ := json.MarshalIndent(agentCfg, "", "  ")
	_, stderr, err = sshRunCmd(cli, "umask 077 && cat > /etc/tzsingbox/agent.json && chmod 600 /etc/tzsingbox/agent.json", bytes.NewReader(cfgBytes))
	if err != nil {
		job.finish("failed", "写入 Agent 配置失败："+firstNonEmpty(stderr, err.Error()))
		return
	}

	unit := `[Unit]
Description=tzsingbox monitoring agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/lib/tzsingbox/tzsingbox agent
Environment=AGENT_CONFIG=/etc/tzsingbox/agent.json
Environment=GOMEMLIMIT=64MiB
Environment=GOMAXPROCS=1
Restart=always
RestartSec=5s
NoNewPrivileges=yes
PrivateTmp=yes
MemoryMax=128M

[Install]
WantedBy=multi-user.target
`
	job.addLog("systemd", "正在注册并启动 systemd 服务 tzsingbox-agent.service …")
	_, stderr, err = sshRunCmd(cli, "cat > /etc/systemd/system/tzsingbox-agent.service && systemctl daemon-reload && systemctl enable tzsingbox-agent.service && systemctl restart tzsingbox-agent.service", strings.NewReader(unit))
	if err != nil {
		job.finish("failed", "注册启动 systemd 服务失败："+firstNonEmpty(stderr, err.Error()))
		return
	}
	job.addLog("heartbeat", "服务已启动，正在等待 Agent 首次心跳上线确认…")

	startedAt := time.Now().Unix() - 2
	online := false
	for i := 0; i < 16; i++ {
		var seen int64
		if a.DB.QueryRow("SELECT seen FROM servers WHERE id=?", serverID).Scan(&seen) == nil && seen >= startedAt {
			online = true
			break
		}
		time.Sleep(1 * time.Second)
	}
	_, _ = a.DB.Exec("INSERT INTO audit(at,name,ip,event) VALUES(?,?,?,?)", time.Now().Unix(), actor, "local", "ssh_server_deploy:"+serverID)
	if online {
		job.addLog("ready", fmt.Sprintf("部署完成！服务器 %s（%s）已成功上报心跳上线。", displayName, serverID))
		job.finish("succeeded", "")
	} else {
		job.addLog("ready", fmt.Sprintf("Agent 服务已启动（服务器 ID：%s），暂未在 16s 内收到首次心跳，请确认目标机可访问 %s。", serverID, reportURL))
		job.finish("succeeded", "")
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
