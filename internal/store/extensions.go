package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"time"
	"tzsingbox/internal/auth"
)

type OutboundHealth struct {
	Server    string `json:"server"`
	Tag       string `json:"tag"`
	Status    string `json:"status"` // ok | failed | unknown
	LatencyMs int64  `json:"latency_ms"`
	ExitIP    string `json:"exit_ip"`
	Error     string `json:"error"`
	CheckedAt int64  `json:"checked_at"`
}

type GeoIPRecord struct {
	IP          string  `json:"ip"`
	Lat         float64 `json:"lat"`
	Lon         float64 `json:"lon"`
	Country     string  `json:"country"`
	CountryCode string  `json:"country_code"`
	City        string  `json:"city"`
	ISP         string  `json:"isp"`
	ASN         string  `json:"asn"`
	UpdatedAt   int64   `json:"updated_at"`
}

type ServerSSHConfig struct {
	ServerID      string `json:"server_id"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Username      string `json:"username"`
	AuthType      string `json:"auth_type"` // password | key
	CredEncrypted string `json:"-"`
	HasCred       bool   `json:"has_cred"`
	OSInfo        string `json:"os_info"`
	Arch          string `json:"arch"`
	PublicIP      string `json:"public_ip"`
	UpdatedAt     int64  `json:"updated_at"`
}

func (s *Store) SaveOutboundHealth(h OutboundHealth) error {
	if h.CheckedAt == 0 {
		h.CheckedAt = time.Now().Unix()
	}
	_, err := s.Exec(`INSERT INTO outbound_health(server,tag,status,latency_ms,exit_ip,error,checked_at)
		VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(server,tag) DO UPDATE SET
			status=excluded.status,
			latency_ms=excluded.latency_ms,
			exit_ip=excluded.exit_ip,
			error=excluded.error,
			checked_at=excluded.checked_at`,
		h.Server, h.Tag, h.Status, h.LatencyMs, h.ExitIP, h.Error, h.CheckedAt)
	return err
}

func (s *Store) ListOutboundHealth(server string) (map[string]OutboundHealth, error) {
	out := map[string]OutboundHealth{}
	rows, err := s.Query(`SELECT server,tag,status,latency_ms,exit_ip,error,checked_at FROM outbound_health WHERE server=?`, server)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var h OutboundHealth
		if rows.Scan(&h.Server, &h.Tag, &h.Status, &h.LatencyMs, &h.ExitIP, &h.Error, &h.CheckedAt) == nil {
			out[h.Tag] = h
		}
	}
	return out, nil
}

func (s *Store) DeleteOutboundHealth(server, tag string) {
	_, _ = s.Exec(`DELETE FROM outbound_health WHERE server=? AND tag=?`, server, tag)
}

func (s *Store) GetGeoIP(ip string) (GeoIPRecord, bool) {
	var r GeoIPRecord
	err := s.QueryRow(`SELECT ip,lat,lon,country,country_code,city,isp,asn,updated_at FROM geoip_cache WHERE ip=?`, strings.TrimSpace(ip)).
		Scan(&r.IP, &r.Lat, &r.Lon, &r.Country, &r.CountryCode, &r.City, &r.ISP, &r.ASN, &r.UpdatedAt)
	if err != nil {
		return GeoIPRecord{}, false
	}
	return r, true
}

func (s *Store) SaveGeoIP(r GeoIPRecord) error {
	if r.UpdatedAt == 0 {
		r.UpdatedAt = time.Now().Unix()
	}
	_, err := s.Exec(`INSERT INTO geoip_cache(ip,lat,lon,country,country_code,city,isp,asn,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?)
		ON CONFLICT(ip) DO UPDATE SET
			lat=excluded.lat,lon=excluded.lon,country=excluded.country,
			country_code=excluded.country_code,city=excluded.city,
			isp=excluded.isp,asn=excluded.asn,updated_at=excluded.updated_at`,
		r.IP, r.Lat, r.Lon, r.Country, r.CountryCode, r.City, r.ISP, r.ASN, r.UpdatedAt)
	return err
}

func (s *Store) sshMasterKey() ([]byte, error) {
	var raw string
	err := s.QueryRow(`SELECT value FROM preferences WHERE key='ssh_master_key'`).Scan(&raw)
	if err == sql.ErrNoRows || strings.TrimSpace(raw) == "" {
		raw = auth.Random() + auth.Random()
		_, err = s.Exec(`INSERT INTO preferences(key,value) VALUES('ssh_master_key',?) ON CONFLICT(key) DO NOTHING`, raw)
		if err != nil {
			return nil, err
		}
		if e2 := s.QueryRow(`SELECT value FROM preferences WHERE key='ssh_master_key'`).Scan(&raw); e2 != nil {
			return nil, e2
		}
	} else if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte("tzsingbox-ssh-v1:" + raw))
	return sum[:], nil
}

func (s *Store) SealSSHSecret(serverID, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	key, err := s.sshMasterKey()
	if err != nil {
		return "", err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, []byte(plaintext), []byte("srv:"+serverID))
	return base64.RawStdEncoding.EncodeToString(ct), nil
}

func (s *Store) OpenSSHSecret(serverID, encoded string) (string, error) {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return "", errors.New("未保存 SSH 凭据")
	}
	key, err := s.sshMasterKey()
	if err != nil {
		return "", err
	}
	raw, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("SSH 加密凭据损坏")
	}
	pt, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte("srv:"+serverID))
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

func (s *Store) SaveServerSSHConfig(cfg ServerSSHConfig) error {
	if cfg.Port <= 0 {
		cfg.Port = 22
	}
	if cfg.Username == "" {
		cfg.Username = "root"
	}
	if cfg.AuthType == "" {
		cfg.AuthType = "password"
	}
	if cfg.UpdatedAt == 0 {
		cfg.UpdatedAt = time.Now().Unix()
	}
	_, err := s.Exec(`INSERT INTO server_ssh_configs(server_id,host,port,username,auth_type,cred_encrypted,os_info,arch,public_ip,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(server_id) DO UPDATE SET
			host=excluded.host,port=excluded.port,username=excluded.username,
			auth_type=excluded.auth_type,
			cred_encrypted=CASE WHEN excluded.cred_encrypted<>'' THEN excluded.cred_encrypted ELSE server_ssh_configs.cred_encrypted END,
			os_info=excluded.os_info,arch=excluded.arch,public_ip=excluded.public_ip,updated_at=excluded.updated_at`,
		cfg.ServerID, cfg.Host, cfg.Port, cfg.Username, cfg.AuthType, cfg.CredEncrypted, cfg.OSInfo, cfg.Arch, cfg.PublicIP, cfg.UpdatedAt)
	return err
}

func (s *Store) GetServerSSHConfig(serverID string) (ServerSSHConfig, error) {
	var c ServerSSHConfig
	err := s.QueryRow(`SELECT server_id,host,port,username,auth_type,cred_encrypted,os_info,arch,public_ip,updated_at FROM server_ssh_configs WHERE server_id=?`, serverID).
		Scan(&c.ServerID, &c.Host, &c.Port, &c.Username, &c.AuthType, &c.CredEncrypted, &c.OSInfo, &c.Arch, &c.PublicIP, &c.UpdatedAt)
	if err != nil {
		return ServerSSHConfig{}, err
	}
	c.HasCred = c.CredEncrypted != ""
	return c, nil
}

func (s *Store) ListServerSSHConfigs() (map[string]ServerSSHConfig, error) {
	out := map[string]ServerSSHConfig{}
	rows, err := s.Query(`SELECT server_id,host,port,username,auth_type,cred_encrypted,os_info,arch,public_ip,updated_at FROM server_ssh_configs`)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var c ServerSSHConfig
		if rows.Scan(&c.ServerID, &c.Host, &c.Port, &c.Username, &c.AuthType, &c.CredEncrypted, &c.OSInfo, &c.Arch, &c.PublicIP, &c.UpdatedAt) == nil {
			c.HasCred = c.CredEncrypted != ""
			out[c.ServerID] = c
		}
	}
	return out, nil
}
