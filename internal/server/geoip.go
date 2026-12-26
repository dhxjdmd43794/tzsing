package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"tzsingbox/internal/store"
)

type geoipFlight struct {
	done chan struct{}
	rec  store.GeoIPRecord
	ok   bool
}

type geoipResolver struct {
	mu      sync.Mutex
	flights map[string]*geoipFlight
	sem     chan struct{}
}

func newGeoIPResolver() *geoipResolver {
	return &geoipResolver{
		flights: map[string]*geoipFlight{},
		sem:     make(chan struct{}, 4),
	}
}

func isPublicIP(raw string) bool {
	ip := net.ParseIP(strings.TrimSpace(raw))
	return ip != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
}

// LookupGeoIP resolves a public IP to geographic coordinates with persistent SQLite caching (7d TTL).
func (a *App) LookupGeoIP(ctx context.Context, ip string) (store.GeoIPRecord, bool) {
	ip = strings.TrimSpace(ip)
	if !isPublicIP(ip) {
		return store.GeoIPRecord{}, false
	}
	if rec, ok := a.DB.GetGeoIP(ip); ok && time.Now().Unix()-rec.UpdatedAt < 7*86400 && (rec.Lat != 0 || rec.Lon != 0 || rec.Country != "") {
		return rec, true
	}
	a.mu.Lock()
	if a.geo == nil {
		a.geo = newGeoIPResolver()
	}
	g := a.geo
	a.mu.Unlock()

	g.mu.Lock()
	if fl, ok := g.flights[ip]; ok {
		g.mu.Unlock()
		select {
		case <-fl.done:
			return fl.rec, fl.ok
		case <-ctx.Done():
			return store.GeoIPRecord{}, false
		}
	}
	fl := &geoipFlight{done: make(chan struct{})}
	g.flights[ip] = fl
	g.mu.Unlock()

	defer func() {
		g.mu.Lock()
		delete(g.flights, ip)
		g.mu.Unlock()
		close(fl.done)
	}()

	select {
	case g.sem <- struct{}{}:
		defer func() { <-g.sem }()
	case <-ctx.Done():
		return store.GeoIPRecord{}, false
	}

	rec, ok := fetchGeoIPUpstream(ctx, ip)
	if ok {
		rec.IP = ip
		rec.UpdatedAt = time.Now().Unix()
		_ = a.DB.SaveGeoIP(rec)
		fl.rec = rec
		fl.ok = true
		return rec, true
	}
	return store.GeoIPRecord{}, false
}

func fetchGeoIPUpstream(ctx context.Context, ip string) (store.GeoIPRecord, bool) {
	cli := &http.Client{Timeout: 4500 * time.Millisecond}
	// Provider 1: ip-api.com (Chinese localized names, lat/lon, ISP, ASN)
	if req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("http://ip-api.com/json/%s?lang=zh-CN&fields=status,country,countryCode,city,lat,lon,isp,as", url.PathEscape(ip)), nil); err == nil {
		if resp, err := cli.Do(req); err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
			resp.Body.Close()
			if resp.StatusCode == 200 {
				var r struct {
					Status      string  `json:"status"`
					Country     string  `json:"country"`
					CountryCode string  `json:"countryCode"`
					City        string  `json:"city"`
					Lat         float64 `json:"lat"`
					Lon         float64 `json:"lon"`
					ISP         string  `json:"isp"`
					AS          string  `json:"as"`
				}
				if json.Unmarshal(body, &r) == nil && r.Status == "success" && (r.Lat != 0 || r.Lon != 0) {
					return store.GeoIPRecord{
						IP: ip, Lat: r.Lat, Lon: r.Lon,
						Country: r.Country, CountryCode: r.CountryCode,
						City: r.City, ISP: r.ISP, ASN: r.AS,
					}, true
				}
			}
		}
	}
	// Provider 2: ipwho.is (HTTPS fallback)
	if req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("https://ipwho.is/%s", url.PathEscape(ip)), nil); err == nil {
		if resp, err := cli.Do(req); err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
			resp.Body.Close()
			if resp.StatusCode == 200 {
				var r struct {
					Success     bool    `json:"success"`
					Country     string  `json:"country"`
					CountryCode string  `json:"country_code"`
					City        string  `json:"city"`
					Latitude    float64 `json:"latitude"`
					Longitude   float64 `json:"longitude"`
					Connection  struct {
						ISP string `json:"isp"`
						ASN int    `json:"asn"`
						Org string `json:"org"`
					} `json:"connection"`
				}
				if json.Unmarshal(body, &r) == nil && r.Success && (r.Latitude != 0 || r.Longitude != 0) {
					asn := ""
					if r.Connection.ASN > 0 {
						asn = fmt.Sprintf("AS%d %s", r.Connection.ASN, r.Connection.Org)
					}
					return store.GeoIPRecord{
						IP: ip, Lat: r.Latitude, Lon: r.Longitude,
						Country: r.Country, CountryCode: r.CountryCode,
						City: r.City, ISP: r.Connection.ISP, ASN: strings.TrimSpace(asn),
					}, true
				}
			}
		}
	}
	return store.GeoIPRecord{}, false
}

// jitterCoordinates spreads colocated markers in a clean golden-angle spiral (~0.18 deg)
// so overlapping nodes in the same city remain individually selectable on the 3D Globe.
func jitterCoordinates(lat, lon float64, slot int) (float64, float64) {
	if slot <= 0 {
		return lat, lon
	}
	angle := float64(slot) * 2.399963229728653 // golden angle in radians
	radius := 0.16 * math.Sqrt(float64(slot))
	if radius > 1.4 {
		radius = 1.4
	}
	nLat := lat + radius*math.Sin(angle)
	if nLat > 85 {
		nLat = 85
	} else if nLat < -85 {
		nLat = -85
	}
	cosLat := math.Cos(lat * math.Pi / 180)
	if cosLat < 0.25 {
		cosLat = 0.25
	}
	nLon := lon + (radius*math.Cos(angle))/cosLat
	for nLon > 180 {
		nLon -= 360
	}
	for nLon < -180 {
		nLon += 360
	}
	return math.Round(nLat*10000) / 10000, math.Round(nLon*10000) / 10000
}
