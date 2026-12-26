package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
	"tzsingbox/internal/auth"
	"tzsingbox/internal/store"
)

func TestStoreHealthGeoIPSSHEncryptionAndTopology(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Init("admin", "AdminPass#2026"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO servers(id,name,token,enabled,seen) VALUES('local','主控东京',?,1,?)", auth.Digest("tok1"), time.Now().Unix()); err != nil {
		t.Fatal(err)
	}

	// 1. Outbound health persistence
	if err := db.SaveOutboundHealth(store.OutboundHealth{
		Server: "local", Tag: "us01", Status: "ok", LatencyMs: 42, ExitIP: "198.51.100.99",
	}); err != nil {
		t.Fatal(err)
	}
	hm, err := db.ListOutboundHealth("local")
	if err != nil || hm["us01"].Status != "ok" || hm["us01"].LatencyMs != 42 {
		t.Fatalf("unexpected outbound health map: %+v err=%v", hm, err)
	}

	// 2. GeoIP cache + golden-angle coordinate jitter
	if err := db.SaveGeoIP(store.GeoIPRecord{
		IP: "198.51.100.99", Lat: 37.7749, Lon: -122.4194, Country: "美国", CountryCode: "US", City: "旧金山", ISP: "TestISP",
	}); err != nil {
		t.Fatal(err)
	}
	if rec, ok := db.GetGeoIP("198.51.100.99"); !ok || rec.City != "旧金山" {
		t.Fatalf("geoip lookup failed: ok=%v rec=%+v", ok, rec)
	}
	lat0, lon0 := jitterCoordinates(37.7749, -122.4194, 0)
	lat1, lon1 := jitterCoordinates(37.7749, -122.4194, 1)
	if lat0 != 37.7749 || (lat1 == lat0 && lon1 == lon0) {
		t.Fatalf("jitter did not separate colocated markers: (%v,%v) vs (%v,%v)", lat0, lon0, lat1, lon1)
	}

	// 3. AES-256-GCM SSH credential encryption round-trip
	enc, err := db.SealSSHSecret("srv-hk", "SuperSecret#SSH123")
	if err != nil || enc == "" || enc == "SuperSecret#SSH123" {
		t.Fatalf("SealSSHSecret failed: %v %q", err, enc)
	}
	plain, err := db.OpenSSHSecret("srv-hk", enc)
	if err != nil || plain != "SuperSecret#SSH123" {
		t.Fatalf("OpenSSHSecret mismatch: err=%v plain=%q", err, plain)
	}
	// Wrong serverID AAD must fail decryption
	if _, err := db.OpenSSHSecret("srv-other", enc); err == nil {
		t.Fatal("expected AAD mismatch to fail decryption")
	}

	// 4. Topology API returns valid JSON summary & servers
	app := New(db, "/p", "https://example.test", http.NotFoundHandler())
	app.ControlServer = "local"
	token := auth.Random()
	if _, err := db.Exec("INSERT INTO sessions(token,user_id,csrf,expires) VALUES(?,1,'csrf1',?)", auth.Digest(token), time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/p/api/topology", nil)
	req.AddCookie(&http.Cookie{Name: "tz_session", Value: token})
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/topology returned %d: %s", rec.Code, rec.Body.String())
	}
	var topo map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &topo); err != nil {
		t.Fatal(err)
	}
	if topo["summary"] == nil || topo["servers"] == nil || topo["arcs"] == nil {
		t.Fatalf("topology response missing core fields: %+v", topo)
	}
}
