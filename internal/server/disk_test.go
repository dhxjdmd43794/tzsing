package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
	"tzsingbox/internal/auth"
	"tzsingbox/internal/model"
)

func TestLowDiskIdleReportsAndBucketTotals(t *testing.T) {
	f := setup(t)
	u, d := int64(0), int64(0)
	at := time.Now().Unix()
	v := model.Report{ServerID: "one", Epoch: auth.Random(), At: at, Interval: 15, Tags: []model.Tag{{Name: "allowed", Type: "Direct", Kind: "actual", Upload: &u, Download: &d}}}
	post := func() {
		v.Seq++
		b, _ := json.Marshal(v)
		req, _ := http.NewRequest("POST", f.srv.URL+"/testprefix/api/agent/report", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+strings.Repeat("x", 43))
		res, err := f.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatal(res.StatusCode)
		}
	}
	post()
	var count int
	if err := f.db.QueryRow("SELECT COUNT(*) FROM history").Scan(&count); err != nil || count != 0 {
		t.Fatal("idle history written", count, err)
	}
	u, d = 100, 200
	post()
	u, d = 150, 240
	post()
	post() // Idle report must not duplicate deltas.
	var minute, upload, download int64
	if err := f.db.QueryRow("SELECT minute,upload,download FROM history").Scan(&minute, &upload, &download); err != nil {
		t.Fatal(err)
	}
	if minute != (at/300)*5 || upload != 150 || download != 240 {
		t.Fatal("bucket deltas", minute, upload, download)
	}
	if err := f.db.QueryRow("SELECT COUNT(*) FROM history").Scan(&count); err != nil || count != 1 {
		t.Fatal("bucket count", count, err)
	}
	var total int64
	if err := f.db.QueryRow("SELECT used FROM monthly WHERE server='one' AND tag='allowed'").Scan(&total); err != nil || total != 390 {
		t.Fatal("billing total changed", total, err)
	}
}
