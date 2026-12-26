package server

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"
	"tzsingbox/internal/auth"
	"tzsingbox/internal/store"
)

type outboundBatchJob struct {
	mu        sync.Mutex
	ID        string                         `json:"id"`
	State     string                         `json:"state"` // running | done
	Total     int                            `json:"total"`
	Done      int                            `json:"done"`
	OKCount   int                            `json:"ok_count"`
	FailCount int                            `json:"fail_count"`
	Results   map[string]store.OutboundHealth `json:"results"`
	Updated   int64                          `json:"updated_at"`
}

func (j *outboundBatchJob) snapshot() map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	res := make(map[string]store.OutboundHealth, len(j.Results))
	for k, v := range j.Results {
		res[k] = v
	}
	return map[string]any{
		"id":         j.ID,
		"state":      j.State,
		"total":      j.Total,
		"done":       j.Done,
		"ok_count":   j.OKCount,
		"fail_count": j.FailCount,
		"results":    res,
		"updated_at": j.Updated,
	}
}

func (a *App) outboundBatchStatusAPI(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	a.mu.Lock()
	job := a.batchJobs[id]
	a.mu.Unlock()
	if job == nil {
		fail(w, 404)
		return
	}
	reply(w, 200, job.snapshot())
}

func (a *App) startOutboundBatchTest(tags []string) string {
	id := auth.Random()[:20]
	job := &outboundBatchJob{
		ID:      id,
		State:   "running",
		Total:   len(tags),
		Results: map[string]store.OutboundHealth{},
		Updated: time.Now().Unix(),
	}
	a.mu.Lock()
	if a.batchJobs == nil {
		a.batchJobs = map[string]*outboundBatchJob{}
	}
	now := time.Now().Unix()
	for k, old := range a.batchJobs {
		if now-old.Updated > 1800 {
			delete(a.batchJobs, k)
		}
	}
	a.batchJobs[id] = job
	a.mu.Unlock()

	go func() {
		// Controlled concurrency (5 workers) with 1 automatic retry inside controller /outbound-test.
		sem := make(chan struct{}, 5)
		var wg sync.WaitGroup
		for _, tag := range tags {
			t := strings.TrimSpace(tag)
			if t == "" {
				continue
			}
			wg.Add(1)
			go func(targetTag string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				ctx, cancel := context.WithTimeout(context.Background(), 48*time.Second)
				defer cancel()
				out, st := a.hostControl(ctx, "outbound-test", map[string]any{"outbound": targetTag, "retry": true})
				h := store.OutboundHealth{
					Server:    a.ControlServer,
					Tag:       targetTag,
					CheckedAt: time.Now().Unix(),
				}
				if st == 200 && out["ok"] == true {
					h.Status = "ok"
					h.ExitIP, _ = out["ip"].(string)
					if lm, ok := out["latency_ms"].(float64); ok {
						h.LatencyMs = int64(lm)
					}
					if isPublicIP(h.ExitIP) {
						gctx, gcancel := context.WithTimeout(context.Background(), 4*time.Second)
						a.LookupGeoIP(gctx, h.ExitIP)
						gcancel()
					}
				} else {
					h.Status = "failed"
					if msg, ok := out["error"].(string); ok && msg != "" {
						h.Error = msg
					} else {
						h.Error = "连接测试失败或超时"
					}
				}
				_ = a.DB.SaveOutboundHealth(h)

				job.mu.Lock()
				job.Done++
				if h.Status == "ok" {
					job.OKCount++
				} else {
					job.FailCount++
				}
				job.Results[targetTag] = h
				job.Updated = time.Now().Unix()
				job.mu.Unlock()
			}(t)
		}
		wg.Wait()
		job.mu.Lock()
		job.State = "done"
		job.Updated = time.Now().Unix()
		job.mu.Unlock()
	}()
	return id
}

func (a *App) enrichOutboundChoicesWithHealth(raw any) {
	items, ok := raw.([]any)
	if !ok {
		return
	}
	healthMap, _ := a.DB.ListOutboundHealth(a.ControlServer)
	for _, x := range items {
		m, ok := x.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := m["tag"].(string)
		if tag == "" {
			continue
		}
		h, has := healthMap[tag]
		if has {
			m["health_status"] = h.Status
			m["latency_ms"] = h.LatencyMs
			m["exit_ip"] = h.ExitIP
			m["checked_at"] = h.CheckedAt
			if h.Error != "" {
				m["health_error"] = h.Error
			}
		} else if typ, _ := m["type"].(string); typ == "direct" {
			m["health_status"] = "ok"
		} else {
			m["health_status"] = "unknown"
		}
		ip := h.ExitIP
		if !isPublicIP(ip) {
			if srv, _ := m["server"].(string); isPublicIP(srv) {
				ip = srv
			}
		}
		if ip != "" {
			if rec, found := a.DB.GetGeoIP(ip); found {
				m["country"] = rec.Country
				m["country_code"] = rec.CountryCode
				m["city"] = rec.City
			}
		}
	}
}
