package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func BenchmarkMonitorViews(b *testing.B) {
	path := os.Getenv("TZ_CPU_SNAPSHOT")
	if path == "" {
		b.Skip("snapshot required")
	}
	s, err := Open(path)
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	u := User{Role: "admin"}
	if _, err = s.Views(u); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err = s.Views(u); err != nil {
			b.Fatal(err)
		}
	}
}

func TestMonitorExistingNodesReadOnly(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "read.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, err = s.Exec(`INSERT INTO servers(id,name,token,report) VALUES('s','S','token','{"server_id":"s","tags":[{"name":"t","type":"direct","kind":"actual"}]}')`)
	if err != nil {
		t.Fatal(err)
	}
	u := User{Role: "admin"}
	before, err := s.Views(u)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Exec("PRAGMA query_only=ON"); err != nil {
		t.Fatal(err)
	}
	after, err := s.Views(u)
	if err != nil {
		t.Fatal("existing monitor nodes must not write", err)
	}
	if len(after) != len(before) || len(after[0].Report.Tags) != len(before[0].Report.Tags) {
		t.Fatal("snapshot changed")
	}
}

func TestCleanupTimeIndexes(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "cleanup.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now()
	for _, at := range []int64{now.Add(-31*24*time.Hour).Unix() / 60, now.Unix() / 60} {
		if _, err = s.Exec("INSERT INTO history VALUES('s','t',?,0,0,1,1)", at); err != nil {
			t.Fatal(err)
		}
	}
	s.Cleanup()
	var count int
	if err = s.QueryRow("SELECT count(*) FROM history").Scan(&count); err != nil || count != 1 {
		t.Fatal("retention", count, err)
	}
	rows, err := s.Query("EXPLAIN QUERY PLAN DELETE FROM history WHERE minute<?", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var a, b, c int
	var detail string
	for rows.Next() {
		if err = rows.Scan(&a, &b, &c, &detail); err != nil {
			t.Fatal(err)
		}
		if detail == "SCAN history" {
			t.Fatal("unindexed cleanup")
		}
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
}
