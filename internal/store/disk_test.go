package store

import (
	"path/filepath"
	"testing"
	"time"
)

func TestLowDiskMigrationAndReclaim(t *testing.T) {
	path := filepath.Join(t.TempDir(), "disk.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	var mode int
	if err = s.QueryRow("PRAGMA auto_vacuum").Scan(&mode); err != nil || mode != 2 {
		t.Fatal("incremental vacuum disabled", mode, err)
	}
	// Emulate an existing installation, then ensure the low-disk migration is one-off.
	if _, err = s.Exec("DELETE FROM preferences WHERE key='low_disk_v1'; UPDATE settings SET value=2 WHERE key='sample_seconds'; UPDATE settings SET value=30 WHERE key='retention_days'"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if s.Setting("sample_seconds", 0) != 15 || s.Setting("retention_days", 0) != 7 {
		t.Fatal("legacy settings not migrated")
	}
	if _, err = s.Exec("UPDATE settings SET value=5 WHERE key='sample_seconds'"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if s.Setting("sample_seconds", 0) != 5 {
		t.Fatal("subsequent user preference overwritten")
	}
	tx, err := s.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6000; i++ {
		if _, err = tx.Exec("INSERT INTO history VALUES('s','t',?,0,0,1,2)", time.Now().Add(-10*24*time.Hour).Unix()/60-int64(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var before, after int
	s.QueryRow("PRAGMA page_count").Scan(&before)
	if err = s.Cleanup(); err != nil {
		t.Fatal(err)
	}
	s.QueryRow("PRAGMA page_count").Scan(&after)
	if after >= before {
		t.Fatal("deleted pages not reclaimed", before, after)
	}
	var count int
	if err = s.QueryRow("SELECT COUNT(*) FROM history").Scan(&count); err != nil || count != 0 {
		t.Fatal("old detail retained", count, err)
	}
}
