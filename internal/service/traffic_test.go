package service

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/crypto"
	"github.com/ImNixar/PowerGamesDNS/internal/database"
)

func TestDirectionalTrafficAccountingAndRates(t *testing.T) {
	dir := t.TempDir()
	key, _, err := crypto.LoadOrGenerateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	ciph, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	db, err := database.Create(filepath.Join(dir, "data.db"), ciph)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	cs, err := NewClientService(db, false)
	if err != nil {
		t.Fatal(err)
	}

	c, err := cs.ProvisionClient(ProvisionRequest{
		Name:           "Gamer",
		Days:           30,
		TrafficLimitGB: 10,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Add 200 KiB download + 50 KiB upload
	cs.AddTrafficDirection(c.ID, 200<<10, 50<<10)
	cs.SampleTrafficRates(1.0)

	view := cs.ViewClient(c, time.Now())
	if view.TrafficDownBytes != 200<<10 || view.TrafficUpBytes != 50<<10 || view.TrafficUsedBytes != 250<<10 {
		t.Fatalf("unexpected live split totals: down=%d up=%d used=%d", view.TrafficDownBytes, view.TrafficUpBytes, view.TrafficUsedBytes)
	}
	if view.SpeedDownKBps != 200.0 || view.SpeedUpKBps != 50.0 {
		t.Fatalf("unexpected live speeds: down=%.1f up=%.1f", view.SpeedDownKBps, view.SpeedUpKBps)
	}

	// Flush to BoltDB and verify persistence + non-disruption of monotonic session speed sampling
	if err := cs.FlushTraffic(); err != nil {
		t.Fatal(err)
	}
	stored, err := db.GetClient(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.TrafficDownBytes != 200<<10 || stored.TrafficUpBytes != 50<<10 || stored.TrafficUsedBytes != 250<<10 {
		t.Fatalf("unexpected persisted split totals: %+v", stored)
	}

	// Second rate sample with zero new traffic drops rates to 0 (not negative!)
	cs.SampleTrafficRates(1.0)
	v2 := cs.ViewClient(*stored, time.Now())
	if v2.SpeedDownKBps != 0 || v2.SpeedUpKBps != 0 {
		t.Fatalf("expected 0 KB/s on idle sample, got down=%.1f up=%.1f", v2.SpeedDownKBps, v2.SpeedUpKBps)
	}

	// ResetTraffic zeroes total, down, and up
	cs.AddTrafficDirection(c.ID, 1024, 512)
	reset, err := cs.ResetTraffic(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reset.TrafficUsedBytes != 0 || reset.TrafficDownBytes != 0 || reset.TrafficUpBytes != 0 {
		t.Fatalf("expected all counters zeroed on reset, got %+v", reset)
	}
	v3 := cs.ViewClient(reset, time.Now())
	if v3.TrafficUsedBytes != 0 || v3.TrafficDownBytes != 0 || v3.TrafficUpBytes != 0 {
		t.Fatalf("expected pending counters cleared on reset, got down=%d up=%d used=%d", v3.TrafficDownBytes, v3.TrafficUpBytes, v3.TrafficUsedBytes)
	}
}
