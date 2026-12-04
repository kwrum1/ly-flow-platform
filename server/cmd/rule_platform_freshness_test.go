package main

import (
	"testing"
	"time"
)

func TestRuleSourceFreshnessState(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	interval := 24 * time.Hour

	if state, age := ruleSourceFreshnessState(nil, interval, now); state != "never_synced" || age != 0 {
		t.Fatalf("nil last sync = %s/%.1f", state, age)
	}
	last := now.Add(-10 * time.Hour)
	if state, age := ruleSourceFreshnessState(&last, interval, now); state != "fresh" || age != 10 {
		t.Fatalf("10h old = %s/%.1f", state, age)
	}
	last = now.Add(-40 * time.Hour)
	if state, age := ruleSourceFreshnessState(&last, interval, now); state != "stale" || age != 40 {
		t.Fatalf("40h old = %s/%.1f", state, age)
	}
	// Clock skew must not produce a negative age.
	future := now.Add(time.Hour)
	if state, age := ruleSourceFreshnessState(&future, interval, now); state != "fresh" || age != 0 {
		t.Fatalf("future timestamp = %s/%.1f", state, age)
	}
}

func TestNextRuleSyncDelayAnchorsToLocalTwoAM(t *testing.T) {
	cst := time.FixedZone("CST", 8*3600)
	interval := 24 * time.Hour
	grace := 10 * time.Minute

	// 12:00 -> next 02:00 is 14h away.
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, cst)
	if got := nextRuleSyncDelay(now, interval, cst, 0, grace); got != 14*time.Hour {
		t.Fatalf("12:00 delay = %s, want 14h", got)
	}

	// 02:30 -> next 02:00 is tomorrow, 23h30m away.
	now = time.Date(2026, 12, 4, 2, 30, 0, 0, cst)
	if got := nextRuleSyncDelay(now, interval, cst, 0, grace); got != 23*time.Hour+30*time.Minute {
		t.Fatalf("02:30 delay = %s, want 23h30m", got)
	}

	// 01:55 -> target is in 5m, inside the startup grace, so skip a day.
	now = time.Date(2026, 12, 4, 1, 55, 0, 0, cst)
	if got := nextRuleSyncDelay(now, interval, cst, 0, grace); got != 24*time.Hour+5*time.Minute {
		t.Fatalf("01:55 delay = %s, want 24h5m", got)
	}

	// Sub-day cadence keeps the relative interval.
	now = time.Date(2026, 12, 4, 12, 0, 0, 0, cst)
	if got := nextRuleSyncDelay(now, 6*time.Hour, cst, 0, grace); got != 6*time.Hour {
		t.Fatalf("6h delay = %s", got)
	}
}

func TestNextRuleSyncDelayAddsBoundedJitter(t *testing.T) {
	cst := time.FixedZone("CST", 8*3600)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, cst)
	base := 14 * time.Hour
	jitter := 10 * time.Minute
	got := nextRuleSyncDelay(now, 24*time.Hour, cst, jitter, 10*time.Minute)
	if got < base || got >= base+jitter {
		t.Fatalf("jittered delay = %s, want [%s,%s)", got, base, base+jitter)
	}
}
