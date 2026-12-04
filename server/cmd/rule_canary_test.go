package main

import (
	"context"
	"testing"
	"time"
)

func TestCanaryHealthFailed(t *testing.T) {
	if canaryHealthFailed(nil) {
		t.Fatal("missing health must not fail the canary")
	}
	if canaryHealthFailed(map[string]interface{}{"fresh": true, "status": "healthy"}) {
		t.Fatal("healthy engine failed the canary")
	}
	if !canaryHealthFailed(map[string]interface{}{"fresh": true, "status": "degraded", "reason": "cpu_budget_exceeded"}) {
		t.Fatal("fresh degraded engine passed the canary")
	}
	if canaryHealthFailed(map[string]interface{}{"fresh": false, "status": "degraded"}) {
		t.Fatal("stale snapshot must not fail the canary")
	}
}

func TestRunRuleCanaryDisabled(t *testing.T) {
	t.Setenv("LYFLOW_RULE_CANARY_SECONDS", "0")
	started := time.Now()
	if err := runRuleCanary(context.Background(), nil); err != nil {
		t.Fatalf("disabled canary returned error: %v", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("disabled canary slept for %s", elapsed)
	}
}
