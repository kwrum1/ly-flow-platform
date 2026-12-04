package main

import (
	"context"
	"net/http"
	"net/http/httptest"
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

func TestRunRuleCanaryFailsOnDegradedLiveEngine(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"control_health":{"status":"degraded","reason":"cpu_budget_exceeded","restart_count":1}}`))
	}))
	defer server.Close()
	t.Setenv("LYFLOW_RULE_CANARY_SECONDS", "1")
	err := runRuleCanary(context.Background(), &Config{SecurityEngineReloadURL: server.URL + "/reload"})
	if err == nil {
		t.Fatal("degraded live engine passed the canary")
	}
}
