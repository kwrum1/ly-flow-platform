package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHealthzIsLivenessOnly(t *testing.T) {
	response := httptest.NewRecorder()
	healthzHandler()(response, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("healthz status = %d", response.Code)
	}
	if !strings.Contains(response.Body.String(), `"status":"ok"`) {
		t.Fatalf("healthz body = %s", response.Body.String())
	}
}

func TestReadyzWithoutDependenciesIsNotReady(t *testing.T) {
	response := httptest.NewRecorder()
	readyzHandler(nil)(response, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz status = %d", response.Code)
	}
	if !strings.Contains(response.Body.String(), `"ready":false`) {
		t.Fatalf("readyz body = %s", response.Body.String())
	}
}

func TestMetricsHandlerWorksWithoutConfig(t *testing.T) {
	t.Setenv("LYFLOW_METRICS_TOKEN", "")
	response := httptest.NewRecorder()
	metricsHandler(nil)(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("metrics status = %d", response.Code)
	}
	body := response.Body.String()
	for _, want := range []string{"lyflow_up", "lyflow_process_goroutines", "lyflow_http_requests_total"} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics missing %s:\n%s", want, body)
		}
	}
}

func TestMetricsHandlerRequiresConfiguredToken(t *testing.T) {
	t.Setenv("LYFLOW_METRICS_TOKEN", "secret-token")
	response := httptest.NewRecorder()
	metricsHandler(nil)(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if response.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated metrics status = %d", response.Code)
	}

	response = httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	request.Header.Set("X-Metrics-Token", "secret-token")
	metricsHandler(nil)(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authenticated metrics status = %d", response.Code)
	}
}

func TestMetricsMiddlewareRecordsRouteAndStatus(t *testing.T) {
	handler := metricsMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/traffic/sessions/1234567890abcdef", nil)
	request.Pattern = "/api/v1/traffic/sessions/{id}"
	handler.ServeHTTP(response, request)

	httpMetrics.Lock()
	defer httpMetrics.Unlock()
	found := false
	for key := range httpMetrics.values {
		if key.Method == http.MethodGet && key.Route == "/api/v1/traffic/sessions/{id}" && key.Status == "418" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("metrics middleware did not record route/status")
	}
}

func TestMetricRouteNormalizesOpaqueIDs(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/traffic/sessions/1234567890abcdef", nil)
	if got := metricRoute(request); got != "/api/v1/traffic/sessions/:id" {
		t.Fatalf("route = %q", got)
	}
}
