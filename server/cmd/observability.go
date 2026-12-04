package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

var processStartedAt = time.Now()
var httpInFlight atomic.Int64

type httpMetricKey struct {
	Method string
	Route  string
	Status string
}

type httpMetricValue struct {
	Count       uint64
	DurationSum float64
}

type httpMetricRegistry struct {
	sync.Mutex
	values map[httpMetricKey]*httpMetricValue
}

var httpMetrics = httpMetricRegistry{values: map[httpMetricKey]*httpMetricValue{}}

type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *statusWriter) WriteHeader(code int) {
	if w.wrote {
		return
	}
	w.status = code
	w.wrote = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(body []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func (w *statusWriter) Status() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}

// Unwrap keeps http.NewResponseController (and libraries that use it) working
// through the instrumentation wrapper.
func (w *statusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *statusWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("response writer does not support hijacking")
	}
	return hijacker.Hijack()
}

func metricsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if next == nil {
			next = http.DefaultServeMux
		}
		started := time.Now()
		httpInFlight.Add(1)
		defer httpInFlight.Add(-1)
		writer := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(writer, r)
		httpMetrics.record(r.Method, metricRoute(r), writer.Status(), time.Since(started))
	})
}

func (registry *httpMetricRegistry) record(method, route string, status int, elapsed time.Duration) {
	key := httpMetricKey{Method: method, Route: route, Status: strconv.Itoa(status)}
	registry.Lock()
	defer registry.Unlock()
	value := registry.values[key]
	if value == nil {
		value = &httpMetricValue{}
		registry.values[key] = value
	}
	value.Count++
	value.DurationSum += elapsed.Seconds()
}

func metricRoute(r *http.Request) string {
	if r.Pattern != "" {
		return r.Pattern
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	for index, part := range parts {
		if looksLikeOpaqueID(part) {
			parts[index] = ":id"
		}
	}
	route := "/" + strings.Join(parts, "/")
	if route == "/" {
		return "/"
	}
	return route
}

func looksLikeOpaqueID(segment string) bool {
	if len(segment) < 8 {
		return false
	}
	digits, hex := true, true
	for _, r := range segment {
		if r < '0' || r > '9' {
			digits = false
		}
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') || r == '-') {
			hex = false
		}
	}
	return digits || (hex && (strings.Count(segment, "-") >= 2 || len(segment) >= 16))
}

func promLabel(value string) string {
	value = strings.ReplaceAll(value, "\\", "\\\\")
	value = strings.ReplaceAll(value, "\"", "\\\"")
	value = strings.ReplaceAll(value, "\n", "\\n")
	return value
}

func appendMetricHeader(builder *strings.Builder, name, help, typ string) {
	fmt.Fprintf(builder, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
}

func healthzHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status":    "ok",
			"service":   "ly-server",
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
	}
}

func collectDependencyHealth(ctx context.Context, cfg *Config) map[string]componentStatus {
	checks := map[string]componentStatus{}
	if cfg == nil {
		return checks
	}
	checks["postgres"] = checkPostgres(ctx, cfg)
	checks["redis"] = checkRedis(ctx, cfg)
	checks["clickhouse"] = checkClickHouse(ctx, cfg)
	return checks
}

type queueHealth struct {
	Stream     string
	Group      string
	Length     int64
	Pending    int64
	LagEntries int64
	LagSeconds float64
	Critical   bool
}

// readinessStreams are the streams that carry live detection input. Append-only
// XDR history streams (events:xdr, alerts:xdr) have their own retention and are
// reported for visibility but must not make the API unready.
var readinessStreams = map[string]bool{
	"telemetry:traffic": true, "telemetry:runtime": true, "telemetry:rasp": true, "telemetry:log_audit": true,
	"alerts:dpi": true, "alerts:runtime": true, "alerts:rasp": true, "alerts:log_audit": true,
	"component_alerts:v2": true,
}

func collectQueueHealth(ctx context.Context, cfg *Config) ([]queueHealth, error) {
	if cfg == nil || cfg.Redis == nil {
		return nil, errors.New("redis client unavailable")
	}
	streams := []string{
		"flows:raw", "telemetry:traffic", "telemetry:runtime", "telemetry:rasp", "telemetry:log_audit",
		"alerts:dpi", "alerts:runtime", "alerts:rasp", "alerts:log_audit",
		"component_alerts:v2", "events:xdr", "alerts:xdr",
	}
	groups := []string{"server-workers", "security-engine-workers"}
	latestMillis := func(stream string) int64 {
		entries, err := cfg.Redis.XRevRangeN(ctx, stream, "+", "-", 1).Result()
		if err != nil || len(entries) == 0 {
			return 0
		}
		return streamIDMillis(entries[0].ID)
	}
	oldestMillis := func(stream string) int64 {
		entries, err := cfg.Redis.XRangeN(ctx, stream, "-", "+", 1).Result()
		if err != nil || len(entries) == 0 {
			return 0
		}
		return streamIDMillis(entries[0].ID)
	}

	result := make([]queueHealth, 0, len(streams)*len(groups))
	for _, stream := range streams {
		length, err := cfg.Redis.XLen(ctx, stream).Result()
		if err != nil && !errors.Is(err, redis.Nil) {
			continue
		}
		groupsInfo, err := cfg.Redis.XInfoGroups(ctx, stream).Result()
		if err != nil {
			// A stream may not exist yet or may have no consumer group. That is
			// not a readiness failure; the stream simply has no lag to report.
			continue
		}
		latest := latestMillis(stream)
		oldest := oldestMillis(stream)
		for _, wanted := range groups {
			for _, info := range groupsInfo {
				if info.Name != wanted {
					continue
				}
				lagSeconds := 0.0
				if info.Lag > 0 && latest > 0 {
					delivered := streamIDMillis(info.LastDeliveredID)
					if delivered == 0 {
						delivered = oldest
					}
					if latest > delivered {
						lagSeconds = float64(latest-delivered) / 1000.0
					}
				}
				result = append(result, queueHealth{
					Stream: stream, Group: wanted, Length: length,
					Pending: info.Pending, LagEntries: info.Lag, LagSeconds: lagSeconds,
					Critical: readinessStreams[stream],
				})
			}
		}
	}
	return result, nil
}

func streamIDMillis(id string) int64 {
	part, _, _ := strings.Cut(id, "-")
	value, err := strconv.ParseInt(part, 10, 64)
	if err != nil {
		return 0
	}
	return value
}

func readSecurityEngineHealth(ctx context.Context, cfg *Config) (map[string]interface{}, error) {
	// Prefer the engine's own /health endpoint: it is live, includes the
	// restart count/reason, and does not depend on a health event being
	// published after the last restart.
	if cfg != nil && strings.TrimSpace(cfg.SecurityEngineReloadURL) != "" {
		if healthURL, err := ruleHealthURL(cfg.SecurityEngineReloadURL); err == nil {
			request, requestErr := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
			if requestErr == nil {
				client := &http.Client{Timeout: 2 * time.Second}
				response, doErr := client.Do(request)
				if doErr == nil {
					defer response.Body.Close()
					var payload map[string]interface{}
					if decodeErr := json.NewDecoder(response.Body).Decode(&payload); decodeErr == nil {
						if control, ok := payload["control_health"].(map[string]interface{}); ok {
							control["source"] = "direct"
							control["fresh"] = true
							return control, nil
						}
						payload["source"] = "direct"
						payload["fresh"] = true
						return payload, nil
					}
				}
			}
		}
	}
	if cfg == nil || cfg.Redis == nil {
		return nil, errors.New("redis client unavailable")
	}
	entries, err := cfg.Redis.XRevRangeN(ctx, "control:health", "+", "-", 1).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, nil
		}
		return nil, err
	}
	if len(entries) == 0 {
		return nil, nil
	}
	raw, ok := entries[0].Values["data"].(string)
	if !ok || raw == "" {
		return nil, errors.New("control:health entry has no data")
	}
	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return nil, err
	}
	payload["source"] = "control_stream"
	payload["fresh"] = false
	if watchdog, ok := payload["watchdog_at"].(string); ok {
		if parsed, err := time.Parse(time.RFC3339Nano, watchdog); err == nil && time.Since(parsed) <= 5*time.Minute {
			payload["fresh"] = true
		}
	}
	return payload, nil
}

func readyzHandler(cfg *Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		checks := collectDependencyHealth(ctx, cfg)
		queues, queueErr := collectQueueHealth(ctx, cfg)
		securityEngine, _ := readSecurityEngineHealth(ctx, cfg)

		ready := true
		for _, check := range checks {
			if check.Status != "ok" {
				ready = false
			}
		}
		if queueErr != nil {
			ready = false
		}
		for _, queue := range queues {
			if queue.Critical && (queue.LagSeconds > 300 || queue.Pending > 10000) {
				ready = false
			}
		}
		if fresh, _ := securityEngine["fresh"].(bool); fresh && stringValue(securityEngine["status"]) == "degraded" {
			ready = false
		}
		status := http.StatusOK
		state := "ready"
		if !ready {
			status = http.StatusServiceUnavailable
			state = "not_ready"
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"ready":           ready,
			"status":          state,
			"timestamp":       time.Now().UTC().Format(time.RFC3339),
			"dependencies":    checks,
			"queues":          queues,
			"security_engine": securityEngine,
		})
	}
}

func metricsAuthorized(r *http.Request) bool {
	token := strings.TrimSpace(os.Getenv("LYFLOW_METRICS_TOKEN"))
	if token == "" {
		return true
	}
	provided := strings.TrimSpace(r.Header.Get("X-Metrics-Token"))
	if provided == "" {
		provided = strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(token)) == 1
}

func metricsHandler(cfg *Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !metricsAuthorized(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()

		var builder strings.Builder
		appendMetricHeader(&builder, "lyflow_up", "LyFlow server process is up.", "gauge")
		fmt.Fprintf(&builder, "lyflow_up{service=\"ly-server\"} 1\n")
		appendMetricHeader(&builder, "lyflow_process_start_time_seconds", "Unix timestamp when the server process started.", "gauge")
		fmt.Fprintf(&builder, "lyflow_process_start_time_seconds %.0f\n", float64(processStartedAt.Unix()))
		appendMetricHeader(&builder, "lyflow_process_goroutines", "Current goroutine count.", "gauge")
		fmt.Fprintf(&builder, "lyflow_process_goroutines %d\n", runtime.NumGoroutine())
		appendMetricHeader(&builder, "lyflow_http_in_flight_requests", "Current in-flight HTTP requests.", "gauge")
		fmt.Fprintf(&builder, "lyflow_http_in_flight_requests %d\n", httpInFlight.Load())

		appendHTTPMetrics(&builder)

		checks := collectDependencyHealth(ctx, cfg)
		appendMetricHeader(&builder, "lyflow_dependency_up", "Dependency readiness (1=reachable, 0=error).", "gauge")
		names := make([]string, 0, len(checks))
		for name := range checks {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			value := 0
			if checks[name].Status == "ok" {
				value = 1
			}
			fmt.Fprintf(&builder, "lyflow_dependency_up{dependency=\"%s\"} %d\n", promLabel(name), value)
		}

		if consumerState != nil && consumerState.reliable != nil {
			if accounting, err := consumerState.reliable.AccountingContext(ctx); err == nil {
				appendMetricHeader(&builder, "lyflow_transport_received_total", "Transport messages received.", "counter")
				fmt.Fprintf(&builder, "lyflow_transport_received_total %d\n", accounting.Received)
				appendMetricHeader(&builder, "lyflow_transport_materialized_total", "Transport messages materialized.", "counter")
				fmt.Fprintf(&builder, "lyflow_transport_materialized_total %d\n", accounting.Materialized)
				appendMetricHeader(&builder, "lyflow_transport_spooled_total", "Transport messages spooled.", "counter")
				fmt.Fprintf(&builder, "lyflow_transport_spooled_total %d\n", accounting.Spooled)
				appendMetricHeader(&builder, "lyflow_transport_deadlettered_total", "Transport messages dead-lettered.", "counter")
				fmt.Fprintf(&builder, "lyflow_transport_deadlettered_total %d\n", accounting.Deadlettered)
				appendMetricHeader(&builder, "lyflow_transport_pending", "Transport messages pending.", "gauge")
				fmt.Fprintf(&builder, "lyflow_transport_pending %d\n", accounting.Pending)
				appendMetricHeader(&builder, "lyflow_transport_losses_total", "Transport message losses.", "counter")
				fmt.Fprintf(&builder, "lyflow_transport_losses_total %d\n", accounting.Losses)
			}
		}

		queues, queueErr := collectQueueHealth(ctx, cfg)
		if queueErr == nil {
			appendMetricHeader(&builder, "lyflow_redis_stream_length", "Redis stream length.", "gauge")
			appendMetricHeader(&builder, "lyflow_redis_stream_group_pending", "Pending entries for a Redis stream consumer group.", "gauge")
			appendMetricHeader(&builder, "lyflow_redis_stream_group_lag_entries", "Redis-reported lag entries for a stream consumer group.", "gauge")
			appendMetricHeader(&builder, "lyflow_redis_stream_group_lag_seconds", "Approximate wall-clock lag for a stream consumer group.", "gauge")
			for _, queue := range queues {
				fmt.Fprintf(&builder, "lyflow_redis_stream_length{stream=\"%s\"} %d\n", promLabel(queue.Stream), queue.Length)
				fmt.Fprintf(&builder, "lyflow_redis_stream_group_pending{stream=\"%s\",group=\"%s\"} %d\n", promLabel(queue.Stream), promLabel(queue.Group), queue.Pending)
				fmt.Fprintf(&builder, "lyflow_redis_stream_group_lag_entries{stream=\"%s\",group=\"%s\"} %d\n", promLabel(queue.Stream), promLabel(queue.Group), queue.LagEntries)
				fmt.Fprintf(&builder, "lyflow_redis_stream_group_lag_seconds{stream=\"%s\",group=\"%s\"} %.3f\n", promLabel(queue.Stream), promLabel(queue.Group), queue.LagSeconds)
			}
		}

		if securityEngine, err := readSecurityEngineHealth(ctx, cfg); err == nil && securityEngine != nil {
			status := stringValue(securityEngine["status"])
			reason := stringValue(securityEngine["reason"])
			restarts := numberValue(securityEngine["restart_count"])
			budget := 0.0
			if limits, ok := securityEngine["limits"].(map[string]interface{}); ok {
				budget = numberValue(limits["cpu_budget_ms"])
			}
			fresh := 0
			if value, ok := securityEngine["fresh"].(bool); ok && value {
				fresh = 1
			}
			appendMetricHeader(&builder, "lyflow_security_engine_info", "Last security-engine control health snapshot.", "gauge")
			fmt.Fprintf(&builder, "lyflow_security_engine_info{status=\"%s\",reason=\"%s\"} 1\n", promLabel(status), promLabel(reason))
			appendMetricHeader(&builder, "lyflow_security_engine_fresh", "Whether the security-engine health snapshot is live/recent.", "gauge")
			fmt.Fprintf(&builder, "lyflow_security_engine_fresh %d\n", fresh)
			appendMetricHeader(&builder, "lyflow_security_engine_restart_count", "Security-engine reported restart count.", "gauge")
			fmt.Fprintf(&builder, "lyflow_security_engine_restart_count %.0f\n", restarts)
			appendMetricHeader(&builder, "lyflow_security_engine_cpu_budget_ms", "Security-engine configured CPU budget.", "gauge")
			fmt.Fprintf(&builder, "lyflow_security_engine_cpu_budget_ms %.0f\n", budget)
		}

		if cfg != nil {
			capture := captureDebugPayload()
			appendMetricHeader(&builder, "lyflow_capture_agents_total", "Capture health verdicts by state.", "gauge")
			for state, count := range capture.Counts {
				fmt.Fprintf(&builder, "lyflow_capture_agents_total{state=\"%s\"} %d\n", promLabel(state), count)
			}
			freshness := rulePlatformFreshness(ctx, cfg)
			if sources, ok := freshness.Details["sources"].([]map[string]interface{}); ok {
				appendMetricHeader(&builder, "lyflow_rule_source_age_seconds", "Age of the last successful upstream sync per source.", "gauge")
				appendMetricHeader(&builder, "lyflow_rule_source_fresh", "Whether the rule source is within its freshness budget.", "gauge")
				for _, source := range sources {
					sourceID := stringValue(source["source_id"])
					ageHours := numberValue(source["age_hours"])
					fresh := 0
					if stringValue(source["status"]) == "fresh" {
						fresh = 1
					}
					fmt.Fprintf(&builder, "lyflow_rule_source_age_seconds{source_id=\"%s\"} %.2f\n", promLabel(sourceID), ageHours*3600)
					fmt.Fprintf(&builder, "lyflow_rule_source_fresh{source_id=\"%s\"} %d\n", promLabel(sourceID), fresh)
				}
			}
		}

		_, _ = w.Write([]byte(builder.String()))
	}
}

func appendHTTPMetrics(builder *strings.Builder) {
	appendMetricHeader(builder, "lyflow_http_requests_total", "HTTP requests by method, route and status.", "counter")
	appendMetricHeader(builder, "lyflow_http_request_duration_seconds_sum", "Sum of HTTP request durations.", "counter")
	appendMetricHeader(builder, "lyflow_http_request_duration_seconds_count", "Count of HTTP request durations.", "counter")

	httpMetrics.Lock()
	keys := make([]httpMetricKey, 0, len(httpMetrics.values))
	for key := range httpMetrics.values {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Route != keys[j].Route {
			return keys[i].Route < keys[j].Route
		}
		if keys[i].Method != keys[j].Method {
			return keys[i].Method < keys[j].Method
		}
		return keys[i].Status < keys[j].Status
	})
	for _, key := range keys {
		value := httpMetrics.values[key]
		labels := fmt.Sprintf("method=\"%s\",route=\"%s\",status=\"%s\"", promLabel(key.Method), promLabel(key.Route), promLabel(key.Status))
		fmt.Fprintf(builder, "lyflow_http_requests_total{%s} %d\n", labels, value.Count)
		fmt.Fprintf(builder, "lyflow_http_request_duration_seconds_sum{%s} %.6f\n", labels, value.DurationSum)
		fmt.Fprintf(builder, "lyflow_http_request_duration_seconds_count{%s} %d\n", labels, value.Count)
	}
	httpMetrics.Unlock()
}

func stringValue(value interface{}) string {
	if value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return text
	}
	return fmt.Sprint(value)
}

func numberValue(value interface{}) float64 {
	switch typed := value.(type) {
	case float64:
		return typed
	case int64:
		return float64(typed)
	case int:
		return float64(typed)
	case json.Number:
		parsed, _ := typed.Float64()
		return parsed
	case string:
		parsed, _ := strconv.ParseFloat(typed, 64)
		return parsed
	}
	return 0
}
