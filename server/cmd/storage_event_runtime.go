package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lyflow/ly-flow-platform/contracts"
	"github.com/lyflow/ly-flow-platform/server/analytics"
	"github.com/lyflow/ly-flow-platform/server/correlation/lateral"
)

type StorageEventRuntime struct {
	migration       *analytics.StorageMigration
	clickhouse      *analytics.HTTPClickHouse
	lateral         *lateral.Tracker
	projectionRetry *projectionRetryStore
}

func newProductionStorageEventRuntime(ctx context.Context, postgres *pgxpool.Pool) (*StorageEventRuntime, error) {
	rollbackHours, err := strconv.Atoi(getEnv("EVENT_STORAGE_ROLLBACK_HOURS", "24"))
	if err != nil || rollbackHours <= 0 {
		return nil, fmt.Errorf("EVENT_STORAGE_ROLLBACK_HOURS must be a positive integer")
	}
	clickhouse, err := analytics.NewHTTPClickHouse(analytics.HTTPClickHouseConfig{
		Endpoint: getEnv("CLICKHOUSE_ADDR", "http://clickhouse:8123"),
		Database: getEnv("CLICKHOUSE_DB", "lyflow"),
		Username: getEnv("CLICKHOUSE_USER", "lyflow"),
		Password: os.Getenv("CLICKHOUSE_PASSWORD"),
		Timeout:  time.Duration(toInt(getEnv("CLICKHOUSE_TIMEOUT_SECONDS", "10"))) * time.Second,
	})
	if err != nil {
		return nil, err
	}
	migration, err := analytics.NewStorageMigration(analytics.StorageMigrationConfig{
		Postgres: postgres, ClickHouse: clickhouse, Owner: getEnv("EVENT_STORAGE_MIGRATION_OWNER", "ly-server"),
		RollbackWindow: time.Duration(rollbackHours) * time.Hour,
	})
	if err != nil {
		return nil, err
	}
	if err := migration.Migrate(ctx); err != nil {
		return nil, fmt.Errorf("migrate event storage: %w", err)
	}
	if err := clickhouse.EnsureTrafficSessionTable(ctx); err != nil {
		return nil, fmt.Errorf("initialize full-session storage: %w", err)
	}
	projectionRetry := newProjectionRetryStore(postgres)
	if err := projectionRetry.EnsureSchema(ctx); err != nil {
		return nil, err
	}
	return &StorageEventRuntime{
		migration: migration, clickhouse: clickhouse,
		projectionRetry: projectionRetry,
		lateral: lateral.NewTracker(lateral.Config{
			Window:     time.Duration(toInt(getEnv("LATERAL_MOVEMENT_WINDOW_SECONDS", "600"))) * time.Second,
			MinTargets: toInt(getEnv("LATERAL_MOVEMENT_MIN_TARGETS", "3")),
		}),
	}, nil
}

// PingClickHouse probes the same client used by the event storage path so
// readiness reports the actual query endpoint, not a separately configured one.
func (runtime *StorageEventRuntime) PingClickHouse(ctx context.Context) error {
	if runtime == nil || runtime.clickhouse == nil {
		return fmt.Errorf("ClickHouse event storage unavailable")
	}
	return runtime.clickhouse.Ping(ctx)
}

func (runtime *StorageEventRuntime) WriteCanonical(ctx context.Context, event contracts.CanonicalSecurityEvent) error {
	payload, err := contracts.MarshalCanonical(event)
	if err != nil {
		return err
	}
	version := event.Timestamps.IngestedAt.UnixNano()
	if version <= 0 {
		return fmt.Errorf("canonical event %s has invalid ingestion version", event.EventUID)
	}
	record := analytics.EventRecord{
		ID: event.EventUID, Version: uint64(version), Timestamp: event.Timestamps.EventAt,
		SourceModule: string(event.Provenance.Source), EventType: event.EventType, Severity: string(event.Severity),
		AgentID: event.Identity.AgentID, ChainID: event.CorrelationID, EntityID: event.Identity.PrincipalID,
		RawReference: event.Provenance.NativeEventID, Message: event.EventType, PayloadJSON: string(payload),
	}
	return runtime.migration.Write(ctx, record)
}

// WriteEventsV2 persists validated canonical v2 events. The v2 path is a direct
// ClickHouse append; the legacy v1 path keeps its migration/dual-write logic.
func (runtime *StorageEventRuntime) WriteEventsV2(ctx context.Context, events []contracts.EventV2) error {
	if runtime == nil || runtime.clickhouse == nil {
		return fmt.Errorf("ClickHouse v2 event storage unavailable")
	}
	if runtime.lateral != nil {
		findings := runtime.lateral.Observe(events)
		events = append(events, lateralDerivedEventsFromFindings(runtime.lateral.Events(), findings)...)
	}
	if err := runtime.clickhouse.InsertEventsV2(ctx, events); err != nil {
		return err
	}
	runtime.projectEventsV2ForXDR(ctx, events)
	return nil
}

func (runtime *StorageEventRuntime) QueryEventsV2(ctx context.Context, query analytics.EventV2Query) (analytics.EventV2Page, error) {
	if runtime == nil || runtime.clickhouse == nil {
		return analytics.EventV2Page{}, fmt.Errorf("ClickHouse v2 event storage unavailable")
	}
	return runtime.clickhouse.QueryEventsV2(ctx, query)
}

func (runtime *StorageEventRuntime) GetEventV2(ctx context.Context, eventUID string) (analytics.EventV2View, error) {
	if runtime == nil || runtime.clickhouse == nil {
		return analytics.EventV2View{}, fmt.Errorf("ClickHouse v2 event storage unavailable")
	}
	return runtime.clickhouse.GetEventV2(ctx, eventUID)
}

// QueryRetention reports the actually queryable event window, not the TTL.
func (runtime *StorageEventRuntime) QueryRetention(ctx context.Context) (time.Time, time.Time, int64, error) {
	if runtime == nil || runtime.clickhouse == nil {
		return time.Time{}, time.Time{}, 0, fmt.Errorf("ClickHouse v2 event storage unavailable")
	}
	return runtime.clickhouse.QueryRetention(ctx)
}

// projectionRetryStats exposes the durable projection queue depth.
func (runtime *StorageEventRuntime) projectionRetryStats(ctx context.Context) (int, int, error) {
	if runtime == nil || runtime.projectionRetry == nil {
		return 0, 0, nil
	}
	return runtime.projectionRetry.Stats(ctx)
}

func (runtime *StorageEventRuntime) WriteTrafficSession(ctx context.Context, session analytics.TrafficSessionRecord) error {
	if runtime == nil || runtime.clickhouse == nil {
		return fmt.Errorf("ClickHouse full-session storage unavailable")
	}
	return runtime.clickhouse.InsertTrafficSession(ctx, session)
}

func (runtime *StorageEventRuntime) TrafficSessionCount(ctx context.Context) (uint64, error) {
	if runtime == nil || runtime.clickhouse == nil {
		return 0, fmt.Errorf("ClickHouse full-session storage unavailable")
	}
	return runtime.clickhouse.TrafficSessionCount(ctx)
}

// QueryTrafficSessions reads the full-session history from ClickHouse.
//
// P0-3: the read path used to scan Postgres traffic_sessions (15 GB, 4.3M rows,
// 3-day retention). ClickHouse holds the same content at a fraction of the size
// with a proper retention TTL, and the promoted community_id / flow_id / L7
// columns make the filters index-friendly.
func (runtime *StorageEventRuntime) QueryTrafficSessions(ctx context.Context, query analytics.TrafficSessionQuery) (analytics.TrafficSessionPage, error) {
	if runtime == nil || runtime.clickhouse == nil {
		return analytics.TrafficSessionPage{}, fmt.Errorf("ClickHouse full-session storage unavailable")
	}
	return runtime.clickhouse.QueryTrafficSessions(ctx, query)
}

// TrafficSessionTTL reports the deployed retention expression, so an operator
// can verify expiry without reading the DDL.
func (runtime *StorageEventRuntime) TrafficSessionTTL(ctx context.Context) (string, error) {
	if runtime == nil || runtime.clickhouse == nil {
		return "", fmt.Errorf("ClickHouse full-session storage unavailable")
	}
	return runtime.clickhouse.TrafficSessionTTLStatus(ctx)
}

func (runtime *StorageEventRuntime) WriteComponentAlert(ctx context.Context, alert contracts.ComponentAlert, ingestedAt time.Time) (MigrationWriteReceipt, error) {
	event, _, err := canonicalComponentAlertPayload(alert, ingestedAt)
	if err != nil {
		return MigrationWriteReceipt{}, err
	}
	if err := runtime.WriteCanonical(ctx, event); err != nil {
		return MigrationWriteReceipt{}, err
	}
	return MigrationWriteReceipt{EventUID: event.EventUID, CanonicalMessageID: event.EventUID}, nil
}

func (runtime *StorageEventRuntime) Read(ctx context.Context, limit int64) ([]contracts.CanonicalSecurityEvent, analytics.ReadAuthority, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	result, err := runtime.migration.Search(ctx, int(limit))
	if err != nil {
		return nil, "", err
	}
	events := make([]contracts.CanonicalSecurityEvent, 0, len(result.Events))
	for _, record := range result.Events {
		normalizedEvent, err := normalizeStoredCanonicalPayload(record.ID, record.PayloadJSON)
		if err != nil {
			return nil, "", err
		}
		var stored contracts.CanonicalSecurityEvent
		if err := json.Unmarshal(normalizedEvent, &stored); err != nil {
			return nil, "", fmt.Errorf("decode normalized event identity %s: %w", record.ID, err)
		}
		event, _, err := contracts.ParseCanonical(normalizedEvent, contracts.PrincipalIdentity(stored.Identity.PrincipalID))
		if err != nil {
			return nil, "", fmt.Errorf("parse stored canonical event %s: %w", record.ID, err)
		}
		events = append(events, event)
	}
	return events, result.Authority, nil
}

func (runtime *StorageEventRuntime) ReadCanonicalPayloads(ctx context.Context, limit int64) ([][]byte, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	result, err := runtime.migration.Search(ctx, int(limit))
	if err != nil {
		return nil, err
	}
	payloads := make([][]byte, 0, len(result.Events))
	for _, record := range result.Events {
		normalized, err := normalizeStoredCanonicalPayload(record.ID, record.PayloadJSON)
		if err != nil {
			return nil, err
		}
		payloads = append(payloads, normalized)
	}
	return payloads, nil
}

func normalizeStoredCanonicalPayload(recordID, payloadJSON string) ([]byte, error) {
	var stored contracts.CanonicalSecurityEvent
	if err := json.Unmarshal([]byte(payloadJSON), &stored); err != nil {
		return nil, fmt.Errorf("decode stored event identity %s: %w", recordID, err)
	}
	normalizedPayload, redactedFields, err := contracts.RedactJSON(stored.Payload)
	if err != nil {
		return nil, fmt.Errorf("normalize stored event payload %s: %w", recordID, err)
	}
	stored.Payload = normalizedPayload
	stored.Governance.RedactedFields = redactedFields
	normalizedEvent, err := json.Marshal(stored)
	if err != nil {
		return nil, fmt.Errorf("normalize stored canonical event %s: %w", recordID, err)
	}
	if _, _, err := contracts.ParseCanonical(normalizedEvent, contracts.PrincipalIdentity(stored.Identity.PrincipalID)); err != nil {
		return nil, fmt.Errorf("validate normalized canonical event %s: %w", recordID, err)
	}
	return normalizedEvent, nil
}

func (runtime *StorageEventRuntime) Delete(ctx context.Context, eventUID string) error {
	return runtime.migration.Delete(ctx, eventUID)
}
