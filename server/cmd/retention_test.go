package main

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func TestPostgresRetentionStatementsUseCurrentXDRSchema(t *testing.T) {
	statements := postgresRetentionStatements()
	want := "DELETE FROM xdr_events_v2 WHERE observed_at < $1"
	if !slices.Contains(statements, want) {
		t.Fatalf("retention statements missing %q: %v", want, statements)
	}
	legacy := "DELETE FROM xdr_events WHERE created_at < $1"
	if slices.Contains(statements, legacy) {
		t.Fatalf("retention statements still include removed legacy table: %q", legacy)
	}
}

func TestTrafficSessionRetentionDays(t *testing.T) {
	t.Setenv("TRAFFIC_SESSION_RETENTION_DAYS", "3")
	if got := trafficSessionRetentionDays(); got != 3 {
		t.Fatalf("trafficSessionRetentionDays()=%d want 3", got)
	}
	t.Setenv("TRAFFIC_SESSION_RETENTION_DAYS", "0")
	if got := trafficSessionRetentionDays(); got != 7 {
		t.Fatalf("default trafficSessionRetentionDays()=%d want 7", got)
	}
}

type retentionBatchRecord struct {
	deadlineSet  bool
	deadlineLate bool
	cutoff       time.Time
}

func retentionBatchRunFixture(batchSize, maxBatches int, batchTimeout time.Duration) retentionBatchRun {
	return retentionBatchRun{
		target:       retentionTarget{table: "events", timeColumn: "timestamp"},
		cutoff:       time.Unix(1700000000, 0).UTC(),
		batchSize:    batchSize,
		maxBatches:   maxBatches,
		batchTimeout: batchTimeout,
	}
}

func scriptedRetentionDelete(t *testing.T, rows []int64, errAt int, run retentionBatchRun, records *[]retentionBatchRecord) retentionDeleteFunc {
	idx := 0
	started := time.Now()
	return func(ctx context.Context, sql string, args ...any) (int64, error) {
		deadline, ok := ctx.Deadline()
		*records = append(*records, retentionBatchRecord{
			deadlineSet:  ok,
			deadlineLate: ok && deadline.After(started.Add(run.batchTimeout+time.Second)),
			cutoff:       args[0].(time.Time),
		})
		if errAt >= 0 && idx == errAt {
			return 0, errors.New("synthetic batch failure")
		}
		n := rows[min(idx, len(rows)-1)]
		idx++
		return n, nil
	}
}

func TestDeleteBeforeInBatchesStopsWhenDrained(t *testing.T) {
	run := retentionBatchRunFixture(5000, 40, 2*time.Second)
	var records []retentionBatchRecord
	deleted, err := deleteBeforeInBatches(context.Background(), scriptedRetentionDelete(t, []int64{5000, 5000, 3000}, -1, run, &records), run)
	if err != nil {
		t.Fatalf("deleteBeforeInBatches: %v", err)
	}
	if deleted != 13000 {
		t.Fatalf("deleted = %d, want 13000", deleted)
	}
	if len(records) != 3 {
		t.Fatalf("batches = %d, want 3", len(records))
	}
}

func TestDeleteBeforeInBatchesCapsWorkAtMaxBatches(t *testing.T) {
	run := retentionBatchRunFixture(5000, 40, 2*time.Second)
	var records []retentionBatchRecord
	deleted, err := deleteBeforeInBatches(context.Background(), scriptedRetentionDelete(t, []int64{5000}, -1, run, &records), run)
	if err != nil {
		t.Fatalf("deleteBeforeInBatches: %v", err)
	}
	if deleted != 200000 {
		t.Fatalf("deleted = %d, want 200000", deleted)
	}
	if len(records) != 40 {
		t.Fatalf("batches = %d, want 40 (maxBatches)", len(records))
	}
}

func TestDeleteBeforeInBatchesPropagatesBatchError(t *testing.T) {
	run := retentionBatchRunFixture(5000, 40, 2*time.Second)
	var records []retentionBatchRecord
	deleted, err := deleteBeforeInBatches(context.Background(), scriptedRetentionDelete(t, []int64{5000, 5000, 5000}, 2, run, &records), run)
	if err == nil {
		t.Fatalf("deleteBeforeInBatches: expected error, got nil")
	}
	if deleted != 10000 {
		t.Fatalf("deleted = %d, want 10000 before the failing batch", deleted)
	}
	if len(records) != 3 {
		t.Fatalf("batches = %d, want 3 (stop after the error)", len(records))
	}
}

func TestDeleteBeforeInBatchesGivesEachBatchOwnTimeoutAndCutoff(t *testing.T) {
	run := retentionBatchRunFixture(5000, 40, 2*time.Second)
	var records []retentionBatchRecord
	if _, err := deleteBeforeInBatches(context.Background(), scriptedRetentionDelete(t, []int64{5000, 3000}, -1, run, &records), run); err != nil {
		t.Fatalf("deleteBeforeInBatches: %v", err)
	}
	for i, record := range records {
		if !record.deadlineSet {
			t.Fatalf("batch %d ran without a deadline", i)
		}
		if record.deadlineLate {
			t.Fatalf("batch %d deadline exceeds batchTimeout", i)
		}
		if !record.cutoff.Equal(run.cutoff) {
			t.Fatalf("batch %d cutoff = %v, want %v", i, record.cutoff, run.cutoff)
		}
	}
}
