package main

import (
	"testing"

	transport "github.com/lyflow/ly-flow-platform/transportreliability"
)

func xdrTestEvent(id, createdAt string) map[string]interface{} {
	return map[string]interface{}{
		"id":         id,
		"event_type": "xdr.runtime.command",
		"created_at": createdAt,
	}
}

// withXDRPersistMetadata embeds the source-stream reference so the merge layer
// can reconstruct the Postgres event_uid of the same message for deduplication.
func withXDRPersistMetadata(event map[string]interface{}, stream, msgID string) map[string]interface{} {
	event["metadata"] = map[string]interface{}{
		"source_stream":     stream,
		"source_message_id": msgID,
	}
	return event
}

func TestMergeXDREventSources(t *testing.T) {
	tests := []struct {
		name      string
		hot       []map[string]interface{}
		cold      []map[string]interface{}
		limit     int
		offset    int
		wantIDs   []string
		wantTotal int
	}{
		{
			name: "returns db rows when redis tail is non-empty",
			hot: []map[string]interface{}{
				xdrTestEvent("hot-1", "2026-05-13T10:02:00Z"),
			},
			cold: []map[string]interface{}{
				{"id": "db-1", "event_uid": "uid-db-1", "event_type": "xdr.runtime.command", "created_at": "2026-05-13T10:00:00Z"},
				{"id": "db-2", "event_uid": "uid-db-2", "event_type": "xdr.rasp.sql_injection", "created_at": "2026-05-13T09:00:00Z"},
			},
			limit:     50,
			offset:    0,
			wantIDs:   []string{"hot-1", "db-1", "db-2"},
			wantTotal: 3,
		},
		{
			name: "dedups one source message across stores keeping the hot copy",
			hot: []map[string]interface{}{
				withXDRPersistMetadata(map[string]interface{}{
					"id":         "hot-1",
					"event_type": "xdr.runtime.command",
					"severity":   "critical",
					"created_at": "2026-05-13T10:01:00Z",
				}, "alerts:runtime", "1770000000000-0"),
			},
			cold: []map[string]interface{}{
				{"id": 42, "event_uid": transport.DeterministicUID("events", "alerts:runtime", "1770000000000-0"), "event_type": "xdr.runtime.command", "severity": "high", "created_at": "2026-05-13T10:01:00Z"},
				{"id": 43, "event_uid": "uid-db-only", "event_type": "xdr.rasp.sql_injection", "created_at": "2026-05-13T09:00:00Z"},
			},
			limit:     50,
			offset:    0,
			wantIDs:   []string{"hot-1", "43"},
			wantTotal: 2,
		},
		{
			name:   "serves db-only history when hot tail is empty",
			hot:    nil,
			cold:   []map[string]interface{}{{"id": "db-1", "event_uid": "uid-db-1", "event_type": "xdr.runtime.command", "created_at": "2026-05-13T10:00:00Z"}},
			limit:  50,
			offset: 0,
			wantIDs: []string{
				"db-1",
			},
			wantTotal: 1,
		},
		{
			name:      "serves hot tail when db is empty",
			hot:       []map[string]interface{}{xdrTestEvent("hot-1", "2026-05-13T10:02:00Z")},
			cold:      nil,
			limit:     50,
			offset:    0,
			wantIDs:   []string{"hot-1"},
			wantTotal: 1,
		},
		{
			name: "orders merged union newest first",
			hot:  []map[string]interface{}{xdrTestEvent("hot-new", "2026-05-13T10:05:00Z")},
			cold: []map[string]interface{}{
				{"id": "db-old", "event_uid": "uid-old", "event_type": "xdr.runtime.command", "created_at": "2026-05-13T09:00:00Z"},
				{"id": "db-mid", "event_uid": "uid-mid", "event_type": "xdr.runtime.command", "created_at": "2026-05-13T10:00:00Z"},
			},
			limit:     50,
			offset:    0,
			wantIDs:   []string{"hot-new", "db-mid", "db-old"},
			wantTotal: 3,
		},
		{
			name: "applies limit and offset once after the merge",
			hot:  nil,
			cold: []map[string]interface{}{
				{"id": "db-1", "event_uid": "uid-1", "event_type": "xdr.runtime.command", "created_at": "2026-05-13T10:03:00Z"},
				{"id": "db-2", "event_uid": "uid-2", "event_type": "xdr.runtime.command", "created_at": "2026-05-13T10:02:00Z"},
				{"id": "db-3", "event_uid": "uid-3", "event_type": "xdr.runtime.command", "created_at": "2026-05-13T10:01:00Z"},
			},
			limit:     1,
			offset:    1,
			wantIDs:   []string{"db-2"},
			wantTotal: 3,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			events, total := mergeXDREventSources(tt.hot, tt.cold, tt.limit, tt.offset)
			if total != tt.wantTotal {
				t.Fatalf("total = %d, want %d", total, tt.wantTotal)
			}
			if len(events) != len(tt.wantIDs) {
				t.Fatalf("returned %d events, want %d: %#v", len(events), len(tt.wantIDs), events)
			}
			for i, want := range tt.wantIDs {
				if got := xdrPickString(events[i], "id"); got != want {
					t.Fatalf("event[%d].id = %q, want %q (events: %#v)", i, got, want, events)
				}
			}
		})
	}
}

func TestXDREventMergeKeyPrefersPersistIdentity(t *testing.T) {
	event := withXDRPersistMetadata(xdrTestEvent("hot-1", "2026-05-13T10:02:00Z"), "alerts:dpi", "1-0")
	want := transport.DeterministicUID("events", "alerts:dpi", "1-0")
	if got := xdrEventMergeKey(event); got != want {
		t.Fatalf("xdrEventMergeKey() = %q, want %q", got, want)
	}
	withUID := map[string]interface{}{"id": "db-1", "event_uid": "uid-db-1"}
	if got := xdrEventMergeKey(withUID); got != "uid-db-1" {
		t.Fatalf("xdrEventMergeKey() = %q, want %q", got, "uid-db-1")
	}
}
