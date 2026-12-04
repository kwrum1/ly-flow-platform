package main

import (
	"strings"
	"testing"
	"time"
)

func TestBuildUnifiedSearchFilterDefaultsToSevenDays(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	filter, err := buildUnifiedSearchFilter(unifiedSearchRequest{}, now)
	if err != nil {
		t.Fatalf("build filter: %v", err)
	}
	if !filter.End.Equal(now) {
		t.Fatalf("end = %s", filter.End)
	}
	if !filter.Start.Equal(now.AddDate(0, 0, -7)) {
		t.Fatalf("start = %s", filter.Start)
	}
	if filter.Limit != 50 {
		t.Fatalf("limit = %d", filter.Limit)
	}
}

func TestBuildUnifiedSearchFilterMapsModules(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		module string
		want   string
	}{
		{module: "", want: ""},
		{module: "xdr", want: ""},
		{module: "dpi", want: "traffic"},
		{module: "traffic", want: "traffic"},
		{module: "runtime", want: "runtime"},
		{module: "rasp", want: "rasp"},
		{module: "log", want: "log_audit"},
	} {
		filter, err := buildUnifiedSearchFilter(unifiedSearchRequest{Module: test.module}, now)
		if err != nil {
			t.Fatalf("module %q: %v", test.module, err)
		}
		if filter.Category != test.want {
			t.Fatalf("module %q category = %q, want %q", test.module, filter.Category, test.want)
		}
	}
	if _, err := buildUnifiedSearchFilter(unifiedSearchRequest{Module: "unknown"}, now); err == nil {
		t.Fatal("unknown module accepted")
	}
}

func TestBuildUnifiedSearchFilterRejectsInvertedWindow(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	_, err := buildUnifiedSearchFilter(unifiedSearchRequest{
		StartTime: now.Format(time.RFC3339),
		EndTime:   now.Add(-time.Hour).Format(time.RFC3339),
	}, now)
	if err == nil {
		t.Fatal("inverted window accepted")
	}
}

func TestUnifiedEventCursorRoundTrip(t *testing.T) {
	when := time.Date(2026, 12, 4, 12, 0, 0, 123456789, time.UTC)
	cursor := encodeUnifiedEventCursor(when, "event-42")
	decodedTime, decodedID, err := decodeUnifiedEventCursor(cursor)
	if err != nil {
		t.Fatalf("decode cursor: %v", err)
	}
	if !decodedTime.Equal(when) || decodedID != "event-42" {
		t.Fatalf("decoded = %s/%s", decodedTime, decodedID)
	}
	if _, _, err := decodeUnifiedEventCursor("not-a-cursor"); err == nil {
		t.Fatal("invalid cursor accepted")
	}
}

func TestBuildUnifiedSearchSQLPushesFiltersAndKeysetDown(t *testing.T) {
	when := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	filter, err := buildUnifiedSearchFilter(unifiedSearchRequest{
		Module: "xdr", Severity: "high", Status: "new", Query: "webshell",
		Limit: 25, Cursor: encodeUnifiedEventCursor(when, "event-99"),
	}, when.Add(time.Hour))
	if err != nil {
		t.Fatalf("build filter: %v", err)
	}
	countSQL, rowsSQL, countArgs, rowsArgs := buildUnifiedSearchSQL(filter)
	for _, fragment := range []string{"FROM threat_events", "observed_at >= $1", "observed_at < $2", "lower(COALESCE(severity", "lower(COALESCE(triage_status", "message ILIKE", "(observed_at, event_uid) <"} {
		if !strings.Contains(rowsSQL, fragment) {
			t.Fatalf("rows SQL missing %q:\n%s", fragment, rowsSQL)
		}
	}
	if !strings.Contains(rowsSQL, "ORDER BY observed_at DESC, event_uid DESC") {
		t.Fatalf("rows SQL has no keyset order:\n%s", rowsSQL)
	}
	if strings.Contains(countSQL, "LIMIT") || strings.Contains(countSQL, "OFFSET") {
		t.Fatalf("count SQL must not contain pagination: %s", countSQL)
	}
	if len(rowsArgs) != len(countArgs)+1 {
		t.Fatalf("rows args=%d count args=%d", len(rowsArgs), len(countArgs))
	}
	if filter.HasCursor != true || filter.Offset != 0 {
		t.Fatalf("cursor/offset = %v/%d", filter.HasCursor, filter.Offset)
	}
}
