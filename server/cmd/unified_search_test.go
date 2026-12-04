package main

import (
	"context"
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
	cursor := encodeUnifiedEventCursor(when, 42)
	decodedTime, decodedID, err := decodeUnifiedEventCursor(cursor)
	if err != nil {
		t.Fatalf("decode cursor: %v", err)
	}
	if !decodedTime.Equal(when) || decodedID != 42 {
		t.Fatalf("decoded = %s/%d", decodedTime, decodedID)
	}
	if _, _, err := decodeUnifiedEventCursor("not-a-cursor"); err == nil {
		t.Fatal("invalid cursor accepted")
	}
}

func TestBuildUnifiedSearchSQLPushesFiltersAndKeysetDown(t *testing.T) {
	when := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	filter, err := buildUnifiedSearchFilter(unifiedSearchRequest{
		Module: "xdr", Severity: "high", Status: "new", Query: "webshell",
		Limit: 25, Cursor: encodeUnifiedEventCursor(when, 99),
	}, when.Add(time.Hour))
	if err != nil {
		t.Fatalf("build filter: %v", err)
	}
	countSQL, rowsSQL, countArgs, rowsArgs := buildUnifiedSearchSQL(filter)
	for _, fragment := range []string{"event_type LIKE 'xdr.%'", "timestamp >= $1", "timestamp < $2", "lower(COALESCE(severity", "lower(COALESCE(status", "lower(event_type) LIKE", "src_ip::text", "dst_ip::text", "(timestamp, id) <"} {
		if !strings.Contains(rowsSQL, fragment) {
			t.Fatalf("rows SQL missing %q:\n%s", fragment, rowsSQL)
		}
	}
	if !strings.Contains(rowsSQL, "ORDER BY timestamp DESC, id DESC") {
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

func TestSearchUnifiedEventsRejectsNonXDRModuleWithoutQuerying(t *testing.T) {
	page, err := searchUnifiedEvents(context.Background(), nil, unifiedSearchFilter{Module: "rasp", Limit: 10})
	if err != nil {
		t.Fatalf("non-XDR module should be a clean empty page: %v", err)
	}
	if len(page.Items) != 0 || page.Total != 0 {
		t.Fatalf("page = %#v", page)
	}
}
