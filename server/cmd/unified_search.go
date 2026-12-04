package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	unifiedSearchDefaultDays = 7
	unifiedSearchMaxLimit    = 500
)

type unifiedSearchRequest struct {
	Module    string `json:"module"`
	Severity  string `json:"severity"`
	Status    string `json:"status"`
	Query     string `json:"query"`
	Limit     int    `json:"limit"`
	Offset    int    `json:"offset"`
	StartTime string `json:"start_time"`
	EndTime   string `json:"end_time"`
	Cursor    string `json:"cursor"`
}

type unifiedSearchFilter struct {
	Module   string
	Severity string
	Status   string
	Query    string
	Start    time.Time
	End      time.Time
	Limit    int
	Offset   int

	CursorTime time.Time
	CursorID   int64
	HasCursor  bool
}

type unifiedSearchPage struct {
	Items      []map[string]interface{}
	Total      int
	Limit      int
	Offset     int
	NextCursor string
	HasMore    bool
}

func buildUnifiedSearchFilter(req unifiedSearchRequest, now time.Time) (unifiedSearchFilter, error) {
	filter := unifiedSearchFilter{
		Module:   strings.ToLower(strings.TrimSpace(req.Module)),
		Severity: strings.ToLower(strings.TrimSpace(req.Severity)),
		Status:   strings.ToLower(strings.TrimSpace(req.Status)),
		Query:    strings.TrimSpace(req.Query),
		Limit:    req.Limit,
		Offset:   req.Offset,
	}
	if filter.Limit <= 0 {
		filter.Limit = 50
	}
	if filter.Limit > unifiedSearchMaxLimit {
		filter.Limit = unifiedSearchMaxLimit
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	filter.End = now.UTC()
	if strings.TrimSpace(req.EndTime) != "" {
		parsed, err := parseUnifiedSearchTime(req.EndTime)
		if err != nil {
			return filter, fmt.Errorf("invalid end_time: %w", err)
		}
		filter.End = parsed
	}
	filter.Start = filter.End.AddDate(0, 0, -unifiedSearchDefaultDays)
	if strings.TrimSpace(req.StartTime) != "" {
		parsed, err := parseUnifiedSearchTime(req.StartTime)
		if err != nil {
			return filter, fmt.Errorf("invalid start_time: %w", err)
		}
		filter.Start = parsed
	}
	if !filter.Start.Before(filter.End) {
		return filter, errors.New("start_time must be before end_time")
	}
	if strings.TrimSpace(req.Cursor) != "" {
		cursorTime, cursorID, err := decodeUnifiedEventCursor(req.Cursor)
		if err != nil {
			return filter, fmt.Errorf("invalid cursor: %w", err)
		}
		filter.CursorTime = cursorTime
		filter.CursorID = cursorID
		filter.HasCursor = true
		// Keyset pagination supersedes offset.
		filter.Offset = 0
	}
	return filter, nil
}

func parseUnifiedSearchTime(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if parsed, err := time.Parse(layout, raw); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, errors.New("must be RFC3339")
}

func encodeUnifiedEventCursor(when time.Time, id int64) string {
	payload := when.UTC().Format(time.RFC3339Nano) + "|" + strconv.FormatInt(id, 10)
	return base64.RawURLEncoding.EncodeToString([]byte(payload))
}

func decodeUnifiedEventCursor(cursor string) (time.Time, int64, error) {
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return time.Time{}, 0, err
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) != 2 {
		return time.Time{}, 0, errors.New("cursor must contain timestamp and id")
	}
	when, err := time.Parse(time.RFC3339Nano, parts[0])
	if err != nil {
		return time.Time{}, 0, err
	}
	id, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || id <= 0 {
		return time.Time{}, 0, errors.New("cursor id must be positive")
	}
	return when.UTC(), id, nil
}

// buildUnifiedSearchSQL keeps the filter and pagination in SQL. The previous
// handler fetched offset+limit+200 rows and filtered them in Go, so any real
// historical match outside that window disappeared.
func buildUnifiedSearchSQL(filter unifiedSearchFilter) (string, string, []interface{}, []interface{}) {
	where := []string{
		"event_type LIKE 'xdr.%'",
		"timestamp >= $1",
		"timestamp < $2",
	}
	args := []interface{}{filter.Start, filter.End}
	next := 3
	if filter.Severity != "" {
		where = append(where, fmt.Sprintf("lower(COALESCE(severity, '')) = lower($%d)", next))
		args = append(args, filter.Severity)
		next++
	}
	if filter.Status != "" {
		where = append(where, fmt.Sprintf("lower(COALESCE(status, 'new')) = lower($%d)", next))
		args = append(args, filter.Status)
		next++
	}
	if filter.Query != "" {
		where = append(where, fmt.Sprintf("(lower(event_type) LIKE '%%' || lower($%d) || '%%' OR lower(COALESCE(source, '')) LIKE '%%' || lower($%d) || '%%')", next, next))
		args = append(args, filter.Query)
		next++
	}
	if filter.HasCursor {
		where = append(where, fmt.Sprintf("(timestamp, id) < ($%d, $%d)", next, next+1))
		args = append(args, filter.CursorTime, filter.CursorID)
		next += 2
	}
	whereSQL := strings.Join(where, " AND ")
	countSQL := "SELECT COUNT(*) FROM events WHERE " + whereSQL
	countArgs := append([]interface{}(nil), args...)
	rowsSQL := "SELECT id, event_uid, event_type, COALESCE(severity, ''), COALESCE(source, ''), " +
		"COALESCE(src_ip::text, ''), COALESCE(dst_ip::text, ''), COALESCE(status, 'new'), timestamp, created_at " +
		"FROM events WHERE " + whereSQL + " ORDER BY timestamp DESC, id DESC LIMIT $" + strconv.Itoa(next)
	rowsArgs := append(args, filter.Limit+1)
	if !filter.HasCursor && filter.Offset > 0 {
		rowsSQL += " OFFSET $" + strconv.Itoa(next+1)
		rowsArgs = append(rowsArgs, filter.Offset)
	}
	return countSQL, rowsSQL, countArgs, rowsArgs
}

func searchUnifiedEvents(ctx context.Context, cfg *Config, filter unifiedSearchFilter) (unifiedSearchPage, error) {
	page := unifiedSearchPage{Limit: filter.Limit, Offset: filter.Offset}
	if filter.Module != "" && filter.Module != "xdr" {
		// The current unified event store only indexes XDR events. Do not make
		// a non-XDR module look like a successful empty historical query.
		return page, nil
	}
	if cfg == nil || cfg.DBPool == nil {
		return page, errors.New("postgres unavailable")
	}
	countSQL, rowsSQL, countArgs, rowsArgs := buildUnifiedSearchSQL(filter)
	if err := cfg.DBPool.QueryRow(ctx, countSQL, countArgs...).Scan(&page.Total); err != nil {
		return page, err
	}
	rows, err := cfg.DBPool.Query(ctx, rowsSQL, rowsArgs...)
	if err != nil {
		return page, err
	}
	defer rows.Close()

	items := make([]map[string]interface{}, 0, filter.Limit)
	var lastTime time.Time
	var lastID int64
	for rows.Next() {
		var id int64
		var eventUID, eventType, severity, source, srcIP, dstIP, status string
		var ts time.Time
		var createdAt time.Time
		if err := rows.Scan(&id, &eventUID, &eventType, &severity, &source, &srcIP, &dstIP, &status, &ts, &createdAt); err != nil {
			return page, err
		}
		when := createdAt
		if when.IsZero() {
			when = ts
		}
		event := map[string]interface{}{
			"id":         id,
			"event_uid":  eventUID,
			"event_type": eventType,
			"severity":   severity,
			"message":    eventType,
			"src_ip":     srcIP,
			"dst_ip":     dstIP,
			"rule_name":  eventType,
			"status":     status,
			"source":     source,
			"timestamp":  ts.Format(time.RFC3339),
			"created_at": when.Format(time.RFC3339),
		}
		unified := mapUnifiedEventFromXDR(event)
		// Keep the event time distinct from the row insertion time; the keyset
		// cursor is ordered by the event timestamp column.
		unified["timestamp"] = ts.Format(time.RFC3339)
		items = append(items, unified)
		lastTime, lastID = ts, id
	}
	if err := rows.Err(); err != nil {
		return page, err
	}
	page.HasMore = len(items) > filter.Limit
	if page.HasMore {
		items = items[:filter.Limit]
	}
	page.Items = items
	if page.HasMore && !lastTime.IsZero() {
		// The cursor is the last returned row, not the extra probe row.
		lastIndex := len(items) - 1
		if lastIndex >= 0 {
			last := items[lastIndex]
			lastID = int64(xdrPickNumber(last, "id", 0))
			lastTime = parseXDRTime(xdrPickString(last, "created_at", "timestamp"))
			page.NextCursor = encodeUnifiedEventCursor(lastTime, lastID)
		}
	} else if len(items) > 0 {
		lastIndex := len(items) - 1
		last := items[lastIndex]
		lastID = int64(xdrPickNumber(last, "id", 0))
		lastTime = parseXDRTime(xdrPickString(last, "created_at", "timestamp"))
		if !lastTime.IsZero() {
			page.NextCursor = encodeUnifiedEventCursor(lastTime, lastID)
		}
	}
	return page, nil
}
