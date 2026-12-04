package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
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
	Category string
	Severity string
	Status   string
	Query    string
	Start    time.Time
	End      time.Time
	Limit    int
	Offset   int

	CursorTime time.Time
	CursorID   string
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
	if filter.Module != "" && filter.Module != "xdr" {
		filter.Category = normalizeComponentCategory(filter.Module)
		if filter.Category == "" {
			return filter, fmt.Errorf("unsupported module %q", filter.Module)
		}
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

func encodeUnifiedEventCursor(when time.Time, id string) string {
	payload := when.UTC().Format(time.RFC3339Nano) + "|" + id
	return base64.RawURLEncoding.EncodeToString([]byte(payload))
}

func decodeUnifiedEventCursor(cursor string) (time.Time, string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return time.Time{}, "", err
	}
	parts := strings.SplitN(string(raw), "|", 2)
	if len(parts) != 2 || parts[1] == "" {
		return time.Time{}, "", errors.New("cursor must contain timestamp and id")
	}
	when, err := time.Parse(time.RFC3339Nano, parts[0])
	if err != nil {
		return time.Time{}, "", err
	}
	return when.UTC(), parts[1], nil
}

// buildUnifiedSearchSQL keeps filtering and pagination in PostgreSQL. The
// previous handler fetched a fixed window and filtered in Go, so real history
// outside that window disappeared. threat_events is the durable unified store;
// the legacy events table is empty on component-alert-only installations.
func buildUnifiedSearchSQL(filter unifiedSearchFilter) (string, string, []interface{}, []interface{}) {
	where := []string{"observed_at >= $1", "observed_at < $2"}
	args := []interface{}{filter.Start, filter.End}
	next := 3
	if filter.Category != "" {
		where = append(where, fmt.Sprintf("category = $%d", next))
		args = append(args, filter.Category)
		next++
	}
	if filter.Severity != "" {
		where = append(where, fmt.Sprintf("lower(COALESCE(severity, '')) = lower($%d)", next))
		args = append(args, filter.Severity)
		next++
	}
	if filter.Status != "" {
		where = append(where, fmt.Sprintf("lower(COALESCE(triage_status, 'new')) = lower($%d)", next))
		args = append(args, filter.Status)
		next++
	}
	if filter.Query != "" {
		where = append(where, fmt.Sprintf("(message ILIKE '%%' || $%d || '%%' OR event_type ILIKE '%%' || $%d || '%%' OR raw_event::text ILIKE '%%' || $%d || '%%')", next, next, next))
		args = append(args, filter.Query)
		next++
	}
	if filter.HasCursor {
		where = append(where, fmt.Sprintf("(observed_at, event_uid) < ($%d, $%d)", next, next+1))
		args = append(args, filter.CursorTime, filter.CursorID)
		next += 2
	}
	whereSQL := strings.Join(where, " AND ")
	countSQL := "SELECT COUNT(*) FROM threat_events WHERE " + whereSQL
	countArgs := append([]interface{}(nil), args...)
	rowsSQL := "SELECT event_uid, category, COALESCE(source_engine, ''), COALESCE(agent_id, ''), " +
		"COALESCE(src_ip, ''), COALESCE(dst_ip, ''), COALESCE(severity, ''), COALESCE(event_type, ''), " +
		"COALESCE(message, ''), COALESCE(triage_status, 'new'), observed_at, raw_event::text " +
		"FROM threat_events WHERE " + whereSQL + " ORDER BY observed_at DESC, event_uid DESC LIMIT $" + strconv.Itoa(next)
	rowsArgs := append(args, filter.Limit+1)
	if !filter.HasCursor && filter.Offset > 0 {
		rowsSQL += " OFFSET $" + strconv.Itoa(next+1)
		rowsArgs = append(rowsArgs, filter.Offset)
	}
	return countSQL, rowsSQL, countArgs, rowsArgs
}

func searchUnifiedEvents(ctx context.Context, cfg *Config, filter unifiedSearchFilter) (unifiedSearchPage, error) {
	page := unifiedSearchPage{Limit: filter.Limit, Offset: filter.Offset}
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
	for rows.Next() {
		var eventUID, category, sourceEngine, agentID, srcIP, dstIP, severity, eventType, message, triageStatus, raw string
		var observedAt time.Time
		if err := rows.Scan(&eventUID, &category, &sourceEngine, &agentID, &srcIP, &dstIP, &severity, &eventType, &message, &triageStatus, &observedAt, &raw); err != nil {
			return page, err
		}
		threat := map[string]interface{}{}
		if raw != "" {
			_ = json.Unmarshal([]byte(raw), &threat)
		}
		// Overlay the indexed columns so a malformed/old raw_event cannot hide
		// the current row identity, time or triage state.
		threat["id"] = eventUID
		threat["event_uid"] = eventUID
		threat["category"] = category
		threat["source_engine"] = sourceEngine
		threat["agent_id"] = agentID
		threat["src_ip"] = srcIP
		threat["dst_ip"] = dstIP
		threat["severity"] = severity
		threat["event_type"] = eventType
		threat["message"] = message
		threat["triage_status"] = triageStatus
		threat["timestamp"] = observedAt.UTC().Format(time.RFC3339)
		threat["first_seen"] = observedAt.UTC().Format(time.RFC3339)
		threat["last_seen"] = observedAt.UTC().Format(time.RFC3339)
		threat["occurrence_count"] = 1
		item := unifiedEventFromThreat(threat, category)
		item["id"] = eventUID
		item["module"] = category
		item["status"] = triageStatus
		item["timestamp"] = observedAt.UTC().Format(time.RFC3339)
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return page, err
	}
	page.HasMore = len(items) > filter.Limit
	if page.HasMore {
		items = items[:filter.Limit]
	}
	page.Items = items
	if len(items) > 0 {
		last := items[len(items)-1]
		lastID := xdrPickString(last, "id", "event_uid")
		lastTime := parseXDRTime(xdrPickString(last, "timestamp"))
		if lastID != "" && !lastTime.IsZero() {
			page.NextCursor = encodeUnifiedEventCursor(lastTime, lastID)
		}
	}
	return page, nil
}
