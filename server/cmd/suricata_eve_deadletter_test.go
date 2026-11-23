package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestDeadLetterSuricataAlertLineAppendsLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.dead")
	if err := deadLetterSuricataAlertLine(path, `{"event_type":"alert","a":1}`); err != nil {
		t.Fatalf("append 1: %v", err)
	}
	if err := deadLetterSuricataAlertLine(path, `{"event_type":"alert","b":2}`); err != nil {
		t.Fatalf("append 2: %v", err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read dead-letter: %v", err)
	}
	want := "{\"event_type\":\"alert\",\"a\":1}\n{\"event_type\":\"alert\",\"b\":2}\n"
	if string(payload) != want {
		t.Fatalf("dead-letter content = %q, want %q", payload, want)
	}
}

func TestFlushSuricataEVEAlertDeadLetterRetriesUntilSuccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.dead")
	if err := os.WriteFile(path, []byte("line-a\nline-b\nline-c\n"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}

	calls := map[string]int{}
	ingest := func(ctx context.Context, line string) error {
		calls[line]++
		switch line {
		case "line-b":
			return nil
		case "line-c":
			return fmt.Errorf("%w: {bad-json", errSuricataEVELineInvalid)
		case "line-a":
			if calls[line] < 2 {
				return errors.New("db down")
			}
			return nil
		}
		return nil
	}

	retried, dropped, failed, err := flushSuricataEVEAlertDeadLetter(context.Background(), ingest, path)
	if err != nil {
		t.Fatalf("flush 1: %v", err)
	}
	if retried != 1 || dropped != 1 || failed != 1 {
		t.Fatalf("flush 1 = (retried=%d dropped=%d failed=%d), want (1,1,1)", retried, dropped, failed)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read after flush 1: %v", err)
	}
	if string(payload) != "line-a\n" {
		t.Fatalf("dead-letter after flush 1 = %q, want %q", payload, "line-a\n")
	}

	retried, dropped, failed, err = flushSuricataEVEAlertDeadLetter(context.Background(), ingest, path)
	if err != nil {
		t.Fatalf("flush 2: %v", err)
	}
	if retried != 1 || dropped != 0 || failed != 0 {
		t.Fatalf("flush 2 = (retried=%d dropped=%d failed=%d), want (1,0,0)", retried, dropped, failed)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("dead-letter file still exists after full drain: %v", err)
	}
}

func TestFlushSuricataEVEAlertDeadLetterKeepsFailingLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.dead")
	if err := os.WriteFile(path, []byte("line-a\nline-b\n"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	ingest := func(ctx context.Context, line string) error {
		return errors.New("db down")
	}
	retried, dropped, failed, err := flushSuricataEVEAlertDeadLetter(context.Background(), ingest, path)
	if err != nil {
		t.Fatalf("flush: %v", err)
	}
	if retried != 0 || dropped != 0 || failed != 2 {
		t.Fatalf("flush = (retried=%d dropped=%d failed=%d), want (0,0,2)", retried, dropped, failed)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(payload) != "line-a\nline-b\n" {
		t.Fatalf("dead-letter = %q, want original lines preserved", payload)
	}
}

func TestFlushSuricataEVEAlertDeadLetterMissingFileIsNoop(t *testing.T) {
	called := false
	ingest := func(ctx context.Context, line string) error {
		called = true
		return errors.New("should not be called")
	}
	retried, dropped, failed, err := flushSuricataEVEAlertDeadLetter(context.Background(), ingest, filepath.Join(t.TempDir(), "nope.dead"))
	if err != nil || retried != 0 || dropped != 0 || failed != 0 || called {
		t.Fatalf("flush = (%d,%d,%d,%v,called=%v), want (0,0,0,nil,false)", retried, dropped, failed, err, called)
	}
}
