package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestSuricataEVEStateSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eve.state")
	want := suricataEVEIngestState{Path: "/var/log/eve.json", Inode: 42, Offset: 12345}
	if err := saveSuricataEVEState(path, want); err != nil {
		t.Fatalf("saveSuricataEVEState: %v", err)
	}
	got, ok := loadSuricataEVEState(path)
	if !ok {
		t.Fatalf("loadSuricataEVEState: state not found")
	}
	if got != want {
		t.Fatalf("loaded state = %+v, want %+v", got, want)
	}
}

func TestSuricataEVEStateSaveReplacesPreviousState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eve.state")
	first := suricataEVEIngestState{Path: "eve.json", Offset: 1}
	second := suricataEVEIngestState{Path: "eve.json", Offset: 999}
	if err := saveSuricataEVEState(path, first); err != nil {
		t.Fatalf("first save: %v", err)
	}
	if err := saveSuricataEVEState(path, second); err != nil {
		t.Fatalf("second save: %v", err)
	}
	got, ok := loadSuricataEVEState(path)
	if !ok || got != second {
		t.Fatalf("loaded state = %+v (ok=%v), want %+v", got, ok, second)
	}
}

func TestSuricataEVEStateSaveLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "eve.state")
	for i := 0; i < 10; i++ {
		if err := saveSuricataEVEState(path, suricataEVEIngestState{Offset: int64(i)}); err != nil {
			t.Fatalf("saveSuricataEVEState: %v", err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "eve.state" {
		t.Fatalf("directory contents = %v, want only eve.state", entries)
	}
}

func TestSuricataEVEStateConcurrentWritesNeverExposeCorruptJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "eve.state")

	var writers sync.WaitGroup
	var readers sync.WaitGroup
	stop := make(chan struct{})
	corrupt := make(chan string, 64)

	for w := 0; w < 4; w++ {
		writers.Add(1)
		go func(worker int) {
			defer writers.Done()
			for i := 0; i < 50; i++ {
				state := suricataEVEIngestState{Path: "eve.json", Inode: uint64(worker + 1), Offset: int64(i)}
				if err := saveSuricataEVEState(path, state); err != nil {
					t.Errorf("saveSuricataEVEState: %v", err)
					return
				}
			}
		}(w)
	}
	for r := 0; r < 2; r++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				payload, err := os.ReadFile(path)
				if err != nil {
					continue
				}
				var state suricataEVEIngestState
				if err := json.Unmarshal(payload, &state); err != nil {
					select {
					case corrupt <- err.Error():
					default:
					}
				}
			}
		}()
	}
	writers.Wait()
	close(stop)
	readers.Wait()
	close(corrupt)
	for msg := range corrupt {
		t.Fatalf("reader observed corrupt state: %s", msg)
	}
}
