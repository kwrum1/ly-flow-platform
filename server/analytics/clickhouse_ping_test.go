package analytics

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTPClickHousePing(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s", r.Method)
		}
		_, _ = w.Write([]byte("1\n"))
	}))
	defer server.Close()

	client, err := NewHTTPClickHouse(HTTPClickHouseConfig{Endpoint: server.URL, Client: server.Client()})
	if err != nil {
		t.Fatalf("NewHTTPClickHouse: %v", err)
	}
	if err := client.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer bad.Close()
	badClient, err := NewHTTPClickHouse(HTTPClickHouseConfig{Endpoint: bad.URL, Client: bad.Client()})
	if err != nil {
		t.Fatalf("NewHTTPClickHouse bad: %v", err)
	}
	if err := badClient.Ping(context.Background()); err == nil {
		t.Fatal("Ping accepted a 503 response")
	}
}
