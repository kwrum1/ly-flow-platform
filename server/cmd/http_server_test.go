package main

import (
	"testing"
	"time"
)

func TestNewHTTPServerSetsSlowHeaderAndIdleTimeouts(t *testing.T) {
	srv := newHTTPServer(8080, nil, nil)
	if srv.Addr != ":8080" {
		t.Fatalf("Addr = %q, want %q", srv.Addr, ":8080")
	}
	if srv.ReadHeaderTimeout != 10*time.Second {
		t.Fatalf("ReadHeaderTimeout = %v, want 10s", srv.ReadHeaderTimeout)
	}
	if srv.IdleTimeout != 120*time.Second {
		t.Fatalf("IdleTimeout = %v, want 120s", srv.IdleTimeout)
	}
	if srv.ReadTimeout != 30*time.Second || srv.WriteTimeout != 30*time.Second {
		t.Fatalf("ReadTimeout/WriteTimeout = %v/%v, want 30s/30s", srv.ReadTimeout, srv.WriteTimeout)
	}
}
