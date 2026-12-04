package auth

import "testing"

func TestDefaultAdminPasswordFailsClosed(t *testing.T) {
	t.Setenv("DEFAULT_ADMIN_PASSWORD", "")
	if _, err := defaultAdminPassword(); err == nil {
		t.Fatal("empty DEFAULT_ADMIN_PASSWORD must not fall back to a default")
	}
	t.Setenv("DEFAULT_ADMIN_PASSWORD", "  ")
	if _, err := defaultAdminPassword(); err == nil {
		t.Fatal("whitespace DEFAULT_ADMIN_PASSWORD must not fall back to a default")
	}
}

func TestDefaultAdminPasswordReadsConfiguredValue(t *testing.T) {
	t.Setenv("DEFAULT_ADMIN_PASSWORD", "  Str0ng-Initial!  ")
	password, err := defaultAdminPassword()
	if err != nil {
		t.Fatalf("defaultAdminPassword: %v", err)
	}
	if password != "Str0ng-Initial!" {
		t.Fatalf("password = %q", password)
	}
}
