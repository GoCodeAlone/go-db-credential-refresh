package driver

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestPgxFormatterPreservesSecurityOptions checks the actual pgx parser, not
// network authentication. Callers own the connection policy.
func TestPgxFormatterPreservesSecurityOptions(t *testing.T) {
	// The fixture owns all PG settings and uses an empty home directory;
	// do not load a caller's connection service or certificate configuration.
	for _, setting := range os.Environ() {
		name, _, _ := strings.Cut(setting, "=")
		if strings.HasPrefix(name, "PG") {
			t.Setenv(name, "")
		}
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	const password = "fixture +/&%"
	options := map[string]string{
		"application_name":        "credential refresh +&=% fixture",
		"channel_binding":         "require",
		"connect_timeout":         "7",
		"default_query_exec_mode": "exec",
		"require_auth":            "scram-sha-256",
		"sslcertmode":             "disable",
		"sslmode":                 "verify-full",
		"sslrootcert":             "system",
	}
	format := pgxV5Driver().Formatter
	config, err := pgx.ParseConfig(format("fixture-user", password, "db.example", 5432, "fixture-db", options))
	if err != nil {
		t.Fatal("valid synthetic pgx configuration refused")
	}
	if config.User != "fixture-user" || config.Password != password || config.Database != "fixture-db" ||
		config.Host != "db.example" || config.Port != 5432 {
		t.Fatal("pgx connection identity changed")
	}
	if config.TLSConfig == nil || config.TLSConfig.ServerName != "db.example" || config.TLSConfig.InsecureSkipVerify {
		t.Fatal("pgx verify-full policy changed")
	}
	if config.ChannelBinding != "require" || config.RequireAuth != "scram-sha-256" ||
		config.DefaultQueryExecMode != pgx.QueryExecModeExec || config.ConnectTimeout != 7*time.Second ||
		config.RuntimeParams["application_name"] != "credential refresh +&=% fixture" {
		t.Fatal("pgx connection options changed")
	}
	if _, ok := config.RuntimeParams["require_auth"]; ok {
		t.Fatal("authentication policy forwarded as a startup parameter")
	}
	options["require_auth"] = "invalid-auth-method"
	if _, err := pgx.ParseConfig(format("fixture-user", password, "db.example", 5432, "fixture-db", options)); err == nil {
		t.Fatal("invalid pgx authentication policy accepted")
	}
}
