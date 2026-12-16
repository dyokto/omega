package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
)

// OpenReadOnly opens an existing database to read it, for tools that
// inspect a server's store (`omega audit verify --db`). Unlike Open it
// applies no schema or migration and does not create an empty database
// when the path is wrong. SQLite connections refuse writes (query_only),
// but SQLite may still create, checkpoint or remove the -wal and -shm
// files of a WAL database, so evidence is inspected on a copy. Postgres sessions start with
// default_transaction_read_only, which stops statements run outside a
// transaction; lib/pq begins every BeginTx as READ WRITE, so only a
// role that can only read stops everything. The store's verify and
// list paths only read. It takes no part in leader election.
func OpenReadOnly(spec string) (*Store, error) {
	if isPostgresDSN(spec) {
		u, err := url.Parse(spec)
		if err != nil {
			return nil, fmt.Errorf("open postgres: %w", err)
		}
		q := u.Query()
		q.Set("default_transaction_read_only", "on")
		u.RawQuery = q.Encode()
		db, err := sql.Open("postgres", u.String())
		if err != nil {
			return nil, fmt.Errorf("open postgres: %w", err)
		}
		if err := db.PingContext(context.Background()); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("ping postgres: %w", err)
		}
		return &Store{db: db, driver: driverPostgres}, nil
	}
	// The pragmas go after a '?', so a path that already holds one, a
	// '#', or a file: URI with its own query would lose query_only.
	if strings.HasPrefix(spec, "file:") || strings.ContainsAny(spec, "?#") {
		return nil, errors.New("open sqlite: give a plain file path, without file:, '?' or '#'")
	}
	if _, err := os.Stat(spec); err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db, err := sql.Open("sqlite", spec+"?_pragma=query_only(1)&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	if err := db.PingContext(context.Background()); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	return &Store{db: db, driver: driverSQLite}, nil
}
