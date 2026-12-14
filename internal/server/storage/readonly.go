package storage

import (
	"context"
	"database/sql"
	"fmt"
	"os"
)

// OpenReadOnly opens an existing database to read it, for tools that
// inspect a server's store (`omega audit verify --db`). Unlike Open it
// applies no schema or migration, so it neither changes a database kept
// as evidence nor creates an empty one when the path is wrong. SQLite
// connections refuse writes (query_only); a Postgres DSN should name a
// role that can only read. It takes no part in leader election.
func OpenReadOnly(spec string) (*Store, error) {
	if isPostgresDSN(spec) {
		db, err := sql.Open("postgres", spec)
		if err != nil {
			return nil, fmt.Errorf("open postgres: %w", err)
		}
		if err := db.PingContext(context.Background()); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("ping postgres: %w", err)
		}
		return &Store{db: db, driver: driverPostgres}, nil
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
