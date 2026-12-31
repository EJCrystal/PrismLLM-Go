// Package store opens PostgreSQL and applies the original, versioned PrismLLM schema.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"hash/crc32"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

//go:embed migration/*.sql
var migrations embed.FS

func Open(ctx context.Context, address, user, password string) (*sql.DB, error) {
	address = strings.TrimPrefix(address, "jdbc:")
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "postgresql" && u.Scheme != "postgres") {
		return nil, errors.New("invalid DATABASE_URL")
	}
	if u.User == nil && u.Query().Get("user") == "" {
		u.User = url.UserPassword(user, password)
	}
	cfg, err := pgx.ParseConfig(u.String())
	if err != nil {
		return nil, errors.New("invalid PostgreSQL connection settings")
	}
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(30)
	db.SetMaxIdleConns(10)
	db.SetConnMaxIdleTime(5 * time.Minute)
	if err = Migrate(ctx, db); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// Flyway computes CRC32 over UTF-8 lines without line separators.
func checksum(sql []byte) int32 {
	text := strings.TrimPrefix(string(sql), "\ufeff")
	return int32(crc32.ChecksumIEEE([]byte(strings.NewReplacer("\r", "", "\n", "").Replace(text))))
}

type script struct {
	version    int
	name, desc string
}

func Migrate(ctx context.Context, db *sql.DB) error {
	files, err := migrations.ReadDir("migration")
	if err != nil {
		return err
	}
	scripts := make([]script, 0, len(files))
	for _, file := range files {
		id, description, ok := strings.Cut(file.Name(), "__")
		n, err := strconv.Atoi(strings.TrimPrefix(id, "V"))
		if !ok || err != nil {
			return fmt.Errorf("invalid migration %s", file.Name())
		}
		scripts = append(scripts, script{n, file.Name(), strings.ReplaceAll(strings.TrimSuffix(description, ".sql"), "_", " ")})
	}
	sort.Slice(scripts, func(i, j int) bool { return scripts[i].version < scripts[j].version })
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('PrismLLM migrations'));
        CREATE TABLE IF NOT EXISTS flyway_schema_history (
          installed_rank int PRIMARY KEY,version varchar(50),description varchar(200) NOT NULL,
          type varchar(20) NOT NULL,script varchar(1000) NOT NULL,checksum int,installed_by varchar(100) NOT NULL,
          installed_on timestamp NOT NULL DEFAULT now(),execution_time int NOT NULL,success boolean NOT NULL)`); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, "select installed_rank,version,checksum,success,type from flyway_schema_history order by installed_rank")
	if err != nil {
		return err
	}
	applied := map[int]int32{}
	rank, baseline := 0, 0
	for rows.Next() {
		var v sql.NullString
		var hash sql.NullInt32
		var success bool
		var kind string
		if err = rows.Scan(&rank, &v, &hash, &success, &kind); err != nil {
			return err
		}
		if !success {
			return fmt.Errorf("failed migration at rank %d", rank)
		}
		if !v.Valid {
			continue
		}
		version, err := strconv.Atoi(v.String)
		if err != nil {
			return err
		}
		if kind == "BASELINE" {
			baseline = version
			continue
		}
		applied[version] = hash.Int32
	}
	if err = rows.Err(); err != nil {
		return err
	}
	for _, m := range scripts {
		if m.version <= baseline {
			continue
		}
		sqlText, err := migrations.ReadFile("migration/" + m.name)
		if err != nil {
			return err
		}
		sum := checksum(sqlText)
		if prev, ok := applied[m.version]; ok {
			if prev != sum {
				return fmt.Errorf("migration checksum mismatch: %s", m.name)
			}
			delete(applied, m.version)
			continue
		}
		start := time.Now()
		if _, err = tx.ExecContext(ctx, string(sqlText)); err != nil {
			return fmt.Errorf("migration %s: %w", m.name, err)
		}
		rank++
		_, err = tx.ExecContext(ctx, `insert into flyway_schema_history(installed_rank,version,description,type,script,checksum,installed_by,execution_time,success)
            values($1,$2,$3,'SQL',$4,$5,current_user,$6,true)`, rank, strconv.Itoa(m.version), m.desc, m.name, sum, time.Since(start).Milliseconds())
		if err != nil {
			return err
		}
	}
	for v := range applied {
		return fmt.Errorf("database contains unknown migration V%d", v)
	}
	return tx.Commit()
}
