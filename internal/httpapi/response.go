// Package httpapi implements common JSON and error handling for the gateway APIs.
package httpapi

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"

	"github.com/jackc/pgx/v5/pgconn"
)

func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if status != 204 {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func Fail(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("X-Prism-Error-Code", code)
	JSON(w, status, map[string]any{"error": map[string]string{"message": message, "code": code}})
}

func DBError(w http.ResponseWriter, err error) {
	var postgres *pgconn.PgError
	switch {
	case errors.Is(err, sql.ErrNoRows):
		Fail(w, 404, "not_found", "记录不存在")
	case errors.As(err, &postgres) && (postgres.Code == "23505" || postgres.Code == "23503"):
		Fail(w, 409, "conflict", "配置冲突，请刷新后重试")
	default:
		if postgres != nil {
			log.Printf("database error: SQLSTATE %s, table %s", postgres.Code, postgres.TableName)
		} else {
			log.Printf("operation failed: %T", err)
		}
		Fail(w, 503, "storage_unavailable", "存储操作失败")
	}
}

func ChannelReadError(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, sql.ErrNoRows) {
		Fail(w, 404, "channel_not_found", "渠道不存在")
	} else {
		DBError(w, err)
	}
	return true
}
