package requestlog

import (
	"bytes"
	"compress/gzip"
	"database/sql"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

func compressBody(body []byte) ([]byte, error) {
	var dest bytes.Buffer
	zw := gzip.NewWriter(&dest)
	if _, err := zw.Write(body); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return dest.Bytes(), nil
}

func decompressBody(data []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(zr)
}

func (s *Service) logBody(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		httpapi.Fail(w, 400, "invalid_request_log_id", "请求日志 ID 无效")
		return
	}
	var gz []byte
	var legacy *string
	err = s.db.QueryRowContext(r.Context(), "select body_gzip,body_base64 from request_log_bodies where log_id=$1", id).Scan(&gz, &legacy)
	if errors.Is(err, sql.ErrNoRows) {
		httpapi.Fail(w, 404, "request_body_not_recorded", "该请求没有已保存的请求正文")
		return
	}
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	var data []byte
	if gz != nil {
		data, err = decompressBody(gz)
	} else if legacy != nil {
		data, err = base64.StdEncoding.DecodeString(*legacy)
	}
	if err != nil {
		httpapi.Fail(w, 500, "request_body_corrupt", "无法读取请求正文")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.JSON(w, 200, map[string]string{"body": string(data)})
}
