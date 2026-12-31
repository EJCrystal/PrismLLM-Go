package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
)

func Decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20))
	if dec.Decode(v) != nil || dec.Decode(new(any)) != io.EOF {
		Fail(w, 400, "invalid_json", "请求体必须为有效 JSON")
		return false
	}
	return true
}

func DecodeObject(data []byte) (map[string]any, error) {
	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if !json.Valid(data) || dec.Decode(&obj) != nil || obj == nil {
		return nil, errors.New("expected JSON object")
	}
	return obj, nil
}

func Number(q url.Values, name string, fallback int64) (int64, error) {
	value := q.Get(name)
	if value == "" {
		return fallback, nil
	}
	return strconv.ParseInt(value, 10, 64)
}
