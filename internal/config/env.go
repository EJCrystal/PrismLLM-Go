// Package config reads gateway settings and resolves daily schedules.
package config

import (
	"bufio"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"
)

func String(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
func Int(name string, fallback int) int {
	v, err := strconv.Atoi(os.Getenv(name))
	if err != nil || v < 0 {
		return fallback
	}
	return v
}

// DatabasePoolSize reads the PostgreSQL connection limit shared with Kotlin deployments.
func DatabasePoolSize() (int, error) {
	value := String("DATABASE_POOL_SIZE", "10")
	if strings.TrimSpace(value) == "" {
		return 10, nil
	}
	size, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, errors.New("环境变量 DATABASE_POOL_SIZE 必须是整数")
	}
	if size < 1 || size > 1024 {
		return 0, errors.New("DATABASE_POOL_SIZE 必须在 1..1024 之间")
	}
	return int(size), nil
}

func Milliseconds(name string, fallback int) time.Duration {
	return time.Duration(Int(name, fallback)) * time.Millisecond
}
func Bool(name string, fallback bool) bool {
	v, err := strconv.ParseBool(os.Getenv(name))
	if err != nil {
		return fallback
	}
	return v
}

func LoadDotEnv() error {
	f, err := os.Open(".env")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(strings.TrimPrefix(k, "export "))
		v = strings.TrimSpace(v)
		if _, set := os.LookupEnv(k); set {
			continue
		}
		if len(v) >= 2 && (v[0] == '\'' || v[0] == '"') && v[0] == v[len(v)-1] {
			v = v[1 : len(v)-1]
		}
		if err := os.Setenv(k, v); err != nil {
			return err
		}
	}
	return scanner.Err()
}
