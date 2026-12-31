package store_test

import (
	"testing"

	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

func TestOpenAppliesDatabasePoolSize(t *testing.T) {
	t.Setenv("DATABASE_POOL_SIZE", "1")
	db := testdb.Open(t)
	if got := db.Stats().MaxOpenConnections; got != 1 {
		t.Fatalf("MaxOpenConnections = %d, want 1", got)
	}
}
