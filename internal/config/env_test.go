package config

import "testing"

func TestDatabasePoolSize(t *testing.T) {
	for _, test := range []struct {
		value string
		size  int
	}{
		{value: "", size: 10},
		{value: " \t", size: 10},
		{value: "1", size: 1},
		{value: "1024", size: 1024},
		{value: "0"},
		{value: "1025"},
		{value: "-1"},
		{value: "1.5"},
		{value: " 32 "},
	} {
		t.Run(test.value, func(t *testing.T) {
			t.Setenv("DATABASE_POOL_SIZE", test.value)
			size, err := DatabasePoolSize()
			if size != test.size || (err != nil) != (test.size == 0) {
				t.Fatalf("DATABASE_POOL_SIZE=%q: got (%d, %v), want size %d", test.value, size, err, test.size)
			}
		})
	}
}
