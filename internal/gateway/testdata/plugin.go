// The integration fixture exercises both plugin request contracts over stdio.
package main

import (
	"encoding/json"
	"os"
)

func main() {
	var input map[string]any
	if json.NewDecoder(os.Stdin).Decode(&input) != nil || os.Getenv("IQ_DEFAULT_JUDGE") != "" {
		os.Exit(1)
	}
	reply := json.NewEncoder(os.Stdout)
	switch {
	case input["credential"] == "dummy":
		reply.Encode(map[string]any{"status": "AVAILABLE", "remaining": "-1.25", "message": "dummy"})
	case input["html"] != nil && input["model"] == "test-model" && input["credential"] == nil && input["baseUrl"] == nil:
		reply.Encode(map[string]any{"verdict": "passed", "label": "OK", "score": 90.5})
	default:
		os.Exit(1)
	}
}
