//go:build js && wasm

package main

import (
	"encoding/base64"
	"encoding/json"
	"syscall/js"

	"ella.to/sherlock"
)

// detectBase64(base64Bytes) -> JSON string
// Exposed on window/globalThis as sherlockDetectBase64.
func detectBase64(this js.Value, args []js.Value) any {
	if len(args) < 1 {
		return `{"error":["missing base64 input"]}`
	}

	raw := args[0].String()
	data, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return `{"error":["invalid base64 input"]}`
	}

	meta, err := sherlock.BytesDetect(data)
	if err != nil {
		out, _ := json.Marshal(map[string][]string{
			"error": {err.Error()},
		})
		return string(out)
	}

	out, err := json.Marshal(meta)
	if err != nil {
		return `{"error":["failed to encode result"]}`
	}
	return string(out)
}

func main() {
	js.Global().Set("sherlockDetectBase64", js.FuncOf(detectBase64))

	// Keep module alive.
	select {}
}
