package main

import (
	"encoding/json"
	"fmt"
	"os"

	"ella.to/sherlock"
)

// WASI example:
// - reads a file from argv[1]
// - runs sherlock.BytesDetect
// - prints pretty JSON to stdout
func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: wasi-detect <file>")
		os.Exit(2)
	}

	path := os.Args[1]
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read file %q: %v\n", path, err)
		os.Exit(1)
	}

	meta, err := sherlock.BytesDetect(data)
	if err != nil {
		fmt.Fprintf(os.Stderr, "detect %q: %v\n", path, err)
		os.Exit(1)
	}

	out, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "encode json: %v\n", err)
		os.Exit(1)
	}

	fmt.Println(string(out))
}
