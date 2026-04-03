# Sherlock WASI and WASM examples

This folder contains two runnable examples:

- `examples/wasi`: CLI program compiled for `wasip1/wasm`
- `examples/wasm`: browser-facing `js/wasm` module exposing `sherlockDetectBase64`

## 1) WASI example (`wasip1/wasm`)

Build:

```bash
GOOS=wasip1 GOARCH=wasm go build -o examples/wasi/wasi-detect.wasm ./examples/wasi
```

Run with a WASI runtime (example: `wasmtime`):

```bash
wasmtime run --dir=. examples/wasi/wasi-detect.wasm -- ./some-file.pdf
```

The program prints JSON metadata to stdout.

## 2) Browser WASM example (`js/wasm`)

Build the wasm binary:

```bash
GOOS=js GOARCH=wasm go build -o examples/wasm/app.wasm ./examples/wasm
```

Copy Go runtime support file:

```bash
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" examples/wasm/
```

Serve the folder locally (any static server works), for example:

```bash
python3 -m http.server 8080 --directory examples/wasm
```

Open [http://localhost:8080](http://localhost:8080), choose a file, and inspect detector output.

## JS API exposed by the WASM module

- `globalThis.sherlockDetectBase64(base64Content): string`
- Returns a JSON string with metadata (or an `error` field)
