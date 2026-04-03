const go = new Go();

async function boot() {
  const res = await WebAssembly.instantiateStreaming(fetch("app.wasm"), go.importObject);
  go.run(res.instance);

  const fileInput = document.getElementById("file");
  const output = document.getElementById("output");

  fileInput.addEventListener("change", async (event) => {
    const file = event.target.files[0];
    if (!file) {
      output.textContent = "No file selected.";
      return;
    }

    const buf = await file.arrayBuffer();
    const bytes = new Uint8Array(buf);

    // Convert bytes to base64 for the exported Go function.
    let binary = "";
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    const b64 = btoa(binary);

    const result = globalThis.sherlockDetectBase64(b64);
    try {
      output.textContent = JSON.stringify(JSON.parse(result), null, 2);
    } catch {
      output.textContent = result;
    }
  });
}

boot().catch((err) => {
  const output = document.getElementById("output");
  output.textContent = String(err);
});
