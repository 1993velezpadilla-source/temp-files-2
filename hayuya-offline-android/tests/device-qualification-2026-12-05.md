# Physical Android VAE qualification — 2026-12-05
Source: user-supplied screenshot of HAYUYA Offline V0.1.4, 16:30 local time. Reported device: Pixel Fold; ABI arm64-v8a; 8 available logical CPU threads; probe configured for up to 4 intra-op threads and 1 inter-op thread.

- Imported and SHA-256 verified: vae_kv.onnx, vae_query.onnx.
- Session creation: KV 787 ms, Query 9 ms. Two of two imported sessions opened; zero reported model test errors; two other models not imported.
- Standalone query: 29.272 ms and 16.295 ms; 32 finite logits per run; repeatability PASS.
- Linked decoder: 3,072 synthetic latents; VAE KV elapsed 174.434 seconds (includes session creation); linked query 15.288 ms and 10.373 ms.
- Final app log: VAE KV + QUERY CPU INFERENCE PASS (synthetic latents; no mesh).

Scope: screenshot-based evidence, not independently instrumented. No image-to-mesh or GLB generation, texture generation, peak memory, or airplane-mode measurement certified. Android app has no Internet permission per CI. Linux ARM64 reference KV elapsed 16.810 s used different synthetic random inputs; timing is descriptive, not a controlled cross-device benchmark.
