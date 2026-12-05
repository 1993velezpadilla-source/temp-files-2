# Android V0.1.5 device qualification
Source: user-provided application log; reported Pixel Fold, ARM64, 8 available threads, 4 intra-op threads configured.
Three original ONNX files SHA-256 verified. All three imported sessions opened; zero model test errors. DINOv2 not imported.
- DiT session probe 3.520 s; isolated session 5.371 s; one CPU inference 5.489 s, 512 latents, 64 synthetic conditioning tokens, 32768 finite velocities, finite Euler update and nonzero energy per app test.
- VAE KV session 717 ms, linked decoder elapsed 25.277 s with 3072 synthetic latents; linked query 14.513 ms and 14.930 ms, repeatability PASS.
- Standalone query 10.395 ms and 8.393 ms.
- Previous VAE KV elapsed 174.434 s, current 25.277 s: approximately 85.51% shorter, 6.90x ratio. No specific VAE optimization implemented; uncontrolled device state and not a controlled benchmark.
Scope: user-reported logs, not independently instrumented. Reduced DiT probe only; full conditioning, 5-step generation, DINO, geometry and GLB not certified.
