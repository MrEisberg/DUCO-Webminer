# Duino-Coin Web Miner

Multi-threaded Web Worker browser miner (PWA) built for the **[Duino-Coin](https://duinocoin.com)** project ([GitHub](https://github.com/revoxhere/duino-coin)).

## Features

- **WSS-first with HTTP fallback:** Connects each Web Worker to `wss://server.duinocoin.com/ws` (`Official Web Miner 5.4 WSS`) and automatically falls back to the HTTP `mini_proxy` (`Official Web Miner 5.4 HTTP`) if WebSocket is unavailable, periodically retrying WSS.
- **Multi-threaded Web Workers:** Scales up to `navigator.hardwareConcurrency` threads (up to 16 concurrent workers per IP on the WSS bridge).
- **Per-device `ChipID`:** Generates one shared `DUCOID` per browser tab and passes it to all worker threads so devices group cleanly on the pool and dashboard.
- **3-Tier SHA-1 Engine (`sha1-qx7m.js`):** Automatically selects WebAssembly SIMD128 (4-way parallel), Scalar WebAssembly, or an optimized pure-JS fallback — all using prefix midstate (skip rounds 0–9), round-76 early-exit filtering, and incremental XOR schedule deltas.
- **PWA support:** Includes `webminer.webmanifest` and service worker (`sw-webminer.js`).

## Structure

- [webminer.html](webminer.html) — Main Web Miner UI and worker manager
- [js/webminer/worker-k9p2.js](js/webminer/worker-k9p2.js) — Production mining Web Worker (WSS + HTTP fallback)
- [js/webminer/sha1-qx7m.js](js/webminer/sha1-qx7m.js) — 3-tier SHA-1 engine (inlined WASM SIMD128 + Scalar WASM + JS fallback) used by `worker-k9p2.js`
- `src/` — C sources (`sha1_simd.c`, `sha1_scalar.c`) and `build_wasm.sh` to rebuild the inlined WASM binaries
- [benchmark.html](benchmark.html), [js/webminer/benchmark-worker.js](js/webminer/benchmark-worker.js), [js/webminer/sha1.js](js/webminer/sha1.js) — Standalone SHA-1 throughput benchmark
- [sw-webminer.js](sw-webminer.js) & [webminer.webmanifest](webminer.webmanifest) — PWA service worker and manifest
- `assets/js/` — UI libraries (`lottie.min.js`, `gauge.min.js`)

## Deployment

Serve the repository files from your web root. When updating `js/webminer/worker-k9p2.js`, bump the `?v=...` cache-busting query string in [webminer.html](webminer.html).

## Related Repositories

- [Duino-Coin](https://github.com/revoxhere/duino-coin) — Official Duino-Coin project
- [DUCO-WSS-Bridge](https://github.com/MrEisberg/DUCO-WSS-Bridge) — WebSocket-to-TCP bridge serving `wss://server.duinocoin.com/ws`

## License

Licensed under the [MIT License](LICENSE).
