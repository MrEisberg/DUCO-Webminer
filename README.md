# Duino-Coin Web Miner

Multi-threaded Web Worker browser miner (PWA) built for the **[Duino-Coin](https://duinocoin.com)** project ([GitHub](https://github.com/revoxhere/duino-coin)).

## Features

- **WSS-first with HTTP fallback:** Connects each Web Worker to `wss://server.duinocoin.com/ws` (`Official Web Miner 5.1 WSS`) and automatically falls back to the HTTP `mini_proxy` (`Official Web Miner 5.1 HTTP`) if WebSocket is unavailable.
- **Multi-threaded Web Workers:** Scales up to `navigator.hardwareConcurrency` threads (up to 16 concurrent workers per IP on the WSS bridge).
- **Per-device `ChipID`:** Generates one shared `DUCOID` per browser tab and passes it to all worker threads so devices group cleanly on the pool and dashboard.
- **Optimized SHA-1 (`sha1-qx7m.js`):** Uses `Uint8Array` I/O with zero per-hash string conversions.
- **PWA support:** Includes `webminer.webmanifest` and service worker (`sw-webminer.js`).

## Structure

- [webminer.html](webminer.html) — Main Web Miner UI and worker manager
- [js/webminer/worker-k9p2.js](js/webminer/worker-k9p2.js) — Production mining Web Worker (WSS + HTTP fallback)
- [js/webminer/sha1-qx7m.js](js/webminer/sha1-qx7m.js) — Optimized SHA-1 implementation used by `worker-k9p2.js`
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
