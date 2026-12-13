/**
 * Benchmark worker — measures SHA1 throughput using the same mining pattern
 * as the actual miner (constant 40-byte prefix + varying nonce digits).
 */

importScripts('sha1-qx7m.js');

onmessage = function(e) {
    const workerId = e.data.workerId;
    const sha1 = new SHA1.Context();

    // Realistic 40-byte DUCO job prefix
    const prefixStr = 'a94a8fe5ccb19ba61c4c0873d391e987982fbbd3';
    const prefixBytes = new Uint8Array(40);
    for (let i = 0; i < 40; i++) prefixBytes[i] = prefixStr.charCodeAt(i);

    // Dummy expected hash (won't match)
    const expectedH = new Int32Array([0x12345678, 0x23456789, 0x3456789a, 0x456789ab, 0x56789abc]);
    sha1.prepareJob(prefixBytes, expectedH);

    const TEST_DURATION_MS = 3000;
    const WARMUP_MS = 200;
    const BATCH = 262144;

    // Warmup (let JIT / WASM settle)
    const warmupEnd = performance.now() + WARMUP_MS;
    while (performance.now() < warmupEnd) {
        sha1.mineRange(0, BATCH);
    }

    // Actual benchmark
    let hashes = 0;
    const startTime = performance.now();
    const endTime = startTime + TEST_DURATION_MS;

    while (performance.now() < endTime) {
        sha1.mineRange(hashes, BATCH);
        hashes += BATCH;
    }

    const elapsed = (performance.now() - startTime) / 1000;
    const hashrate = hashes / elapsed;

    postMessage({ workerId: workerId, hashrate: hashrate, engine: sha1.engine });
};
