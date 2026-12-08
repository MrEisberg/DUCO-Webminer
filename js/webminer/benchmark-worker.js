/**
 * Benchmark worker — measures SHA1 throughput using the same mining pattern
 * as the actual miner (constant prefix + varying nonce digits).
 */

importScripts('sha1.js');

onmessage = function(e) {
    const workerId = e.data.workerId;
    const sha1 = new SHA1.Context();

    // Simulate a realistic DUCO job: ~38-char prefix + nonce
    const prefixStr = 'duco_mining_job_base_string_abcdef1234';
    const prefixBytes = new Uint8Array(prefixStr.length);
    for (let i = 0; i < prefixStr.length; i++) prefixBytes[i] = prefixStr.charCodeAt(i);

    const msgBuf = new Uint8Array(prefixBytes.length + 10);
    msgBuf.set(prefixBytes, 0);
    const prefixLen = prefixBytes.length;

    // Dummy expected hash (won't match)
    const expectedH = new Int32Array(5);

    const TEST_DURATION_MS = 3000;
    const WARMUP_MS = 200;

    // Warmup (let JIT optimize)
    const warmupEnd = performance.now() + WARMUP_MS;
    while (performance.now() < warmupEnd) {
        for (let i = 0; i < 10000; i++) {
            writeNonce(msgBuf, prefixLen, i);
            sha1.hashShortCompare(msgBuf, prefixLen + nonceLen(i), expectedH);
        }
    }

    // Actual benchmark
    let hashes = 0;
    const startTime = performance.now();
    const endTime = startTime + TEST_DURATION_MS;

    while (performance.now() < endTime) {
        for (let i = 0; i < 10000; i++) {
            const len = writeNonce(msgBuf, prefixLen, hashes + i);
            sha1.hashShortCompare(msgBuf, len, expectedH);
        }
        hashes += 10000;
    }

    const elapsed = (performance.now() - startTime) / 1000;
    const hashrate = hashes / elapsed;

    postMessage({ workerId: workerId, hashrate: hashrate });
};

function writeNonce(buf, offset, num) {
    if (num < 10) { buf[offset] = 48 + num; return offset + 1; }
    if (num < 100) { buf[offset] = 48 + ((num / 10) | 0); buf[offset + 1] = 48 + (num % 10); return offset + 2; }
    if (num < 1000) { buf[offset] = 48 + ((num / 100) | 0); buf[offset + 1] = 48 + (((num / 10) | 0) % 10); buf[offset + 2] = 48 + (num % 10); return offset + 3; }
    if (num < 10000) { buf[offset] = 48 + ((num / 1000) | 0); buf[offset + 1] = 48 + (((num / 100) | 0) % 10); buf[offset + 2] = 48 + (((num / 10) | 0) % 10); buf[offset + 3] = 48 + (num % 10); return offset + 4; }
    if (num < 100000) { buf[offset] = 48 + ((num / 10000) | 0); buf[offset + 1] = 48 + (((num / 1000) | 0) % 10); buf[offset + 2] = 48 + (((num / 100) | 0) % 10); buf[offset + 3] = 48 + (((num / 10) | 0) % 10); buf[offset + 4] = 48 + (num % 10); return offset + 5; }
    const s = String(num);
    for (let i = 0; i < s.length; i++) buf[offset + i] = s.charCodeAt(i);
    return offset + s.length;
}

function nonceLen(num) {
    if (num < 10) return 1;
    if (num < 100) return 2;
    if (num < 1000) return 3;
    if (num < 10000) return 4;
    if (num < 100000) return 5;
    return String(num).length;
}
