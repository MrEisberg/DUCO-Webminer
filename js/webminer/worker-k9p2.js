/**
 * Optimized Duino-Coin web miner worker (v5.4) — WSS-first, HTTP fallback.
 *
 * Transport priority:
 *   1. WSS bridge: wss://server.duinocoin.com/ws → Caddy → bridge → pool.
 *      Speaks the pool's DUCO-S1 line protocol over WebSocket frames:
 *        server greeting (e.g. "4.3")
 *        -> send  "JOB,<username>,LOW"
 *        <- recv  "<prefix>,<expectedHash>,<difficulty>"  (nonce in [0, difficulty*100])
 *        -> send  "<nonce>,<hashrate>,<software>,<rigid>,,<wallet_id>"
 *        <- recv  "GOOD" | "BAD" | "ERR"  (then request the next job)
 *   2. If the bridge is unreachable, falls back permanently to the HTTP
 *      legacy_job protocol (same one the official Mini Miner uses):
 *   GET  /legacy_job?u=<user>&i=<useragent>&nocache=<ts>
 *        -> "prefix,expectedHash,difficulty"
 *   POST /legacy_job?u=<user>&r=<nonce>&k=<key>&s=<software>&j=<expectedHash>
 *        &i=<useragent>&h=<hashrate>&b=<sharetime>&nocache=<ts>
 *        -> "GOOD" | "BAD" | "ERR"
 *
 * Hashing improvements over the original worker:
 * - Optimized SHA1 (sha1-qx7m.js) with Uint8Array I/O — no string conversions
 * - writeDigits: nonce digits written directly into the buffer up to 8 digits
 *   (the mini-Kolka system scales difficulty with reported hashrate, so
 *   nonces grow into the millions)
 * - Rolling compute-time hashrate, reported live every 2s while mining
 * - Per-worker pacing keeps HTTP mode below the server's 60 req/min limit
 * - Exponential backoff on network errors; 30s backoff when rate-limited
 */

// importScripts shares this worker's global lexical scope, so this file must not
// declare a top-level SHA1 — it would collide with the const SHA1 in sha1-qx7m.js.
try {
    importScripts('sha1-qx7m.js?v=5.4');
} catch(e) {
    const msg = 'sha1-qx7m.js failed to load — upload js/webminer/sha1-qx7m.js to the server (' + e.message + ')';
    console.error('[worker] CRITICAL: ' + msg);
    postMessage('FatalError,' + msg);
    throw e;
}

if (typeof self.SHA1 === 'undefined' || typeof self.SHA1.Context !== 'function') {
    const msg = 'SHA1.Context not available after importScripts — check sha1-qx7m.js';
    console.error('[worker] CRITICAL: ' + msg);
    postMessage('FatalError,' + msg);
    throw new Error(msg);
}

// Diagnostic: visible in DevTools console when this worker loads
console.log('[worker] v5.4 loaded. SHA1.Context: ' + typeof self.SHA1.Context);

const MINER_VERSION_HTTP = 'Official Web Miner 5.4 HTTP';
const MINER_VERSION_WSS = 'Official Web Miner 5.4 WSS';
const WSS_RECOVERY_MS = 180000; // 3 min (+0–60s jitter) in HTTP mode before retrying WSS
let CHIP_ID = 'DUCOID' + Math.random().toString(16).slice(2, 10).toUpperCase();
const API_PATH = '/legacy_job';
const WSS_URL = 'wss://server.duinocoin.com/ws';
const WSS_MAX_ATTEMPTS = 2;
const WSS_RETRY_DELAY_MS = 5000;
const WSS_OPEN_TIMEOUT_MS = 10000;
const HASHRATE_REPORT_MS = 2000;
const RATE_LIMIT_BACKOFF_MS = 30000;
const MAX_BACKOFF_MS = 60000;

function getTime() {
    const d = new Date();
    const p = (n) => String(n).padStart(2, '0');
    return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

/**
 * Write the decimal representation of `num` as ASCII digits into `buf`
 * starting at `offset`. Returns the position after the last digit.
 * Handles up to 8 digits without any string allocation.
 */
function writeDigits(buf, offset, num) {
    if (num < 10) {
        buf[offset] = 48 + num;
        return offset + 1;
    }
    if (num < 100) {
        buf[offset] = 48 + ((num / 10) | 0);
        buf[offset + 1] = 48 + (num % 10);
        return offset + 2;
    }
    if (num < 1000) {
        buf[offset] = 48 + ((num / 100) | 0);
        buf[offset + 1] = 48 + (((num / 10) | 0) % 10);
        buf[offset + 2] = 48 + (num % 10);
        return offset + 3;
    }
    if (num < 10000) {
        buf[offset] = 48 + ((num / 1000) | 0);
        buf[offset + 1] = 48 + (((num / 100) | 0) % 10);
        buf[offset + 2] = 48 + (((num / 10) | 0) % 10);
        buf[offset + 3] = 48 + (num % 10);
        return offset + 4;
    }
    if (num < 100000) {
        buf[offset] = 48 + ((num / 10000) | 0);
        buf[offset + 1] = 48 + (((num / 1000) | 0) % 10);
        buf[offset + 2] = 48 + (((num / 100) | 0) % 10);
        buf[offset + 3] = 48 + (((num / 10) | 0) % 10);
        buf[offset + 4] = 48 + (num % 10);
        return offset + 5;
    }
    if (num < 1000000) {
        buf[offset] = 48 + ((num / 100000) | 0);
        buf[offset + 1] = 48 + (((num / 10000) | 0) % 10);
        buf[offset + 2] = 48 + (((num / 1000) | 0) % 10);
        buf[offset + 3] = 48 + (((num / 100) | 0) % 10);
        buf[offset + 4] = 48 + (((num / 10) | 0) % 10);
        buf[offset + 5] = 48 + (num % 10);
        return offset + 6;
    }
    if (num < 10000000) {
        buf[offset] = 48 + ((num / 1000000) | 0);
        buf[offset + 1] = 48 + (((num / 100000) | 0) % 10);
        buf[offset + 2] = 48 + (((num / 10000) | 0) % 10);
        buf[offset + 3] = 48 + (((num / 1000) | 0) % 10);
        buf[offset + 4] = 48 + (((num / 100) | 0) % 10);
        buf[offset + 5] = 48 + (((num / 10) | 0) % 10);
        buf[offset + 6] = 48 + (num % 10);
        return offset + 7;
    }
    if (num < 100000000) {
        buf[offset] = 48 + ((num / 10000000) | 0);
        buf[offset + 1] = 48 + (((num / 1000000) | 0) % 10);
        buf[offset + 2] = 48 + (((num / 100000) | 0) % 10);
        buf[offset + 3] = 48 + (((num / 10000) | 0) % 10);
        buf[offset + 4] = 48 + (((num / 1000) | 0) % 10);
        buf[offset + 5] = 48 + (((num / 100) | 0) % 10);
        buf[offset + 6] = 48 + (((num / 10) | 0) % 10);
        buf[offset + 7] = 48 + (num % 10);
        return offset + 8;
    }
    // Fallback for very large nonces
    const s = String(num);
    for (let i = 0; i < s.length; i++) buf[offset + i] = s.charCodeAt(i);
    return offset + s.length;
}

/**
 * Convert a hex string (40 chars) to an Int32Array(5) of hash words.
 */
function hexToHashWords(hex) {
    const words = new Int32Array(5);
    for (let i = 0; i < 5; i++) {
        words[i] = parseInt(hex.substring(i * 8, i * 8 + 8), 16);
    }
    return words;
}

/**
 * Convert a string to a Uint8Array (ASCII).
 */
function stringToBytes(str) {
    const bytes = new Uint8Array(str.length);
    for (let i = 0; i < str.length; i++) bytes[i] = str.charCodeAt(i) & 0xFF;
    return bytes;
}

function sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

onmessage = function (event) {
    if (!event.data.startsWith('Start')) return;

    const parts = event.data.split(',');
    const username = parts[1];
    const rigid = parts[2] || 'None'; // kept for message compatibility
    const workerVer = parts[3];
    const wallet_id = parts[4];
    const miner_key = parts[5] || '';
    if (parts[7]) CHIP_ID = parts[7];
    const threadCount = Math.max(1, parseInt(parts[6], 10) || 1);

    const sha1 = new self.SHA1.Context();
    const ENGINE_TAG = sha1.engine === 'wasm-simd' ? 'SIMD' : (sha1.engine === 'wasm-scalar' ? 'WASM' : 'JS');
    const MINER_SOFT_HTTP = `${MINER_VERSION_HTTP} (${ENGINE_TAG})`;
    const MINER_SOFT_WSS = `${MINER_VERSION_WSS} (${ENGINE_TAG})`;
    const MINE_BATCH = 262144;
    const ua = encodeURIComponent(navigator.userAgent);
    const userEnc = encodeURIComponent(username);
    const keyEnc = encodeURIComponent(miner_key);
    const softEnc = encodeURIComponent(MINER_SOFT_HTTP);

    // Pacing floor: each HTTP cycle costs 2 requests, and the server allows
    // 60 requests/min per IP shared by all threads. threads * 2500ms keeps
    // the whole page at max 48 requests/min with headroom. WSS mode ignores
    // this — it uses one persistent connection.
    const paceFloorMs = threadCount * 2500;

    // Pre-allocated message buffer (40-char prefix + up to 10 nonce digits)
    let msgBuf = new Uint8Array(64);
    let prefixLen = 0;

    // Rolling hashrate: hashes / compute time (mining only, transport excluded)
    let totalHashes = 0;
    let totalMiningMs = 0;
    let lastRtt = 0;
    let lastDiff = 0;

    function log(msg) {
        console.log(`${getTime()} | CPU${workerVer}: ${msg}`);
    }

    function rollingHashrate() {
        if (totalHashes === 0) return 0;
        // Browsers quantize performance.now() (0.1–1ms), so tiny diff-5
        // shares solved in ~0.015ms on WASM SIMD can leave totalMiningMs < 1ms.
        // Never submit 0.00 H/s — the node rejects hashrate <= 0 as "Invalid data".
        const effectiveMs = Math.max(totalMiningMs, 0.1);
        return totalHashes / (effectiveMs / 1000);
    }

    function reportHashrate(extraMs) {
        if (totalHashes === 0) return;
        const computeMs = Math.max(totalMiningMs + (extraMs || 0), 0.1);
        const h = totalHashes / (computeMs / 1000);
        postMessage(`UpdateHashrate,${(computeMs / 1000).toFixed(3)},${h.toFixed(2)},${workerVer}`);
    }

    function reportPing() {
        // Main page computes (data[2] - data[3]) / 10 as ms, so send RTT * 10
        postMessage(`UpdateLog,,${Math.round(lastRtt * 10)},0`);
    }

    function reportStatus(transport) {
        postMessage(`UpdateStatus,${transport},${sha1.engine || 'js'}`);
    }

    // NOTE: UpdateLog message text must not contain commas — the main page
    // splits the message on them.
    function sendLog(text) {
        postMessage(`UpdateLog,${getTime()} | CPU${workerVer}: ${text}<br>,${Math.round(lastRtt * 10)},0`);
    }

    /**
     * Shared mining core used by both transports.
     * Mines SHA1(prefix + nonce) for nonce in [0, difficulty*100) until it
     * matches expectedHex. Reports live hashrate every 2s. Returns
     * { nonce, computeMs } WITHOUT a hashrate — the caller must add
     * computeMs to totalMiningMs BEFORE deriving any hashrate, otherwise
     * the current share's hashes are counted without their time (inflating
     * the report, which feeds back into Kolka difficulty).
     */
    function mineShare(prefix, expectedHex, difficulty) {
        const prefixBytes = stringToBytes(prefix);
        prefixLen = prefixBytes.length;
        const expectedH = hexToHashWords(expectedHex);

        const mineStart = performance.now();
        let lastReport = mineStart;
        const maxResult = difficulty * 100;

        if (prefixLen === 40 && typeof sha1.prepareJob === 'function') {
            sha1.prepareJob(prefixBytes, expectedH);
            let result = 0;
            while (result < maxResult) {
                const batch = Math.min(MINE_BATCH, maxResult - result);
                const found = sha1.mineRange(result, batch);
                if (found >= 0) {
                    totalHashes += (found - result) + 1;
                    return { nonce: found, computeMs: performance.now() - mineStart };
                }
                totalHashes += batch;
                result += batch;

                const now = performance.now();
                if (now - lastReport >= HASHRATE_REPORT_MS) {
                    lastReport = now;
                    reportHashrate(now - mineStart);
                    reportPing();
                }
            }
            return { nonce: -1, computeMs: performance.now() - mineStart };
        }

        // Legacy fallback for non-40-byte prefixes
        if (msgBuf.length < prefixLen + 12) msgBuf = new Uint8Array(prefixLen + 12);
        msgBuf.set(prefixBytes, 0);

        for (let result = 0; result < maxResult; result++) {
            const msgLen = writeDigits(msgBuf, prefixLen, result);
            totalHashes++;

            if (sha1.hashShortCompare(msgBuf, msgLen, expectedH)) {
                return { nonce: result, computeMs: performance.now() - mineStart };
            }

            if ((totalHashes & 0x3FF) === 0) {
                const now = performance.now();
                if (now - lastReport >= HASHRATE_REPORT_MS) {
                    lastReport = now;
                    reportHashrate(now - mineStart);
                    reportPing();
                }
            }
        }

        return { nonce: -1, computeMs: performance.now() - mineStart };
    }

    /* ------------------------------------------------------------------ */
    /* Transport 1: WSS bridge (DUCO-S1 over WebSocket frames)            */
    /* ------------------------------------------------------------------ */

    let jobSentAt = 0;

    function requestWssJob(ws) {
        jobSentAt = performance.now();
        // Pool protocol (PC Miner format): JOB,username,difficulty,mining_key,extra.
        // The key must accompany every job request — without it the server flags
        // the miner as "invalid mining key" and hides it from the wallet's miner list.
        ws.send(`JOB,${username},LOW,${miner_key},`);
    }

    /**
     * One WSS session. Resolves true when the session ended for a protocol
     * reason (don't retry), false when the connection failed (retry/fallback).
     */
    function wssSession() {
        return new Promise((resolve) => {
            let settled = false;
            let ws = null;
            const finish = (ended) => {
                if (settled) return;
                settled = true;
                if (ws) { try { ws.close(1000, 'session end'); } catch (e) { } }
                resolve(ended);
            };

            try {
                ws = new WebSocket(WSS_URL);
            } catch (e) {
                return finish(false);
            }

            const openTimeout = setTimeout(() => finish(false), WSS_OPEN_TIMEOUT_MS);

            ws.onopen = function () {
                clearTimeout(openTimeout);
                reportStatus('WSS');
                log(`Connected to pool via WSS bridge (${sha1.engine || 'js'})`);
                sendLog(`Connected via WSS bridge (${sha1.engine || 'js'})`);
            };

            ws.onmessage = function (event) {
                const msg = String(event.data);
                const parts = msg.split(',');

                // Version greeting — short numeric string, no comma
                if (parts.length === 1 && parts[0].length <= 10 && !isNaN(parseFloat(parts[0]))) {
                    log('Pool version: ' + msg);
                    requestWssJob(ws);
                    return;
                }

                // Job: prefix,expected,difficulty
                if (parts.length === 3 && parts[0].length === 40 && parts[1].length === 40) {
                    lastRtt = performance.now() - jobSentAt;
                    const difficulty = parseInt(parts[2], 10);
                    lastDiff = difficulty;
                    postMessage(`UpdateDiff,${difficulty},${workerVer}`);

                    const m = mineShare(parts[0], parts[1], difficulty);

                    // Account the time BEFORE deriving the hashrate
                    totalMiningMs += m.computeMs;
                    if (m.nonce < 0) {
                        log(`No nonce found below ${maxResultOf(difficulty)} — requesting a new job`);
                        requestWssJob(ws);
                        return;
                    }

                    ws.send(`${m.nonce},${rollingHashrate().toFixed(2)},${MINER_SOFT_WSS},${rigid},${CHIP_ID},${wallet_id}`);
                    return; // feedback arrives as the next message
                }

                // Feedback
                if (parts[0] === 'GOOD') {
                    postMessage('GoodShare');
                    reportHashrate(0);
                    reportPing();
                    sendLog(`Share accepted at diff ${lastDiff} (${(rollingHashrate() / 1e6).toFixed(2)} MH/s)`);
                    requestWssJob(ws);
                    return;
                }
                if (parts[0] === 'BAD') {
                    const reason = parts.slice(1).join(' ').trim() || 'Rejected by node';
                    postMessage(`BadShare,${reason}`);
                    reportHashrate(0);
                    reportPing();
                    sendLog(`Share rejected at diff ${lastDiff} (${reason})`);
                    requestWssJob(ws);
                    return;
                }
                if (parts[0] === 'ERR') {
                    const reason = parts.slice(1).join(' ').trim() || 'Stale share';
                    postMessage(`BadShare,${reason}`);
                    reportHashrate(0);
                    reportPing();
                    sendLog(`Share rejected at diff ${lastDiff} (${reason})`);
                    requestWssJob(ws);
                    return;
                }

                if (msg.includes("doesn't exist")) {
                    log('User not found!');
                    postMessage('Error');
                    finish(true);
                    return;
                }
                if (msg.includes('Too many workers')) {
                    log('Too many workers connected');
                    postMessage('Error');
                    finish(true);
                    return;
                }

                log('Pool message: ' + msg.substring(0, 80));
            };

            ws.onclose = function () {
                clearTimeout(openTimeout);
                finish(false);
            };
            ws.onerror = function () {
                clearTimeout(openTimeout);
                finish(false);
            };
        });
    }

    function maxResultOf(difficulty) {
        return difficulty * 100;
    }

    /* ------------------------------------------------------------------ */
    /* Transport 2: legacy_job HTTP (fallback)                            */
    /* ------------------------------------------------------------------ */

    async function fetchJob() {
        const t0 = performance.now();
        const r = await fetch(`${API_PATH}?u=${userEnc}&i=${ua}&nocache=${Date.now()}`);
        const text = await r.text();
        lastRtt = performance.now() - t0;
        return { status: r.status, text: text };
    }

    async function submitShare(nonce, expected) {
        const t0 = performance.now();
        const r = await fetch(
            `${API_PATH}?u=${userEnc}&r=${nonce}&k=${keyEnc}&s=${softEnc}` +
            `&j=${expected}&i=${ua}` +
            `&h=${rollingHashrate().toFixed(2)}&b=${(shareComputeMs / 1000).toFixed(3)}` +
            `&nocache=${Date.now()}`,
            { method: 'POST' });
        const text = await r.text();
        lastRtt = performance.now() - t0;
        return { status: r.status, text: text };
    }

    let shareComputeMs = 0;

    async function miningLoop(untilMs) {
        let backoffMs = 0;
        reportStatus('HTTP');

        while (!untilMs || Date.now() < untilMs) {
            const cycleStart = performance.now();

            try {
                const job = await fetchJob();
                backoffMs = 0;

                if (job.status === 429) {
                    log('Rate limited by the server — backing off 30s');
                    sendLog('Rate limited — waiting 30s');
                    await sleep(RATE_LIMIT_BACKOFF_MS);
                    continue;
                }

                const jobText = job.text.trim();

                if (jobText.includes('"success":false')) {
                    if (jobText.includes("doesn't exist")) {
                        log('User not found!');
                        postMessage('Error');
                        return;
                    }
                    log('Server error: ' + jobText.substring(0, 100));
                    sendLog('Server error — retrying');
                    await sleep(2000);
                    continue;
                }

                const jobParts = jobText.split(',');
                if (jobParts.length !== 3 || jobParts[0].length !== 40 || jobParts[1].length !== 40) {
                    log('Unexpected job format: ' + jobText.substring(0, 100));
                    sendLog('Unexpected server response — retrying');
                    await sleep(2000);
                    continue;
                }

                const prefix = jobParts[0];
                const expected = jobParts[1];
                const difficulty = parseInt(jobParts[2], 10);
                lastDiff = difficulty;
                postMessage(`UpdateDiff,${difficulty},${workerVer}`);

                const m = mineShare(prefix, expected, difficulty);
                shareComputeMs = m.computeMs;
                totalMiningMs += m.computeMs;

                if (m.nonce < 0) {
                    log(`No nonce found below ${maxResultOf(difficulty)} — requesting a new job`);
                    continue;
                }

                // Submit with retry on rate limiting (the job stays valid)
                let feedback = '';
                let submitStatus = 0;
                for (let attempt = 0; attempt < 3; attempt++) {
                    const sub = await submitShare(m.nonce, expected);
                    submitStatus = sub.status;
                    feedback = sub.text.trim();
                    if (submitStatus !== 429) break;
                    log('Rate limited while submitting — waiting 30s');
                    await sleep(RATE_LIMIT_BACKOFF_MS);
                }

                if (feedback === 'GOOD') {
                    postMessage('GoodShare');
                    sendLog(`Share accepted — nonce ${m.nonce} at diff ${difficulty} (${(rollingHashrate() / 1e6).toFixed(2)} MH/s)`);
                } else if (feedback === 'BAD' || feedback.startsWith('BAD,')) {
                    const reason = feedback.indexOf(',') >= 0 ? feedback.slice(feedback.indexOf(',') + 1).replace(/,/g, ' ').trim() || 'Rejected by node' : 'Rejected by node';
                    postMessage(`BadShare,${reason}`);
                    sendLog(`Share rejected — nonce ${m.nonce} at diff ${difficulty} (${reason})`);
                } else if (feedback === 'ERR' || feedback.startsWith('ERR,')) {
                    const reason = feedback.indexOf(',') >= 0 ? feedback.slice(feedback.indexOf(',') + 1).replace(/,/g, ' ').trim() || 'Stale share' : 'Stale share';
                    postMessage(`BadShare,${reason}`);
                    sendLog(`Share rejected — nonce ${m.nonce} at diff ${difficulty} (${reason})`);
                } else if (feedback.includes("doesn't exist")) {
                    log('User not found!');
                    postMessage('Error');
                    return;
                } else {
                    log('Unexpected submit response: ' + feedback.substring(0, 100));
                }

                reportHashrate(0);
                reportPing();

            } catch (err) {
                const reason = err && err.message ? err.message : String(err);
                log('Network error: ' + reason + ' — retrying');
                sendLog('Connection error — retrying');
                backoffMs = backoffMs ? Math.min(backoffMs * 2, MAX_BACKOFF_MS) : 5000;
                await sleep(backoffMs);
            }

            // Pacing: hold the whole page under the server request limit
            const elapsed = performance.now() - cycleStart;
            const waitMs = paceFloorMs - elapsed;
            if (waitMs > 0) await sleep(waitMs);
        }
    }

    /* ------------------------------------------------------------------ */
    /* Session start: try the WSS bridge first, fall back to HTTP          */
    /* ------------------------------------------------------------------ */

    (async function () {
        while (true) {
            for (let attempt = 1; attempt <= WSS_MAX_ATTEMPTS; attempt++) {
                log(`Trying WSS bridge (attempt ${attempt}/${WSS_MAX_ATTEMPTS})`);
                const ended = await wssSession();
                if (ended) return; // protocol-level end (e.g. user not found) — no fallback
                if (attempt < WSS_MAX_ATTEMPTS) await sleep(WSS_RETRY_DELAY_MS);
            }
            const retryDelay = WSS_RECOVERY_MS + Math.floor(Math.random() * 60000);
            log(`WSS bridge unavailable — falling back to HTTP for ${Math.round(retryDelay / 1000)}s`);
            sendLog('WSS unavailable — using HTTP mode (will retry WSS)');
            await miningLoop(Date.now() + retryDelay);
            log('HTTP fallback window elapsed — retrying WSS bridge');
        }
    })();
};
