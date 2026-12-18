'use strict';

const { describe, it, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

const {
    createApp,
    buildHashcatArgs,
    validatePassword,
    sanitizeForLog,
    filterHeaders
} = require('../server');

const ROOT_DIR = path.resolve(__dirname, '..');
const SILENT_LOGGER = { log: () => {}, error: () => {} };

const tempDirs = [];
const activeServers = [];

async function makeTempDir() {
    const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'etcp-test-'));
    tempDirs.push(dir);
    return dir;
}

async function startTestServer(options = {}) {
    const dataDir = options.baseDir || await makeTempDir();
    const { app, config } = createApp({
        baseDir: dataDir,
        logFilePath: path.join(dataDir, 'server.log'),
        correctPassPath: path.join(dataDir, 'CorrectPassword.txt'),
        handshakeFile: path.join(dataDir, 'wifi.hc22000'),
        simulateDelayMs: 0,
        logger: SILENT_LOGGER,
        ...options
    });

    const server = await new Promise((resolve) => {
        const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    activeServers.push(server);
    const { port } = server.address();
    return {
        url: `http://127.0.0.1:${port}`,
        config,
        dataDir,
        server
    };
}

afterEach(async () => {
    while (activeServers.length > 0) {
        const server = activeServers.pop();
        await new Promise((resolve) => server.close(() => resolve()));
    }
    while (tempDirs.length > 0) {
        const dir = tempDirs.pop();
        await fsp.rm(dir, { recursive: true, force: true });
    }
});

describe('Unit helpers', () => {
    it('validatePassword accepts valid WPA2 passphrases and preserves spaces', () => {
        const res = validatePassword({ wifipassword: '  secret12  ' });
        assert.equal(res.valid, true);
        assert.equal(res.password, '  secret12  ');
    });

    it('validatePassword rejects missing body, non-strings, >63 chars, <8 chars, and control chars', () => {
        assert.equal(validatePassword(undefined).status, 400);
        assert.equal(validatePassword([]).status, 400);
        assert.equal(validatePassword({ wifipassword: 12345678 }).status, 400);
        assert.equal(validatePassword({ wifipassword: 'short' }).status, 401);
        assert.equal(validatePassword({ wifipassword: 'a'.repeat(64) }).status, 400);
        assert.equal(validatePassword({ wifipassword: 'validpass\ninjected' }).status, 400);
        assert.equal(validatePassword({ wifipassword: 'validpass\rinjected' }).status, 400);
        assert.equal(validatePassword({ wifipassword: 'validpass\0injected' }).status, 400);
    });

    it('sanitizeForLog strips ANSI escape sequences and control characters', () => {
        const dirty = '\x1b[31mred\x1b[0m\r\nforged\x07line';
        const clean = sanitizeForLog(dirty);
        assert.ok(!clean.includes('\x1b'));
        assert.ok(!clean.includes('\r'));
        assert.ok(!clean.includes('\n'));
        assert.ok(!clean.includes('\x07'));
        assert.match(clean, /red/);
        assert.match(clean, /forged/);
    });

    it('filterHeaders allowlists safe headers and drops sensitive ones', () => {
        const filtered = filterHeaders({
            'user-agent': 'TestBrowser/1.0',
            'accept-language': 'en-US',
            authorization: 'Bearer super-secret',
            cookie: 'session=abc123',
            'x-custom-secret': 'nope'
        });
        assert.equal(filtered['user-agent'], 'TestBrowser/1.0');
        assert.equal(filtered['accept-language'], 'en-US');
        assert.equal(filtered.authorization, undefined);
        assert.equal(filtered.cookie, undefined);
        assert.equal(filtered['x-custom-secret'], undefined);
    });

    it('buildHashcatArgs safely passes paths with spaces and special chars as argv entries', () => {
        const hs = '/tmp/my lab; $(whoami)/wifi.hc22000';
        const wl = '/tmp/pass dir/passwd.txt';
        const out = '/tmp/out dir/status.txt';
        const args = buildHashcatArgs(hs, wl, out);
        assert.deepEqual(args, [
            '-m', '22000',
            '-a', '0',
            hs,
            wl,
            '--outfile', out,
            '--outfile-format', '2',
            '--potfile-disable'
        ]);
    });
});

describe('HTTP server security & behavior (mocked verifier)', () => {
    it('sets security headers and disables X-Powered-By', async () => {
        const { url } = await startTestServer();
        const res = await fetch(`${url}/health`);
        assert.equal(res.status, 200);
        assert.equal(res.headers.get('x-powered-by'), null);
        assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
        assert.equal(res.headers.get('x-frame-options'), 'DENY');
        assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
        assert.equal(res.headers.get('cache-control'), 'no-store');
        assert.ok(res.headers.get('content-security-policy')?.includes("default-src 'self'"));
        assert.ok(res.headers.get('permissions-policy'));

        const body = await res.json();
        assert.equal(body.status, 'ok');
    });

    it('serves /signin and redirects unknown routes with temporary 302', async () => {
        const { url } = await startTestServer();
        const signin = await fetch(`${url}/signin`);
        assert.equal(signin.status, 200);
        const html = await signin.text();
        assert.ok(html.includes('id="login-form"'));

        const redir = await fetch(`${url}/unknown-probe-path`, { redirect: 'manual' });
        assert.equal(redir.status, 302);
        assert.equal(redir.headers.get('location'), '/signin');
    });

    it('rejects malformed JSON and invalid payloads without invoking verifier', async () => {
        let called = 0;
        const { url } = await startTestServer({
            verifier: async () => {
                called += 1;
                return { matched: false };
            }
        });

        const badJson = await fetch(`${url}/log-data`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: '{not-valid-json'
        });
        assert.equal(badJson.status, 400);

        const noBody = await fetch(`${url}/log-data`, { method: 'POST' });
        assert.equal(noBody.status, 400);

        const newlineAttempt = await fetch(`${url}/log-data`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ wifipassword: 'password1\npassword2' })
        });
        assert.equal(newlineAttempt.status, 400);

        const tooLong = await fetch(`${url}/log-data`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ wifipassword: 'x'.repeat(64) })
        });
        assert.equal(tooLong.status, 400);

        const tooShort = await fetch(`${url}/log-data`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ wifipassword: 'short' })
        });
        assert.equal(tooShort.status, 401);

        assert.equal(called, 0);
    });

    it('verifies passwords, caches match, and distinguishes verifier errors (500)', async () => {
        let verifierCalls = 0;
        const { url, config } = await startTestServer({
            verifier: async (password) => {
                verifierCalls += 1;
                if (password === 'trigger-error') {
                    throw new Error('simulated hashcat failure');
                }
                return { matched: password === 'CorrectPass99' };
            }
        });

        // Wrong password -> 401
        const wrongRes = await fetch(`${url}/log-data`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Authorization: 'Bearer do-not-log',
                Cookie: 'sid=do-not-log'
            },
            body: JSON.stringify({ wifipassword: 'WrongPassword1' })
        });
        assert.equal(wrongRes.status, 401);
        assert.equal(verifierCalls, 1);

        // Verifier crash -> 500 (not 401)
        const errRes = await fetch(`${url}/log-data`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ wifipassword: 'trigger-error' })
        });
        assert.equal(errRes.status, 500);
        assert.equal(verifierCalls, 2);

        // Correct password -> 200 and cached
        const okRes = await fetch(`${url}/log-data`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ wifipassword: 'CorrectPass99' })
        });
        assert.equal(okRes.status, 200);
        assert.equal(verifierCalls, 3);

        // Repeat correct password -> served from cache (verifier not called again)
        const cachedRes = await fetch(`${url}/log-data`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ wifipassword: 'CorrectPass99' })
        });
        assert.equal(cachedRes.status, 200);
        assert.equal(verifierCalls, 3);

        // Verify JSONL log omits sensitive headers
        const logContent = await fsp.readFile(config.logFilePath, 'utf8');
        const entries = logContent.trim().split('\n').map((line) => JSON.parse(line));
        assert.equal(entries.length, 4);
        assert.ok(!logContent.includes('do-not-log'));
        assert.equal(entries[3].CachedPassword, true);
    });

    it('enforces per-IP rate limiting with 429 and Retry-After', async () => {
        const { url } = await startTestServer({
            rateLimitMax: 2,
            rateLimitWindowMs: 60000,
            verifier: async () => ({ matched: false })
        });

        for (let i = 0; i < 2; i++) {
            const res = await fetch(`${url}/log-data`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ wifipassword: 'WrongPassword1' })
            });
            assert.equal(res.status, 401);
        }

        const limited = await fetch(`${url}/log-data`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ wifipassword: 'WrongPassword1' })
        });
        assert.equal(limited.status, 429);
        assert.ok(Number(limited.headers.get('retry-after')) >= 1);
    });

    it('enforces maxConcurrentChecks with 503', async () => {
        let releaseFirst;
        const firstGate = new Promise((resolve) => {
            releaseFirst = resolve;
        });

        const { url } = await startTestServer({
            maxConcurrentChecks: 1,
            rateLimitMax: 10,
            verifier: async () => {
                await firstGate;
                return { matched: false };
            }
        });

        const firstPromise = fetch(`${url}/log-data`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ wifipassword: 'WrongPassword1' })
        });

        // Give the first request a tick to enter the verifier
        await new Promise((resolve) => setTimeout(resolve, 40));

        const busyRes = await fetch(`${url}/log-data`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ wifipassword: 'WrongPassword2' })
        });
        assert.equal(busyRes.status, 503);
        assert.ok(busyRes.headers.get('retry-after'));

        releaseFirst();
        const firstRes = await firstPromise;
        assert.equal(firstRes.status, 401);
    });
});

describe('Static security & cross-platform config checks', () => {
    it('Linux script and config files use LF line endings and end with newline', () => {
        for (const relPath of ['start.sh', 'hostapd.conf', 'dnsmasq.conf']) {
            const content = fs.readFileSync(path.join(ROOT_DIR, relPath), 'utf8');
            assert.ok(!content.includes('\r'), `${relPath} must not contain CRLF line endings`);
            assert.ok(content.endsWith('\n'), `${relPath} must end with a newline`);
        }
    });

    it('start.sh includes strict mode, cleanup trap, --check flag, and avoids sed -i', () => {
        const script = fs.readFileSync(path.join(ROOT_DIR, 'start.sh'), 'utf8');
        assert.ok(script.includes('set -euo pipefail'));
        assert.ok(script.includes('trap cleanup EXIT INT TERM'));
        assert.ok(script.includes('--check'));
        assert.ok(!script.includes('sed -i'), 'start.sh must not mutate configs with sed -i');
    });

    it('dnsmasq.conf includes bind-interfaces and no-resolv', () => {
        const dnsmasq = fs.readFileSync(path.join(ROOT_DIR, 'dnsmasq.conf'), 'utf8');
        assert.ok(dnsmasq.includes('bind-interfaces'));
        assert.ok(dnsmasq.includes('no-resolv'));
    });

    it('server.js uses execFile/execFileSync and does not call shell exec/execSync', () => {
        const serverSource = fs.readFileSync(path.join(ROOT_DIR, 'server.js'), 'utf8');
        assert.ok(serverSource.includes('execFile('));
        assert.ok(!/\bexec\s*\(/.test(serverSource), 'server.js must not call shell exec()');
        assert.ok(!/\bexecSync\s*\(/.test(serverSource), 'server.js must not call shell execSync()');
    });

    it('public frontend files include validation and accessibility attributes', () => {
        const html = fs.readFileSync(path.join(ROOT_DIR, 'public', 'index.html'), 'utf8');
        const js = fs.readFileSync(path.join(ROOT_DIR, 'public', 'script.js'), 'utf8');
        const css = fs.readFileSync(path.join(ROOT_DIR, 'public', 'style.css'), 'utf8');

        assert.ok(html.includes('maxlength="63"'));
        assert.ok(html.includes('autocomplete="off"'));
        assert.ok(html.includes('aria-live="polite"'));
        assert.ok(js.includes('parseResponseBody'));
        assert.ok(css.includes('min-height: 100dvh'));
        assert.ok(css.includes(':focus-visible'));
    });
});
