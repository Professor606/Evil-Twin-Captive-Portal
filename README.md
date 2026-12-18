# Evil Twin Captive Portal

> **DISCLAIMER**: This project is for **educational and authorized security testing purposes only**. Operating rogue access points or captive portals against networks or devices you do not own or have explicit written permission to test is illegal and unethical. The authors assume no responsibility for misuse.

This project implements a lab captive portal server built with Express.js that verifies submitted WPA2 passphrases against a captured `wifi.hc22000` handshake using `hashcat`, paired with hardened `hostapd` and `dnsmasq` setup scripts for Linux lab environments.

## Prerequisites (Live Linux Lab Only)

1. **Wi-Fi Handshake File**: Place a valid, authorized WPA handshake capture named `wifi.hc22000` in the project root.
2. **Wireless Adapter**: A Wi-Fi adapter supporting **AP (Master) Mode**.
3. **OS**: Linux (Kali Linux, Ubuntu, etc.).
4. **System Packages**: `hostapd`, `dnsmasq`, `hashcat`, `node` (>= 18), `npm`, `ip`, `iw`, `iptables`, `sysctl`.

> Note: You do **not** need Linux, wireless hardware, or `hashcat` to run the syntax checks and automated test suite on Windows.

## Running Automated Verification (Windows / Linux)

```bash
npm ci --ignore-scripts
npm run check
npm test
```

The test suite (`test/server.test.js`) uses Node's built-in `node:test` runner and a mocked verifier to test:
- HTTP security headers (`CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, disabled `X-Powered-By`)
- Input validation (missing/malformed JSON, type checks, WPA2 8–63 length bounds, `\r`/`\n`/`\0` injection blocking)
- Verification flow, caching, and proper `500` handling on verifier failures
- Per-IP rate limiting (`429` + `Retry-After`) and concurrency capping (`503`)
- ANSI/CRLF log sanitization and header allowlisting
- Safe `hashcat` argv construction (no shell interpolation)
- LF line endings, trailing newlines, and static safety checks for `start.sh`, `hostapd.conf`, `dnsmasq.conf`, and `public/`

On Linux, you can also validate the shell script without root or modifying network state:

```bash
bash -n start.sh
shellcheck start.sh
./start.sh --check
```

## Live Lab Usage (Linux)

1. Place your authorized `wifi.hc22000` handshake in the project root.
2. Run:
   ```bash
   sudo ./start.sh
   ```
3. Follow the prompts to pick an SSID (1–32 bytes) and wireless interface.
   - `start.sh` renders `hostapd.conf` and `dnsmasq.conf` into a temporary `0700` runtime directory so tracked repository files remain clean.
   - Original `net.ipv4.ip_forward` is saved and restored on exit.
   - `hostapd` and `dnsmasq` logs are captured inside the runtime directory and tailed if either daemon fails.
4. Press **Ctrl+C** to stop services and restore network state.

## Environment Variables (`server.js`)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `3000` | HTTP port to listen on |
| `HOST` | `0.0.0.0` | Network interface address to bind |
| `DATA_DIR` | project root | Directory containing `wifi.hc22000`, `server.log`, and `CorrectPassword.txt` |
| `SIMULATE_DELAY_MS` | `1000` | Optional artificial verification delay in milliseconds |
| `HASHCAT_TIMEOUT_MS` | `15000` | Timeout per `hashcat` invocation in milliseconds |
| `RATE_LIMIT_WINDOW_MS` | `60000` | Sliding window duration for per-IP rate limiting |
| `RATE_LIMIT_MAX` | `10` | Max `POST /log-data` attempts per IP per window |
| `MAX_CONCURRENT_CHECKS` | `2` | Max simultaneous `hashcat` processes |
| `LOG_MASK_PASSWORDS` | `false` | Set `true` to redact plaintext passwords in console output |

## Security Hardening Summary

- **No shell injection**: `server.js` invokes `hashcat` via `execFile` with an argument array, timeout, and explicit exit-code handling (`0` = match, `1` = mismatch, other = `500` error).
- **Safe temporary files**: Candidate files are created in a `0700` temp directory using `crypto.randomUUID()` with `0600` permissions and guaranteed `finally` cleanup.
- **Input & DoS protection**: Strict `8–63` char WPA2 validation, control-character blocking (prevents wordlist line injection), `16kb` body limits, per-IP rate limiting, and concurrency capping.
- **Log hygiene**: ANSI/control-character sanitization and strict header allowlisting (drops `Authorization`, `Cookie`, etc.).
- **Safe AP script**: `start.sh` uses `set -euo pipefail`, no `sed -i` mutation/injection, idempotent `EXIT INT TERM` cleanup, and `--check` dry-run validation.

## Detection & Mitigation (Defensive Notes)

Understanding how evil twin captive portals operate helps defenders harden wireless networks:

- **Upgrade to WPA3-SAE & PMF (802.11w)**: Protects management frames against deauthentication/spoofing and eliminates offline dictionary attacks on captured 4-way handshakes.
- **Use Enterprise Auth (802.1X / EAP-TLS)**: Certificate-based authentication prevents users from entering shared passphrases into rogue portals.
- **Deploy WIDS/WIPS**: Monitor for duplicate SSIDs, unexpected BSSIDs/channels, beacon anomalies, and deauthentication spikes.
- **Educate Users**: Legitimate Wi-Fi reconnects rarely trigger browser captive portals requesting a WPA passphrase; verify TLS warnings and network prompts.

### Authorized Testing Checklist

- Written authorization and defined scope (SSIDs, channels, time window, RF isolation)
- Isolated test devices only (no bystander clients or production infrastructure)
- Secure handling and deletion of all captured handshakes and logs after testing

## Project Structure

- `server.js`: Hardened Express 5 verification server (also exports `createApp` for testing)
- `public/`: Captive portal HTML/CSS/JS frontend (already included)
- `start.sh`: Hardened Linux AP & captive portal launcher (`--check` supported)
- `hostapd.conf` / `dnsmasq.conf`: Network templates rendered into temp runtime configs
- `test/server.test.js`: Cross-platform offline automated test suite
- `.github/workflows/ci.yml`: CI checks for Node (Ubuntu/Windows) and `start.sh` (`bash -n`/`shellcheck`)
- `wifi.hc22000`: Authorized target handshake capture (gitignored, user-supplied)
