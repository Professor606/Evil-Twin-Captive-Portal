#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# Default Configuration
INTERFACE="${INTERFACE:-wlan0}"
GATEWAY_IP="${GATEWAY_IP:-10.0.0.1}"
PORTAL_PORT="${PORTAL_PORT:-3000}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOSTAPD_TEMPLATE="${SCRIPT_DIR}/hostapd.conf"
DNSMASQ_TEMPLATE="${SCRIPT_DIR}/dnsmasq.conf"
HANDSHAKE_FILE="${SCRIPT_DIR}/wifi.hc22000"

# Runtime state (initialized for safe cleanup under set -u)
DRY_RUN=0
CLEANUP_DONE=0
RUNTIME_DIR=""
HOSTAPD_PID=""
DNSMASQ_PID=""
NODE_PID=""
ORIG_IP_FORWARD=""
IP_ADDED=0
IPTABLES_ADDED=0
IFACE_TOUCHED=0
SSID="${SSID:-WiFi}"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log() {
    echo -e "${GREEN}[+]${NC} $1"
}

warn() {
    echo -e "${YELLOW}[!]${NC} $1" >&2
}

error() {
    echo -e "${RED}[ERROR]${NC} $1" >&2
    exit 1
}

usage() {
    cat <<'EOF'
Usage: ./start.sh [--check] [--help]

Options:
  --check, --dry-run   Validate dependencies, templates, and handshake file
                       without modifying network settings or requiring root.
  --help, -h           Show this help message.
EOF
}

# Parse arguments
while [[ $# -gt 0 ]]; do
    case "$1" in
        --check|--dry-run)
            DRY_RUN=1
            shift
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            error "Unknown option: $1 (use --help for usage)"
            ;;
    esac
done

# Validate interface name format (Linux IFNAMSIZ max 15 chars)
validate_interface_name() {
    local iface="$1"
    if [[ ! "$iface" =~ ^[a-zA-Z0-9._-]{1,15}$ ]]; then
        error "Invalid interface name: '$iface'"
    fi
}

# Validate SSID (IEEE 802.11: 1-32 bytes, no control characters)
validate_ssid() {
    local ssid="$1"
    local byte_len
    byte_len="$(LC_ALL=C printf '%s' "$ssid" | wc -c | tr -d ' ')"
    if [[ "$byte_len" -lt 1 || "$byte_len" -gt 32 ]]; then
        error "SSID must be between 1 and 32 bytes (got ${byte_len})."
    fi
    if printf '%s' "$ssid" | grep -q '[[:cntrl:]]'; then
        error "SSID must not contain control characters or newlines."
    fi
}

# Safely render template configs without sed (prevents delimiter/escape injection)
render_hostapd_conf() {
    local template="$1"
    local output="$2"
    local iface="$3"
    local ssid="$4"

    : > "$output"
    while IFS= read -r line || [[ -n "$line" ]]; do
        case "$line" in
            interface=*|ssid=*) continue ;;
            *) printf '%s\n' "$line" >> "$output" ;;
        esac
    done < "$template"
    printf 'interface=%s\n' "$iface" >> "$output"
    printf 'ssid=%s\n' "$ssid" >> "$output"
}

render_dnsmasq_conf() {
    local template="$1"
    local output="$2"
    local iface="$3"

    : > "$output"
    while IFS= read -r line || [[ -n "$line" ]]; do
        case "$line" in
            interface=*) continue ;;
            *) printf '%s\n' "$line" >> "$output" ;;
        esac
    done < "$template"
    printf 'interface=%s\n' "$iface" >> "$output"
}

# Safe, idempotent cleanup trap
cleanup() {
    local exit_code=$?
    if [[ "$CLEANUP_DONE" -eq 1 ]]; then
        return
    fi
    CLEANUP_DONE=1

    if [[ "$DRY_RUN" -eq 1 ]]; then
        if [[ -n "$RUNTIME_DIR" && -d "$RUNTIME_DIR" ]]; then
            rm -rf "$RUNTIME_DIR"
        fi
        exit "$exit_code"
    fi

    # Skip network teardown messages if nothing was started or modified
    if [[ -z "$HOSTAPD_PID" && -z "$DNSMASQ_PID" && -z "$NODE_PID" && "$IP_ADDED" -eq 0 && "$IPTABLES_ADDED" -eq 0 && -z "$ORIG_IP_FORWARD" && "$IFACE_TOUCHED" -eq 0 ]]; then
        if [[ -n "$RUNTIME_DIR" && -d "$RUNTIME_DIR" ]]; then
            rm -rf "$RUNTIME_DIR"
        fi
        exit "$exit_code"
    fi

    echo ""
    warn "Stopping services and restoring network state..."

    if [[ -n "$NODE_PID" ]] && kill -0 "$NODE_PID" 2>/dev/null; then
        kill "$NODE_PID" 2>/dev/null || true
        wait "$NODE_PID" 2>/dev/null || true
        log "Stopped Node.js server"
    fi

    if [[ -n "$DNSMASQ_PID" ]] && kill -0 "$DNSMASQ_PID" 2>/dev/null; then
        kill "$DNSMASQ_PID" 2>/dev/null || true
        wait "$DNSMASQ_PID" 2>/dev/null || true
        log "Stopped dnsmasq"
    fi

    if [[ -n "$HOSTAPD_PID" ]] && kill -0 "$HOSTAPD_PID" 2>/dev/null; then
        kill "$HOSTAPD_PID" 2>/dev/null || true
        wait "$HOSTAPD_PID" 2>/dev/null || true
        log "Stopped hostapd"
    fi

    if [[ "$IPTABLES_ADDED" -eq 1 ]]; then
        iptables -t nat -D PREROUTING -i "$INTERFACE" -p tcp --dport 80 -j REDIRECT --to-port "$PORTAL_PORT" 2>/dev/null || true
        log "Removed iptables redirect rule"
    fi

    if [[ "$IP_ADDED" -eq 1 ]]; then
        ip addr del "${GATEWAY_IP}/24" dev "$INTERFACE" 2>/dev/null || true
        log "Removed IP ${GATEWAY_IP}/24 from $INTERFACE"
    fi

    if [[ -n "$ORIG_IP_FORWARD" ]]; then
        sysctl -w "net.ipv4.ip_forward=${ORIG_IP_FORWARD}" > /dev/null 2>&1 || true
        log "Restored net.ipv4.ip_forward=${ORIG_IP_FORWARD}"
    fi

    if [[ "$IFACE_TOUCHED" -eq 1 ]]; then
        ip link set "$INTERFACE" down 2>/dev/null || true
        log "Interface $INTERFACE set to down"
    fi

    if [[ -n "$RUNTIME_DIR" && -d "$RUNTIME_DIR" ]]; then
        rm -rf "$RUNTIME_DIR"
        log "Removed temporary runtime directory"
    fi

    log "Cleanup complete."
    exit "$exit_code"
}

trap cleanup EXIT INT TERM

# 1. Dependency Check
DEPS=("hostapd" "dnsmasq" "node" "npm" "hashcat" "ip" "iw" "iptables" "sysctl")
MISSING_DEPS=()

log "Checking required dependencies..."
for dep in "${DEPS[@]}"; do
    if ! command -v "$dep" >/dev/null 2>&1; then
        MISSING_DEPS+=("$dep")
    fi
done

if [[ ! -f "$HOSTAPD_TEMPLATE" ]]; then
    error "Missing template file: $HOSTAPD_TEMPLATE"
fi
if [[ ! -f "$DNSMASQ_TEMPLATE" ]]; then
    error "Missing template file: $DNSMASQ_TEMPLATE"
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
    if [[ ${#MISSING_DEPS[@]} -gt 0 ]]; then
        warn "Missing dependencies: ${MISSING_DEPS[*]}"
    else
        log "All required system dependencies found."
    fi
    if [[ -f "$HANDSHAKE_FILE" ]]; then
        log "Handshake file found: $HANDSHAKE_FILE"
    else
        warn "Handshake file not found: $HANDSHAKE_FILE (required before live run)"
    fi
    validate_interface_name "$INTERFACE"
    validate_ssid "$SSID"
    RUNTIME_DIR="$(mktemp -d -t etcp-check-XXXXXX)"
    chmod 700 "$RUNTIME_DIR"
    render_hostapd_conf "$HOSTAPD_TEMPLATE" "${RUNTIME_DIR}/hostapd.conf" "$INTERFACE" "$SSID"
    render_dnsmasq_conf "$DNSMASQ_TEMPLATE" "${RUNTIME_DIR}/dnsmasq.conf" "$INTERFACE"
    log "Dry-run complete: templates rendered safely without modifying repo files or network state."
    exit 0
fi

# Require root only for live mode
if [[ "${EUID}" -ne 0 ]]; then
    error "Please run as root (sudo ./start.sh). Use --check for non-root validation."
fi

# Verify handshake file before changing any network state
if [[ ! -f "$HANDSHAKE_FILE" ]]; then
    error "Required handshake file not found: $HANDSHAKE_FILE"
fi

if [[ ${#MISSING_DEPS[@]} -gt 0 ]]; then
    warn "Missing dependencies: ${MISSING_DEPS[*]}"
    error "Please install missing packages before running this script."
fi

# 2. Configure SSID
log "Configure Network Name (SSID) to broadcast:"
read -r -p "Enter SSID name (default: 'WiFi'): " USER_SSID
SSID="${USER_SSID:-WiFi}"
validate_ssid "$SSID"
log "Using SSID: '$SSID'"

# 3. Interface Selection
if ! ip link show "$INTERFACE" >/dev/null 2>&1; then
    warn "Default interface '$INTERFACE' not found."
    echo "Available wireless interfaces:"
    iw dev | awk '/Interface/ {print $2}' || true
    read -r -p "Enter your wireless interface name: " USER_IFACE
    if [[ -z "$USER_IFACE" ]]; then
        error "No interface provided."
    fi
    INTERFACE="$USER_IFACE"
fi
validate_interface_name "$INTERFACE"
if ! ip link show "$INTERFACE" >/dev/null 2>&1; then
    error "Interface '$INTERFACE' does not exist."
fi
log "Using interface: $INTERFACE"

# Warn about potentially conflicting services without blindly killing them
if command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet NetworkManager 2>/dev/null; then
        warn "NetworkManager is active. It may interfere with hostapd on '$INTERFACE' unless unmanaged."
    fi
    if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
        warn "systemd-resolved is active on port 53. Ensure dnsmasq uses 'bind-interfaces' (included in template)."
    fi
fi

# 4. Generate temporary runtime configs (do NOT mutate tracked repo files)
RUNTIME_DIR="$(mktemp -d -t etcp-XXXXXX)"
chmod 700 "$RUNTIME_DIR"
RUNTIME_HOSTAPD="${RUNTIME_DIR}/hostapd.conf"
RUNTIME_DNSMASQ="${RUNTIME_DIR}/dnsmasq.conf"
HOSTAPD_LOG="${RUNTIME_DIR}/hostapd.log"
DNSMASQ_LOG="${RUNTIME_DIR}/dnsmasq.log"

log "Rendering temporary configs in $RUNTIME_DIR..."
render_hostapd_conf "$HOSTAPD_TEMPLATE" "$RUNTIME_HOSTAPD" "$INTERFACE" "$SSID"
render_dnsmasq_conf "$DNSMASQ_TEMPLATE" "$RUNTIME_DNSMASQ" "$INTERFACE"

# 5. Network Setup
log "Setting up network on $INTERFACE..."
ORIG_IP_FORWARD="$(sysctl -n net.ipv4.ip_forward)"
IFACE_TOUCHED=1
ip link set "$INTERFACE" down
ip addr flush dev "$INTERFACE"
ip addr add "${GATEWAY_IP}/24" dev "$INTERFACE"
IP_ADDED=1
ip link set "$INTERFACE" up
log "Assigned ${GATEWAY_IP}/24 to $INTERFACE"

log "Enabling IP forwarding (saved original: ${ORIG_IP_FORWARD})..."
sysctl -w net.ipv4.ip_forward=1 >/dev/null

log "Setting up iptables redirection..."
if ! iptables -t nat -C PREROUTING -i "$INTERFACE" -p tcp --dport 80 -j REDIRECT --to-port "$PORTAL_PORT" 2>/dev/null; then
    iptables -t nat -A PREROUTING -i "$INTERFACE" -p tcp --dport 80 -j REDIRECT --to-port "$PORTAL_PORT"
    IPTABLES_ADDED=1
else
    log "iptables redirect rule already present."
fi

# 6. Start Services with log capture
log "Starting hostapd..."
hostapd "$RUNTIME_HOSTAPD" >"$HOSTAPD_LOG" 2>&1 &
HOSTAPD_PID=$!
sleep 2
if ! kill -0 "$HOSTAPD_PID" 2>/dev/null; then
    warn "hostapd log output:"
    tail -n 20 "$HOSTAPD_LOG" >&2 || true
    error "hostapd failed to start. Check adapter AP mode support."
fi
log "hostapd running (PID: $HOSTAPD_PID)"

log "Starting dnsmasq..."
dnsmasq -C "$RUNTIME_DNSMASQ" -d >"$DNSMASQ_LOG" 2>&1 &
DNSMASQ_PID=$!
sleep 1
if ! kill -0 "$DNSMASQ_PID" 2>/dev/null; then
    warn "dnsmasq log output:"
    tail -n 20 "$DNSMASQ_LOG" >&2 || true
    error "dnsmasq failed to start."
fi
log "dnsmasq running (PID: $DNSMASQ_PID)"

# 7. Start Node Server
log "Starting Captive Portal Server..."
if [[ ! -d "${SCRIPT_DIR}/node_modules" ]]; then
    log "First run detected. Installing npm dependencies..."
    npm --prefix "$SCRIPT_DIR" ci --ignore-scripts
fi

log "Server running on port ${PORTAL_PORT}. Press Ctrl+C to stop and restore network settings."
PORT="$PORTAL_PORT" node "${SCRIPT_DIR}/server.js" &
NODE_PID=$!

wait "$NODE_PID"
