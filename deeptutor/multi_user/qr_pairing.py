"""60-second burn-after-use QR pairing with device public-key binding and overlay support.

Supports both public HTTPS origins (hosted / Cloudflare Named Tunnel) and explicit
self-hosted private overlays (Tailscale CGNAT 100.64.0.0/10, Tailscale IPv6
fd7a:115c:a1e0::/48, ``*.ts.net``, and RFC1918 LAN) when opted in by the owner.
Only SHA-256 hashes of pairing codes are stored in SQLite.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit
from uuid import uuid4

from .identity import AUTH_DIR, load_or_create_auth_secret
from .session_handoff import HandoffError, canonical_host, is_loopback_host

QR_PAIRING_TTL_SECONDS = 60
QR_PAIRING_PROTOCOL_VERSION = 1
_CREATE_RATE_WINDOW_SECONDS = 60
_CREATE_RATE_MAX = 10
_DB_FILENAME = "qr_pairing.sqlite3"

_TAILSCALE_V4 = ipaddress.ip_network("100.64.0.0/10")
_TAILSCALE_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")
_TUN_FAKE_IP_V4 = ipaddress.ip_network("198.18.0.0/15")
_LINK_LOCAL_V4 = ipaddress.ip_network("169.254.0.0/16")

_SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS qr_challenges (
    code_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    device_label TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_qr_challenges_user ON qr_challenges(user_id, created_at);

CREATE TABLE IF NOT EXISTS qr_paired_devices (
    device_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    device_name TEXT NOT NULL,
    device_pubkey_jkt TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    revoked_at INTEGER,
    revoked_by TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_qr_devices_user ON qr_paired_devices(user_id, created_at);
"""


class QRPairingError(Exception):
    """Base error for QR pairing operations."""


class QRPairingRejected(QRPairingError):
    """Raised when a pairing code is invalid, expired, or already consumed."""


class QRPairingRateLimited(QRPairingError):
    """Raised when a user creates too many QR challenges in a short window."""


@dataclass(frozen=True)
class QRPairingChallenge:
    """Returned to the desktop UI for QR rendering (expires in 60s)."""

    v: int
    endpoint: str
    pair_code: str
    server_fp: str
    expires_at: int

    def to_payload(self) -> dict[str, Any]:
        return {
            "v": self.v,
            "endpoint": self.endpoint,
            "pair_code": self.pair_code,
            "server_fp": self.server_fp,
            "expires_at": self.expires_at,
        }

    def to_pairing_url(self) -> str:
        return build_pairing_url(self.endpoint, self.pair_code)


def build_pairing_url(endpoint: str, pair_code: str) -> str:
    """Return the scannable browser redemption URL ``<origin>/pair?code=<pair_code>``."""
    base = (endpoint or "").strip().rstrip("/")
    code = quote((pair_code or "").strip(), safe="")
    return f"{base}/pair?code={code}"


def is_tun_fake_ip(host_or_ip: str) -> bool:
    """Return True when ``host_or_ip`` lies in ``198.18.0.0/15`` (VPN TUN Fake-IP)."""
    cleaned = (host_or_ip or "").strip().strip("[]")
    if ":" in cleaned and cleaned.count(":") == 1:
        cleaned = cleaned.split(":", 1)[0]
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return isinstance(addr, ipaddress.IPv4Address) and addr in _TUN_FAKE_IP_V4


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def compute_server_fingerprint(*, secret: str | None = None) -> str:
    """Derive a stable public server fingerprint without ever exposing the raw auth secret."""
    material = (secret or load_or_create_auth_secret() or "").encode("utf-8")
    if not material:
        raise QRPairingError("Server authentication key is unavailable.")
    return hmac.new(material, b"deeptutor-qr-pairing-server-fp-v1", hashlib.sha256).hexdigest()


def _is_tailscale_or_private(host_no_port: str) -> bool:
    if host_no_port.endswith(".ts.net"):
        return True
    try:
        addr = ipaddress.ip_address(host_no_port)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv4Address):
        return addr in _TAILSCALE_V4 or addr.is_private
    return addr in _TAILSCALE_V6 or addr.is_private


def validate_pairing_endpoint(endpoint: str, *, allow_private_overlay: bool = False) -> str:
    """Validate and canonicalize the mobile pairing endpoint origin."""
    raw = (endpoint or "").strip()
    try:
        parsed = urlsplit(raw)
    except ValueError as exc:
        raise QRPairingError("Invalid pairing endpoint URL.") from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"https", "http"} or not parsed.hostname:
        raise QRPairingError("Pairing endpoint must use HTTPS (or HTTP only on private overlay).")
    if (
        parsed.username
        or parsed.password
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise QRPairingError("Pairing endpoint must be a bare origin without path or credentials.")

    default_port = 443 if scheme == "https" else 80
    try:
        host_with_port = canonical_host(parsed.netloc, default_port=default_port)
    except HandoffError as exc:
        raise QRPairingError("Invalid pairing endpoint host.") from exc

    if is_loopback_host(host_with_port):
        raise QRPairingError("Pairing endpoint cannot be loopback.")

    hostname = parsed.hostname.rstrip(".").lower()
    if is_tun_fake_ip(hostname):
        raise QRPairingError(
            "Fake-IP / VPN TUN addresses (198.18.0.0/15) are not reachable from mobile devices."
        )
    try:
        parsed_ip = ipaddress.ip_address(hostname)
    except ValueError:
        parsed_ip = None
    if isinstance(parsed_ip, ipaddress.IPv4Address) and parsed_ip in _LINK_LOCAL_V4:
        raise QRPairingError("Link-local addresses (169.254.0.0/16) cannot be used for pairing.")

    is_overlay = _is_tailscale_or_private(hostname)
    if is_overlay:
        if not allow_private_overlay:
            raise QRPairingError(
                "Private/Tailscale overlay endpoints require allow_private_overlay=true."
            )
    else:
        if scheme != "https":
            raise QRPairingError("Public pairing endpoints must use HTTPS.")
        try:
            addr = ipaddress.ip_address(hostname)
        except ValueError:
            if "." not in hostname:
                raise QRPairingError("Public pairing endpoint hostname is invalid.") from None
        else:
            if not addr.is_global:
                raise QRPairingError("Public pairing endpoint must use a global address.")

    return urlunsplit((scheme, host_with_port, "", "", ""))


class QRPairingStore:
    """SQLite-backed store for 60s burn-after-use QR pairing challenges and paired devices."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else (AUTH_DIR / _DB_FILENAME)

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.executescript(_SCHEMA_SQL)
        return conn

    def create_challenge(
        self,
        *,
        user_id: str,
        username: str,
        role: str,
        endpoint: str,
        allow_private_overlay: bool = False,
        device_label: str = "Mobile Companion",
        now: int | None = None,
        secret: str | None = None,
    ) -> QRPairingChallenge:
        canonical_endpoint = validate_pairing_endpoint(
            endpoint, allow_private_overlay=allow_private_overlay
        )
        ts = int(now if now is not None else time.time())
        expires_at = ts + QR_PAIRING_TTL_SECONDS
        pair_code = secrets.token_urlsafe(32)
        code_hash = _sha256_hex(pair_code)
        server_fp = compute_server_fingerprint(secret=secret)

        conn = self._connect()
        try:
            with conn:
                conn.execute("DELETE FROM qr_challenges WHERE expires_at < ?", (ts - 300,))
                recent = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM qr_challenges WHERE user_id = ? AND created_at >= ?",
                        (user_id, ts - _CREATE_RATE_WINDOW_SECONDS),
                    ).fetchone()[0]
                )
                if recent >= _CREATE_RATE_MAX:
                    raise QRPairingRateLimited("Too many QR pairing requests. Try again shortly.")
                conn.execute(
                    """INSERT INTO qr_challenges
                       (code_hash, user_id, username, role, endpoint, device_label,
                        created_at, expires_at, consumed_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)""",
                    (
                        code_hash,
                        user_id,
                        username,
                        role,
                        canonical_endpoint,
                        (device_label or "Mobile Companion").strip()[:80],
                        ts,
                        expires_at,
                    ),
                )
        finally:
            conn.close()

        return QRPairingChallenge(
            v=QR_PAIRING_PROTOCOL_VERSION,
            endpoint=canonical_endpoint,
            pair_code=pair_code,
            server_fp=server_fp,
            expires_at=expires_at,
        )

    def redeem_challenge(
        self,
        *,
        pair_code: str,
        device_pubkey: str,
        device_name: str = "",
        now: int | None = None,
    ) -> dict[str, Any]:
        """Atomically consume a valid 60s pair_code and bind ``device_pubkey``."""
        cleaned_code = (pair_code or "").strip()
        cleaned_key = (device_pubkey or "").strip()
        if len(cleaned_code) < 16 or len(cleaned_key) < 16:
            raise QRPairingRejected("Pairing code or device public key is invalid.")
        ts = int(now if now is not None else time.time())
        code_hash = _sha256_hex(cleaned_code)
        pubkey_jkt = _sha256_hex(cleaned_key)

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """SELECT * FROM qr_challenges
                   WHERE code_hash = ? AND consumed_at IS NULL AND expires_at > ?""",
                (code_hash, ts),
            ).fetchone()
            if row is None:
                conn.rollback()
                raise QRPairingRejected("Pairing code is invalid, expired, or already used.")

            cursor = conn.execute(
                """UPDATE qr_challenges SET consumed_at = ?
                   WHERE code_hash = ? AND consumed_at IS NULL AND expires_at > ?""",
                (ts, code_hash, ts),
            )
            if cursor.rowcount != 1:
                conn.rollback()
                raise QRPairingRejected("Pairing code has already been redeemed.")

            device_id = f"qrdev_{uuid4().hex}"
            final_name = (device_name or str(row["device_label"]) or "Mobile").strip()[:80]
            conn.execute(
                """INSERT INTO qr_paired_devices
                   (device_id, user_id, username, role, device_name, device_pubkey_jkt,
                    endpoint, created_at, revoked_at, revoked_by)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, '')""",
                (
                    device_id,
                    str(row["user_id"]),
                    str(row["username"]),
                    str(row["role"]),
                    final_name,
                    pubkey_jkt,
                    str(row["endpoint"]),
                    ts,
                ),
            )
            conn.commit()
            return {
                "device_id": device_id,
                "user_id": str(row["user_id"]),
                "username": str(row["username"]),
                "role": str(row["role"]),
                "device_name": final_name,
                "device_pubkey_jkt": pubkey_jkt,
                "endpoint": str(row["endpoint"]),
                "created_at": ts,
            }
        finally:
            conn.close()

    def list_devices(
        self, *, user_id: str | None = None, include_revoked: bool = False
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if user_id:
            clauses.append("user_id = ?")
            params.append(user_id)
        if not include_revoked:
            clauses.append("revoked_at IS NULL")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        conn = self._connect()
        try:
            rows = conn.execute(
                f"SELECT * FROM qr_paired_devices {where} ORDER BY created_at DESC",  # nosec B608
                params,
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def is_device_active(self, device_id: str) -> bool:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT revoked_at FROM qr_paired_devices WHERE device_id = ?",
                (device_id,),
            ).fetchone()
            return row is not None and row["revoked_at"] is None
        finally:
            conn.close()

    def revoke_device(self, device_id: str, *, revoked_by: str, now: int | None = None) -> bool:
        ts = int(now if now is not None else time.time())
        conn = self._connect()
        try:
            with conn:
                cursor = conn.execute(
                    """UPDATE qr_paired_devices
                       SET revoked_at = ?, revoked_by = ?
                       WHERE device_id = ? AND revoked_at IS NULL""",
                    (ts, revoked_by, device_id),
                )
                return cursor.rowcount == 1
        finally:
            conn.close()


_STORE_INSTANCE: QRPairingStore | None = None


def get_qr_pairing_store() -> QRPairingStore:
    global _STORE_INSTANCE
    if _STORE_INSTANCE is None:
        _STORE_INSTANCE = QRPairingStore()
    return _STORE_INSTANCE


def reset_qr_pairing_store_for_tests() -> None:
    global _STORE_INSTANCE
    _STORE_INSTANCE = None


def evaluate_secure_context(endpoint: str) -> dict[str, Any]:
    """Assess whether ``endpoint`` gives mobile browsers a Secure Context.

    Mobile browsers disable ``window.crypto.subtle`` and ``navigator.mediaDevices.getUserMedia``
    on plain HTTP LAN origins; only HTTPS (e.g. Tailscale Serve/Funnel ``*.ts.net`` or a
    public TLS tunnel) unlocks hardware-bound WebCrypto keys and microphone streaming.
    """
    raw = (endpoint or "").strip()
    if not raw:
        return {
            "endpoint": "",
            "is_secure_context": False,
            "crypto_subtle_ready": False,
            "microphone_ready": False,
            "tailscale_https": False,
            "transport": "none",
            "warning": "No reachable mobile endpoint configured or discovered.",
        }
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return {
            "endpoint": raw,
            "is_secure_context": False,
            "crypto_subtle_ready": False,
            "microphone_ready": False,
            "tailscale_https": False,
            "transport": "invalid",
            "warning": "Invalid endpoint URL.",
        }

    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").rstrip(".").lower()
    if is_tun_fake_ip(hostname):
        return {
            "endpoint": raw,
            "is_secure_context": False,
            "crypto_subtle_ready": False,
            "microphone_ready": False,
            "tailscale_https": False,
            "transport": "tun_fake_ip",
            "warning": "198.18.0.0/15 is a local VPN TUN Fake-IP address and is unreachable from mobile.",
        }
    if scheme == "https":
        return {
            "endpoint": raw,
            "is_secure_context": True,
            "crypto_subtle_ready": True,
            "microphone_ready": True,
            "tailscale_https": hostname.endswith(".ts.net"),
            "transport": "https",
            "warning": "",
        }
    if is_loopback_host(hostname):
        return {
            "endpoint": raw,
            "is_secure_context": True,
            "crypto_subtle_ready": True,
            "microphone_ready": True,
            "tailscale_https": False,
            "transport": "loopback",
            "warning": "Loopback endpoints only work on this machine, not on a mobile device.",
        }
    return {
        "endpoint": raw,
        "is_secure_context": False,
        "crypto_subtle_ready": False,
        "microphone_ready": False,
        "tailscale_https": False,
        "transport": "http_lan",
        "warning": (
            "Plain HTTP LAN origins are not a browser Secure Context: mobile "
            "crypto.subtle and microphone getUserMedia require HTTPS (Tailscale *.ts.net or tunnel)."
        ),
    }


def _run_probe(cmd: list[str], timeout: float = 1.5) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return proc.stdout if proc.returncode == 0 else ""
    except Exception:  # noqa: BLE001 - best-effort host interface probe
        return ""


def _detect_tailscale_status() -> dict[str, Any]:
    ts_bin = shutil.which("tailscale") or "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
    if not ts_bin or not Path(ts_bin).exists():
        return {"running": False, "dns_name": "", "ipv4": ""}

    raw_status = _run_probe([ts_bin, "status", "--json"], timeout=1.5)
    if raw_status:
        try:
            data = json.loads(raw_status)
            running = str(data.get("BackendState") or "") == "Running"
            self_node = data.get("Self") or {}
            dns_name = str(self_node.get("DNSName") or "").strip().rstrip(".")
            ipv4 = ""
            for ip_item in self_node.get("TailscaleIPs") or []:
                try:
                    addr = ipaddress.ip_address(str(ip_item).strip())
                except ValueError:
                    continue
                if isinstance(addr, ipaddress.IPv4Address) and addr in _TAILSCALE_V4:
                    ipv4 = str(addr)
                    break
            if running or ipv4:
                return {"running": running, "dns_name": dns_name, "ipv4": ipv4}
        except (ValueError, TypeError):
            pass

    raw_ip = _run_probe([ts_bin, "ip", "-4"], timeout=1.5)
    for line in raw_ip.splitlines():
        candidate = line.strip()
        try:
            addr = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if isinstance(addr, ipaddress.IPv4Address) and addr in _TAILSCALE_V4:
            return {"running": True, "dns_name": "", "ipv4": str(addr)}
    return {"running": False, "dns_name": "", "ipv4": ""}


def _detect_en0_ipv4() -> str:
    if sys.platform != "darwin":
        return ""
    out = _run_probe(["ipconfig", "getifaddr", "en0"], timeout=1.5).strip()
    try:
        addr = ipaddress.ip_address(out)
    except ValueError:
        return ""
    if (
        isinstance(addr, ipaddress.IPv4Address)
        and not addr.is_loopback
        and addr not in _LINK_LOCAL_V4
        and addr not in _TUN_FAKE_IP_V4
        and addr not in _TAILSCALE_V4
    ):
        return str(addr)
    return ""


def _detect_default_route_ip() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return str(sock.getsockname()[0])
    except OSError:
        return ""
    finally:
        sock.close()


def _detect_interface_ipv4s() -> tuple[list[str], list[str]]:
    """Return ``(lan_ips, tun_ips)`` discovered from local network interfaces."""
    lan_ips: list[str] = []
    tun_ips: list[str] = []
    seen: set[str] = set()

    def _classify(ip_text: str) -> None:
        if ip_text in seen:
            return
        seen.add(ip_text)
        try:
            addr = ipaddress.ip_address(ip_text)
        except ValueError:
            return
        if not isinstance(addr, ipaddress.IPv4Address):
            return
        if addr.is_loopback or addr in _LINK_LOCAL_V4 or addr in _TAILSCALE_V4:
            return
        if addr in _TUN_FAKE_IP_V4:
            tun_ips.append(str(addr))
            return
        if addr.is_private:
            lan_ips.append(str(addr))

    if sys.platform == "darwin":
        raw = _run_probe(["ifconfig"], timeout=2.0)
        for match in re.finditer(r"^\s+inet\s+(\d+\.\d+\.\d+\.\d+)\b", raw, re.MULTILINE):
            _classify(match.group(1))
    else:
        raw = _run_probe(["ip", "-4", "-o", "addr", "show"], timeout=2.0)
        for match in re.finditer(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/", raw):
            _classify(match.group(1))

    if not lan_ips:
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                _classify(str(info[4][0]))
        except OSError:
            pass

    return lan_ips, tun_ips


def _format_origin(scheme: str, host: str, port: int) -> str:
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def discover_mobile_endpoints(
    *,
    frontend_port: int | None = None,
    public_api_base: str = "",
) -> dict[str, Any]:
    """Discover reachable mobile endpoints (Tailscale first, then en0 LAN; stripping 198.18.0.0/15)."""
    if frontend_port is None:
        from deeptutor.services.config import load_system_settings

        frontend_port = int(load_system_settings().get("frontend_port") or 3782)

    tailscale = _detect_tailscale_status()
    en0_ip = _detect_en0_ipv4()
    other_lan_ips, iface_tun_ips = _detect_interface_ipv4s()
    default_route_ip = _detect_default_route_ip()

    rejected_tun_ips = set(iface_tun_ips)
    if default_route_ip and is_tun_fake_ip(default_route_ip):
        rejected_tun_ips.add(default_route_ip)
    tun_hijack_detected = bool(rejected_tun_ips)

    candidates: list[dict[str, Any]] = []
    seen_origins: set[str] = set()

    def _add_candidate(origin: str, kind: str, label: str) -> None:
        cleaned = origin.strip().rstrip("/")
        if not cleaned or cleaned in seen_origins:
            return
        try:
            canonical = validate_pairing_endpoint(cleaned, allow_private_overlay=True)
        except QRPairingError:
            return
        if canonical in seen_origins:
            return
        seen_origins.add(canonical)
        candidates.append(
            {
                "origin": canonical,
                "kind": kind,
                "label": label,
                "secure_context": evaluate_secure_context(canonical),
            }
        )

    configured = (public_api_base or "").strip()
    if configured:
        try:
            scheme = urlsplit(configured).scheme.lower()
        except ValueError:
            scheme = ""
        if scheme == "https":
            _add_candidate(configured, "public_https", "Configured public HTTPS")

    if tailscale["running"] and tailscale["dns_name"]:
        _add_candidate(f"https://{tailscale['dns_name']}", "tailscale_https", "Tailscale HTTPS")
    if tailscale["ipv4"]:
        _add_candidate(
            _format_origin("http", tailscale["ipv4"], frontend_port),
            "tailscale_ip",
            "Tailscale IPv4",
        )
    if en0_ip:
        _add_candidate(
            _format_origin("http", en0_ip, frontend_port),
            "lan_en0",
            "Wi-Fi LAN (en0)",
        )
    for lan_ip in other_lan_ips:
        if lan_ip != en0_ip:
            _add_candidate(
                _format_origin("http", lan_ip, frontend_port),
                "lan_other",
                "Private LAN",
            )
    if configured:
        _add_candidate(configured, "public_http", "Configured origin")

    recommended = candidates[0]["origin"] if candidates else ""
    secure_context = (
        candidates[0]["secure_context"] if candidates else evaluate_secure_context("")
    )
    return {
        "recommended_endpoint": recommended,
        "frontend_port": frontend_port,
        "candidates": candidates,
        "tailscale": tailscale,
        "wifi_en0_ip": en0_ip,
        "tun_hijack_detected": tun_hijack_detected,
        "rejected_tun_ips": sorted(rejected_tun_ips),
        "secure_context": secure_context,
    }


def render_qr_svg(payload: str) -> str:
    """Render a QR pairing URL (or text payload) as an inline SVG, or ``""`` if ``qrcode`` is absent."""
    if not payload:
        return ""
    try:
        import io

        import qrcode
        import qrcode.image.svg

        image = qrcode.make(
            payload, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2
        )
        buffer = io.BytesIO()
        image.save(buffer)
        return buffer.getvalue().decode("utf-8")
    except Exception:  # noqa: BLE001 - optional QR image rendering; JSON payload stays usable
        return ""


__all__ = [
    "QR_PAIRING_PROTOCOL_VERSION",
    "QR_PAIRING_TTL_SECONDS",
    "QRPairingChallenge",
    "QRPairingError",
    "QRPairingRateLimited",
    "QRPairingRejected",
    "QRPairingStore",
    "build_pairing_url",
    "compute_server_fingerprint",
    "discover_mobile_endpoints",
    "evaluate_secure_context",
    "get_qr_pairing_store",
    "is_tun_fake_ip",
    "render_qr_svg",
    "reset_qr_pairing_store_for_tests",
    "validate_pairing_endpoint",
]
