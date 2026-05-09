"""
Trusted IP management module.

Features:
- CIDR validation on add (rejects malformed entries)
- IPv6 and IPv4-mapped IPv6 support
- In-memory cache with auto-invalidation
- Optional expiry for trusted IPs
- Audit logging on add/remove
- Bulk import support
"""

import ipaddress
import logging
import time
from datetime import UTC, datetime

from app.db.database import get_db

logger = logging.getLogger(__name__)

# In-memory cache: list of (username, ip_network, row_id, expires_at_iso_or_None)
_cache: list[tuple] | None = None
_cache_loaded_at: float = 0
_CACHE_TTL_SECONDS = 60  # Refresh from DB at most every 60s


def _invalidate_cache() -> None:
    """Force cache reload on next is_trusted() call."""
    global _cache, _cache_loaded_at
    _cache = None
    _cache_loaded_at = 0


def _load_cache() -> list[tuple]:
    """Load trusted IPs from DB into memory."""
    global _cache, _cache_loaded_at
    db = get_db()
    rows = db.execute("SELECT id, username, ip_cidr, expires_at FROM trusted_ips").fetchall()
    result = []
    for row in rows:
        try:
            cidr = row['ip_cidr']
            if "/" not in cidr:
                # Single IP — treat as /32 or /128
                addr = ipaddress.ip_address(cidr)
                net = ipaddress.ip_network(cidr + ("/32" if addr.version == 4 else "/128"), strict=False)
            else:
                net = ipaddress.ip_network(cidr, strict=False)
            result.append((row['username'], net, row['id'], row['expires_at']))
        except ValueError:
            logger.warning("[TrustedIP] Skipping invalid CIDR in DB: %s", row['ip_cidr'])
    _cache = result
    _cache_loaded_at = time.time()
    return result


def _get_cache() -> list[tuple]:
    """Return cached data, refreshing if stale."""
    global _cache
    if _cache is None or (time.time() - _cache_loaded_at) > _CACHE_TTL_SECONDS:
        return _load_cache()
    return _cache


def _normalize_ip(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse and normalize an IP address, handling IPv4-mapped IPv6."""
    addr = ipaddress.ip_address(ip)
    # Convert IPv4-mapped IPv6 (::ffff:x.x.x.x) to plain IPv4
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return addr.ipv4_mapped
    return addr


def ip_in_cidr(ip: str, cidr: str) -> bool:
    """Check if an IP address falls within a CIDR range."""
    try:
        address = _normalize_ip(ip)

        if "/" not in cidr:
            cidr_addr = ipaddress.ip_address(cidr)
            if isinstance(cidr_addr, ipaddress.IPv6Address) and cidr_addr.ipv4_mapped:
                cidr_addr = cidr_addr.ipv4_mapped
            return address == cidr_addr

        network = ipaddress.ip_network(cidr, strict=False)

        # Handle cross-family comparison (IPv4-mapped vs IPv4)
        if address.version != network.version:
            if address.version == 4 and network.version == 6:
                address = ipaddress.ip_address(f"::ffff:{address}")
            elif address.version == 6 and network.version == 4:
                if hasattr(address, 'ipv4_mapped') and address.ipv4_mapped:
                    address = address.ipv4_mapped
                else:
                    return False

        return address in network
    except ValueError:
        return False


def is_trusted(ip: str, username: str | None = None) -> bool:
    """Check if an IP is trusted for a username (uses cache, respects expiry)."""
    try:
        address = _normalize_ip(ip)
    except ValueError:
        return False

    now_iso = datetime.now(UTC).isoformat()
    cache = _get_cache()

    user_key = (username or '').strip()

    for row_username, net, _row_id, expires_at in cache:
        # Skip expired entries
        if expires_at and expires_at < now_iso:
            continue

        # User-specific matching: a row applies if it's a wildcard ('*') or
        # matches the requested username exactly.
        if user_key and row_username != user_key and row_username != '*':
            continue

        try:
            # Handle cross-family: normalize address to match network version
            check_addr = address
            if check_addr.version != net.version:
                if check_addr.version == 4 and net.version == 6:
                    check_addr = ipaddress.ip_address(f"::ffff:{check_addr}")
                elif check_addr.version == 6 and net.version == 4:
                    if hasattr(check_addr, 'ipv4_mapped') and check_addr.ipv4_mapped:
                        check_addr = check_addr.ipv4_mapped
                    else:
                        continue

            if check_addr in net:
                return True
        except (TypeError, ValueError):
            continue

    return False


def validate_cidr(ip_cidr: str) -> tuple[bool, str]:
    """Validate an IP/CIDR string. Returns (valid, message)."""
    try:
        if "/" in ip_cidr:
            net = ipaddress.ip_network(ip_cidr, strict=False)
            return True, f"Valid network: {net}"
        else:
            addr = ipaddress.ip_address(ip_cidr)
            return True, f"Valid IP: {addr}"
    except ValueError as e:
        return False, f"Invalid IP/CIDR: {e}"


def get_list(username: str | None = None) -> list[dict]:
    """Get trusted IPs with status, optionally filtered by username."""
    db = get_db()
    user_key = (username or '').strip()
    if user_key:
        rows = db.execute(
            "SELECT * FROM trusted_ips WHERE username = ? ORDER BY created_at DESC",
            (user_key,),
        ).fetchall()
    else:
        rows = db.execute("SELECT * FROM trusted_ips ORDER BY created_at DESC").fetchall()
    now_iso = datetime.now(UTC).isoformat()
    result = []
    for row in rows:
        entry = dict(row)
        # Add computed status field
        if entry.get('expires_at') and entry['expires_at'] < now_iso:
            entry['status'] = 'expired'
        else:
            entry['status'] = 'active'
        result.append(entry)
    return result


def add(ip_cidr: str, label: str = '', expires_at: str | None = None, username: str = '*') -> dict:
    """Add a trusted IP/CIDR with validation and audit logging."""
    valid, msg = validate_cidr(ip_cidr)
    if not valid:
        raise ValueError(msg)

    # Normalize the CIDR representation
    if "/" in ip_cidr:
        normalized = str(ipaddress.ip_network(ip_cidr, strict=False))
    else:
        normalized = str(ipaddress.ip_address(ip_cidr))

    db = get_db()
    owner = (username or '').strip() or '*'
    try:
        db.execute(
            "INSERT INTO trusted_ips (username, ip_cidr, label, expires_at) VALUES (?, ?, ?, ?)",
            (owner, normalized, label, expires_at)
        )
        db.commit()
        action = "added"
    except Exception as e:
        if "UNIQUE constraint" in str(e):
            # Idempotent behavior: update existing row instead of failing.
            db.execute(
                "UPDATE trusted_ips SET label = ?, expires_at = ? WHERE username = ? AND ip_cidr = ?",
                (label, expires_at, owner, normalized)
            )
            db.commit()
            action = "updated"
        else:
            raise

    _invalidate_cache()

    # Audit log
    try:
        from app.modules import events
        events.log_event(
            event_type='admin',
            action='trusted_ip_added' if action == 'added' else 'trusted_ip_updated',
            context={"username": owner, "ip_cidr": normalized, "label": label, "expires_at": expires_at},
            severity='info',
        )
    except Exception:
        pass

    logger.info("[TrustedIP] %s: %s %s (%s)", action.capitalize(), owner, normalized, label)
    return {"username": owner, "ip_cidr": normalized, "label": label, "expires_at": expires_at, "action": action}


def add_bulk(entries: list[dict]) -> dict:
    """Add multiple trusted IPs at once.

    Each entry: {"ip_cidr": "...", "label": "...", "expires_at": "..."}
    Returns: {"added": N, "skipped": N, "errors": [...]}
    """
    added = 0
    skipped = 0
    errors = []

    for entry in entries:
        try:
            add(
                entry.get("ip_cidr", ""),
                entry.get("label", ""),
                entry.get("expires_at"),
                entry.get("username", "*"),
            )
            added += 1
        except ValueError as e:
            if "already in the trusted list" in str(e):
                skipped += 1
            else:
                errors.append({"ip_cidr": entry.get("ip_cidr"), "error": str(e)})

    return {"added": added, "skipped": skipped, "errors": errors}


def remove(entry_id: int) -> None:
    """Remove a trusted IP by ID with audit logging."""
    db = get_db()

    # Get entry details before deleting for audit
    row = db.execute("SELECT * FROM trusted_ips WHERE id = ?", (entry_id,)).fetchone()
    ip_cidr = dict(row)['ip_cidr'] if row else "unknown"

    db.execute("DELETE FROM trusted_ips WHERE id = ?", (entry_id,))
    db.commit()
    _invalidate_cache()

    # Audit log
    try:
        from app.modules import events
        events.log_event(
            event_type='admin',
            action='trusted_ip_removed',
            context={"id": entry_id, "ip_cidr": ip_cidr},
            severity='info',
        )
    except Exception:
        pass

    logger.info("[TrustedIP] Removed ID %d: %s", entry_id, ip_cidr)


def check_ip(ip: str, username: str | None = None) -> dict:
    """Check an IP against trusted list, optionally scoped to username."""
    try:
        _normalize_ip(ip)  # validate format only — match runs against the raw string
    except ValueError:
        return {"ip": ip, "trusted": False, "error": "Invalid IP address", "matchedRule": None}

    now_iso = datetime.now(UTC).isoformat()
    db = get_db()
    rows = db.execute("SELECT * FROM trusted_ips").fetchall()
    user_key = (username or '').strip()

    for row in rows:
        entry = dict(row)
        if entry.get('expires_at') and entry['expires_at'] < now_iso:
            continue
        if user_key and entry.get('username') != user_key and entry.get('username') != '*':
            continue
        if ip_in_cidr(ip, entry['ip_cidr']):
            return {
                "ip": ip,
                "username": user_key or None,
                "trusted": True,
                "matchedRule": entry,
                "error": None,
            }

    return {"ip": ip, "username": user_key or None, "trusted": False, "matchedRule": None, "error": None}


def get_stats() -> dict:
    """Get trusted IP statistics."""
    db = get_db()
    now_iso = datetime.now(UTC).isoformat()

    total = db.execute("SELECT COUNT(*) as cnt FROM trusted_ips").fetchone()['cnt']
    expired = db.execute(
        "SELECT COUNT(*) as cnt FROM trusted_ips WHERE expires_at IS NOT NULL AND expires_at < ?",
        (now_iso,)
    ).fetchone()['cnt']

    return {
        "total": total,
        "active": total - expired,
        "expired": expired,
    }


def purge_expired() -> int:
    """Remove expired trusted IPs. Returns count removed."""
    db = get_db()
    now_iso = datetime.now(UTC).isoformat()
    cur = db.execute(
        "DELETE FROM trusted_ips WHERE expires_at IS NOT NULL AND expires_at < ?",
        (now_iso,)
    )
    db.commit()
    if cur.rowcount > 0:
        _invalidate_cache()
        logger.info("[TrustedIP] Purged %d expired entries", cur.rowcount)
    return cur.rowcount

