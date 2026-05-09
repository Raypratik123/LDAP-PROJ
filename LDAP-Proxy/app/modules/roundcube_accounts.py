"""Roundcube/Dovecot account management.

When the proxy runs on Windows and the mail stack lives inside WSL, account
changes are applied inside WSL so the Directory Admin page can remain the
single source of truth for mailbox provisioning.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from app.config import config


_LOCKOUT_COMMENT_TAG = "LDAP-PROXY-LOCKOUT"

_WSL_MAIL_ADMIN_SCRIPT = r"""
import json
import os
import pwd
import grp
import sys
import subprocess
from pathlib import Path

action = sys.argv[1]
mailbox = sys.argv[2]
users_file = Path(sys.argv[3])
mailbox_root = Path(sys.argv[4])
password = sys.argv[5] if len(sys.argv) > 5 else ""
disabled_flag = sys.argv[6] if len(sys.argv) > 6 else ""
reason = sys.argv[7] if len(sys.argv) > 7 else ""

LOCKOUT_TAG = "LDAP-PROXY-LOCKOUT"


def chown_best_effort(path: Path, user: str | None = None, group: str | None = None, recursive: bool = False) -> None:
    uid = -1
    gid = -1
    if user:
        try:
            uid = pwd.getpwnam(user).pw_uid
        except KeyError:
            uid = -1
    if group:
        try:
            gid = grp.getgrnam(group).gr_gid
        except KeyError:
            gid = -1
    targets = [path]
    if recursive and path.exists():
        targets.extend(path.rglob("*"))
    for target in targets:
        try:
            os.chown(target, uid, gid)
        except FileNotFoundError:
            continue


def read_lines() -> list[str]:
    if not users_file.exists():
        return []
    return users_file.read_text(encoding="utf-8").splitlines()


def write_lines(lines: list[str]) -> None:
    users_file.parent.mkdir(parents=True, exist_ok=True)
    users_file.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    chown_best_effort(users_file, group="dovecot")
    try:
        os.chmod(users_file, 0o640)
    except FileNotFoundError:
        pass


def mailbox_dir() -> Path:
    return mailbox_root / mailbox / "Maildir"


def ensure_maildir() -> None:
    root = mailbox_dir()
    for folder in ("cur", "new", "tmp"):
        (root / folder).mkdir(parents=True, exist_ok=True)
        (root / ".INBOX" / folder).mkdir(parents=True, exist_ok=True)
    chown_best_effort(mailbox_root / mailbox, user="vmail", group="mail", recursive=True)


def status_payload() -> dict:
    lines = read_lines()
    active = any(line.startswith(f"{mailbox}:") for line in lines)
    disabled_plain = any(line.startswith(f"#{mailbox}:") for line in lines)
    disabled_lockout = any(line.startswith(f"#{LOCKOUT_TAG} {mailbox}:") for line in lines)
    disabled = disabled_plain or disabled_lockout
    root = mailbox_dir()
    return {
        "mailbox": mailbox,
        "exists": active or disabled,
        "disabled": disabled,
        "disabled_by_lockout": disabled_lockout,
        "users_file": os.fspath(users_file),
        "mailbox_dir": os.fspath(root),
        "mailbox_dir_exists": root.exists(),
    }


if action in {"upsert", "reset"}:
    if not password:
        raise SystemExit("Mailbox and password are required")
    entry = f"{mailbox}:{{PLAIN}}{password}::::::"
    next_lines: list[str] = []
    replaced = False
    for line in read_lines():
        clean = line[1:] if line.startswith("#") else line
        if clean.startswith(f"{mailbox}:"):
            next_lines.append(entry)
            replaced = True
        else:
            next_lines.append(line)
    if not replaced:
        next_lines.append(entry)
    write_lines(next_lines)
    ensure_maildir()
    print(json.dumps({"ok": True, "message": "Roundcube account updated" if replaced else "Roundcube account created"}))
elif action == "disable":
    found = False
    disable = disabled_flag.lower() in {"1", "true", "yes", "on"}
    next_lines: list[str] = []
    for line in read_lines():
        clean = line[1:] if line.startswith("#") else line
        if not clean.startswith(f"{mailbox}:"):
            next_lines.append(line)
            continue

        found = True
        if disable:
            # If the entry is already disabled (e.g. by admin), don't overwrite it.
            if line.startswith("#"):
                next_lines.append(line)
            elif reason == "lockout":
                next_lines.append(f"#{LOCKOUT_TAG} {clean}")
            else:
                next_lines.append("#" + clean)
        else:
            # Only re-enable entries that this proxy disabled for lockout.
            if reason == "lockout":
                prefix = f"#{LOCKOUT_TAG} "
                if line.startswith(prefix):
                    next_lines.append(line[len(prefix):])
                else:
                    next_lines.append(line)
            else:
                next_lines.append(clean)
    if not found:
        print(json.dumps({"ok": False, "message": "Roundcube account not found"}))
    else:
        write_lines(next_lines)
        print(json.dumps({"ok": True, "message": "Roundcube login disabled" if disable else "Roundcube login enabled"}))
elif action == "kick":
    # Best-effort: if doveadm isn't installed or permissions are missing, ignore.
    try:
        completed = subprocess.run(
            ["doveadm", "kick", mailbox],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        ok = completed.returncode == 0
        out = (completed.stdout or "").strip()
        err = (completed.stderr or "").strip()
        print(json.dumps({"ok": ok, "stdout": out, "stderr": err}))
    except Exception as exc:
        print(json.dumps({"ok": False, "message": f\"doveadm kick failed: {exc}\"}))
elif action == "status":
    print(json.dumps(status_payload()))
else:
    raise SystemExit(f"Unsupported action: {action}")
"""


def _mailbox(email_or_uid: str) -> str:
    value = (email_or_uid or "").strip()
    if "@" in value:
        return value
    return f"{value}@local"


def _mailbox_path(mailbox: str) -> Path:
    return Path(config.DOVECOT_MAILBOX_ROOT) / mailbox / "Maildir"


def _read_users(path: Path) -> list[str]:
    if not path.exists():
        return []
    return path.read_text(encoding="utf-8").splitlines()


def _write_users(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")


def _password_value(password: str) -> str:
    return "{PLAIN}" + password


def _uses_wsl_mail_stack() -> bool:
    return os.name == "nt" and config.DOVECOT_USERS_FILE.startswith("/")


def _wsl_command_args(*extra_args: str) -> list[str]:
    args = ["wsl.exe"]
    if config.WSL_DISTRO_NAME:
        args.extend(["-d", config.WSL_DISTRO_NAME])
    args.extend(["-u", config.WSL_ROUNDCUBE_USER or "root", "python3", "-c", _WSL_MAIL_ADMIN_SCRIPT])
    args.extend(extra_args)
    return args


def _run_wsl_mail_admin(action: str, mailbox: str, password: str = "", disabled: bool | None = None) -> tuple[bool, dict]:
    args = _wsl_command_args(
        action,
        mailbox,
        config.DOVECOT_USERS_FILE,
        config.DOVECOT_MAILBOX_ROOT,
        password,
        "" if disabled is None else ("true" if disabled else "false"),
        "",
    )
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
    except FileNotFoundError:
        return False, {"message": "WSL is not available on this host"}
    except Exception as exc:
        return False, {"message": f"WSL mailbox provisioning failed: {exc}"}

    if completed.returncode != 0:
        stderr = (completed.stderr or "").strip().replace("\x00", "")
        stdout = (completed.stdout or "").strip()
        message = stderr or stdout or "Unknown WSL error"
        return False, {"message": f"WSL mailbox provisioning failed: {message}"}

    raw = (completed.stdout or "").strip()
    try:
        payload = json.loads(raw or "{}")
    except json.JSONDecodeError:
        return False, {"message": f"WSL mailbox provisioning returned invalid output: {raw or '<empty>'}"}
    return True, payload


def _run_wsl_mail_admin_with_reason(
    action: str,
    mailbox: str,
    *,
    password: str = "",
    disabled: bool | None = None,
    reason: str = "",
) -> tuple[bool, dict]:
    args = _wsl_command_args(
        action,
        mailbox,
        config.DOVECOT_USERS_FILE,
        config.DOVECOT_MAILBOX_ROOT,
        password,
        "" if disabled is None else ("true" if disabled else "false"),
        reason or "",
    )
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
    except FileNotFoundError:
        return False, {"message": "WSL is not available on this host"}
    except Exception as exc:
        return False, {"message": f"WSL mailbox provisioning failed: {exc}"}

    raw = (completed.stdout or "").strip()
    if not raw:
        err = (completed.stderr or "").strip()
        if err:
            return False, {"message": err}
        return False, {"message": "WSL mailbox provisioning returned no output"}
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return False, {"message": f"WSL mailbox provisioning returned invalid output: {raw or '<empty>'}"}
    return True, payload


def kick_user(email_or_uid: str) -> tuple[bool, str]:
    """Best-effort disconnect existing Dovecot IMAP/POP3 sessions for a mailbox."""
    if not config.MAIL_KICK_ON_DISABLE:
        return True, "Kick disabled"

    mailbox = _mailbox(email_or_uid)
    if _uses_wsl_mail_stack():
        ok, payload = _run_wsl_mail_admin_with_reason("kick", mailbox, reason="lockout")
        if payload.get("ok", ok):
            return True, "Dovecot sessions kicked"
        return False, payload.get("message", "Dovecot kick failed")

    try:
        completed = subprocess.run(
            ["doveadm", "kick", mailbox],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if completed.returncode == 0:
            return True, "Dovecot sessions kicked"
        err = (completed.stderr or "").strip()
        return False, err or "doveadm kick failed"
    except FileNotFoundError:
        return False, "doveadm not found"
    except Exception as exc:
        return False, f"doveadm kick failed: {exc}"


def upsert_account(email_or_uid: str, password: str) -> tuple[bool, str]:
    mailbox = _mailbox(email_or_uid)
    if not mailbox or not password:
        return False, "Mailbox and password are required"

    if _uses_wsl_mail_stack():
        ok, payload = _run_wsl_mail_admin("upsert", mailbox, password=password)
        return payload.get("ok", ok), payload.get("message", "Roundcube account update failed")

    path = Path(config.DOVECOT_USERS_FILE)
    try:
        lines = _read_users(path)
        entry = f"{mailbox}:{_password_value(password)}::::::"
        prefix = f"{mailbox}:"
        replaced = False
        next_lines = []
        for line in lines:
            clean = line[1:] if line.startswith("#") else line
            if clean.startswith(prefix):
                next_lines.append(entry)
                replaced = True
            else:
                next_lines.append(line)
        if not replaced:
            next_lines.append(entry)
        _write_users(path, next_lines)
        ensure_mailbox_dir(mailbox)
        return True, "Roundcube account updated" if replaced else "Roundcube account created"
    except PermissionError:
        return False, f"No permission to write {path}"
    except Exception as exc:
        return False, f"Roundcube account update failed: {exc}"


def reset_password(email_or_uid: str, password: str) -> tuple[bool, str]:
    return upsert_account(email_or_uid, password)


def disable_account(email_or_uid: str, disabled: bool) -> tuple[bool, str]:
    return disable_account_for_reason(email_or_uid, disabled, reason="admin")


def disable_account_for_reason(email_or_uid: str, disabled: bool, *, reason: str = "admin") -> tuple[bool, str]:
    mailbox = _mailbox(email_or_uid)

    if _uses_wsl_mail_stack():
        ok, payload = _run_wsl_mail_admin_with_reason("disable", mailbox, disabled=disabled, reason=reason)
        return payload.get("ok", ok), payload.get("message", "Roundcube disable update failed")

    path = Path(config.DOVECOT_USERS_FILE)
    try:
        lines = _read_users(path)
        prefix = f"{mailbox}:"
        found = False
        next_lines = []
        for line in lines:
            clean = line[1:] if line.startswith("#") else line
            if not clean.startswith(prefix):
                next_lines.append(line)
                continue

            found = True
            if disabled:
                if line.startswith("#"):
                    next_lines.append(line)
                elif reason == "lockout":
                    next_lines.append(f"#{_LOCKOUT_COMMENT_TAG} {clean}")
                else:
                    next_lines.append("#" + clean)
            else:
                if reason == "lockout":
                    tagged_prefix = f"#{_LOCKOUT_COMMENT_TAG} "
                    if line.startswith(tagged_prefix):
                        next_lines.append(line[len(tagged_prefix):])
                    else:
                        next_lines.append(line)
                else:
                    next_lines.append(clean)
        if not found:
            return False, "Roundcube account not found"
        _write_users(path, next_lines)
        return True, "Roundcube login disabled" if disabled else "Roundcube login enabled"
    except PermissionError:
        return False, f"No permission to write {path}"
    except Exception as exc:
        return False, f"Roundcube disable update failed: {exc}"


def ensure_mailbox_dir(email_or_uid: str) -> tuple[bool, str]:
    mailbox = _mailbox(email_or_uid)
    path = _mailbox_path(mailbox)
    try:
        for folder in ("cur", "new", "tmp"):
            (path / folder).mkdir(parents=True, exist_ok=True)
            (path / ".INBOX" / folder).mkdir(parents=True, exist_ok=True)
        return True, "Mailbox directory ready"
    except PermissionError:
        return False, f"No permission to create {path}"
    except Exception as exc:
        return False, f"Mailbox directory create failed: {exc}"


def account_status(email_or_uid: str) -> dict:
    mailbox = _mailbox(email_or_uid)

    if _uses_wsl_mail_stack():
        ok, payload = _run_wsl_mail_admin("status", mailbox)
        if ok:
            return payload
        return {
            "mailbox": mailbox,
            "exists": False,
            "disabled": False,
            "users_file": config.DOVECOT_USERS_FILE,
            "mailbox_dir": os.fspath(_mailbox_path(mailbox)),
            "mailbox_dir_exists": False,
            "error": payload.get("message", "WSL status check failed"),
        }

    path = Path(config.DOVECOT_USERS_FILE)
    try:
        lines = _read_users(path)
    except Exception:
        lines = []
    active = any(line.startswith(f"{mailbox}:") for line in lines)
    disabled_plain = any(line.startswith(f"#{mailbox}:") for line in lines)
    disabled_by_lockout = any(line.startswith(f"#{_LOCKOUT_COMMENT_TAG} {mailbox}:") for line in lines)
    disabled = disabled_plain or disabled_by_lockout
    mailbox_root = _mailbox_path(mailbox)
    return {
        "mailbox": mailbox,
        "exists": active or disabled,
        "disabled": disabled,
        "disabled_by_lockout": disabled_by_lockout,
        "users_file": os.fspath(path),
        "mailbox_dir": os.fspath(mailbox_root),
        "mailbox_dir_exists": mailbox_root.exists(),
    }
