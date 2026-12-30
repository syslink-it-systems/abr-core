# SPDX-License-Identifier: Apache-2.0

"""Web servers in the inventory: a web space this server backs up over SFTP, FTPS or FTP, with nothing installed there.

One is a record beside the agents' (agents.py), with the platform web, so that jobs, backups and restores treat it as
they treat a machine; file_backup/web_worker.py does what an agent does for its machine. Its password or SSH key is
stored encrypted, is never given out, and has to be entered again when the connection leads elsewhere.
"""

from __future__ import annotations

import posixpath
import re
import uuid
from collections.abc import Mapping
from typing import Any

from python.srv.core.credential_encryption import decrypt_secret, encrypt_secret
from python.srv.core.mongo_db_wrapper import AGENTS, CATALOG_LOCK, persist_agent
from python.srv.core.utils import utc_now

from . import web_files
from .api_errors import api_error
from .file_backup.job_settings import normalize_posix_path
from .machine_platform import WEB, platform_of

HOST = re.compile(r"(?!-)[A-Za-z0-9.:_-]{1,253}")
FTPS_FINGERPRINT = re.compile(r"[0-9A-F]{64}")
SFTP_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
MAX_KEY_LENGTH = 16384
STATUS = {web_files.UNREACHABLE: 502, web_files.REFUSED: 422, web_files.UNKNOWN_IDENTITY: 409, web_files.WRONG_IDENTITY: 409}


def _invalid(field: str, message: str) -> Exception:
    return api_error(422, "invalid_website", message, field=field)


def _line(payload: Mapping[str, Any], field: str, limit: int = 255) -> str:
    text = str(payload.get(field) or "").strip()
    if len(text) > limit or re.search(r"[\x00-\x1f\x7f]", text):
        raise _invalid(field, f"{field} must be one line of at most {limit} characters.")
    return text


def _access(payload: Mapping[str, Any], known: Mapping[str, Any] | None) -> web_files.Access:
    """The connection a request describes. What it leaves out of an edit stays; the secret stays only while it goes to
    the same account of the same server."""
    known = known or {}

    def given(field: str, default: Any = "") -> Any:
        return payload[field] if payload.get(field) is not None else known.get(field, default)

    protocol = str(given("protocol", web_files.SFTP)).strip().lower()
    if protocol not in web_files.PORTS:
        raise _invalid("protocol", "protocol must be sftp, ftps or ftp.")
    host = str(given("host")).strip().strip("[]")
    if not HOST.fullmatch(host):
        raise _invalid("host", "host must be a name such as www.example.com or an IP address, without ftp:// before it.")
    port = given("port", None) or web_files.PORTS[protocol]
    if payload.get("protocol") not in (None, known.get("protocol")) and payload.get("port") is None:
        port = web_files.PORTS[protocol]
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise _invalid("port", "port must be a number from 1 to 65535.")
    username = _line({"username": given("username")}, "username")
    if not username:
        raise _invalid("username", "username is needed.")
    same = known.get("protocol") == protocol and (known.get("host"), known.get("port"), known.get("username")) == (host, port, username)
    password, private_key = str(payload.get("password") or ""), str(payload.get("private_key") or "").strip()
    if re.search(r"[\r\n\x00]", password):
        raise _invalid("password", "password must be one line.")
    if private_key and protocol != web_files.SFTP:
        raise _invalid("private_key", "Only SFTP signs in with an SSH key.")
    if len(private_key) > MAX_KEY_LENGTH:
        raise _invalid("private_key", "The SSH private key is too long to be one.")
    if private_key:
        private_key += "\n"
        password = ""
    elif not password:
        if not same:
            raise _invalid("password", "Enter the password, or for SFTP the SSH private key"
                           + (", again: the connection leads elsewhere now." if known else "."))
        password = str(decrypt_secret(known.get("password")) or "")
        private_key = str(decrypt_secret(known.get("private_key")) or "")
    fingerprint = str(payload.get("fingerprint") or (known.get("fingerprint") if same else "") or "").strip()
    if protocol == web_files.FTPS:
        fingerprint = fingerprint.replace(":", "").upper()
    shape = {web_files.FTPS: FTPS_FINGERPRINT, web_files.SFTP: SFTP_FINGERPRINT}.get(protocol)
    if fingerprint and shape is not None and not shape.fullmatch(fingerprint):
        raise _invalid("fingerprint", "fingerprint is the SHA-256 that the refusal website_unknown_identity names.")
    return web_files.Access(
        protocol, host, port, username, password, private_key, fingerprint if shape else "",
        str(known.get("host_key") or "") if same and fingerprint == known.get("fingerprint") else "",
    )


def _refusal(exc: web_files.WebError) -> Exception:
    details = {"fingerprint": exc.fingerprint} if exc.fingerprint else {}
    return api_error(STATUS[exc.code], f"website_{exc.code}", f"{exc}.", **details)


def _look(access: web_files.Access, path: str = "") -> tuple[str, list[web_files.Item], str]:
    """The folder path, or the one the account starts in, with what is in it, and the server's host key."""
    try:
        files = web_files.connect(access)
        try:
            folder = path or files.home()
            return folder, files.list(folder), files.host_key
        finally:
            files.close()
    except web_files.WebError as exc:
        raise _refusal(exc) from exc
    except OSError as exc:
        raise api_error(422, "website_folder_unreadable", f"{path or 'The folder'} cannot be read: {exc}.", path=path) from exc


def resolve(website_id: str) -> dict[str, Any]:
    record = AGENTS.get(website_id)
    if record is None or platform_of(record) != WEB:
        raise api_error(404, "website_not_found", f"Web server {website_id} not found.", id=website_id)
    return record


def access_of(record: Mapping[str, Any]) -> web_files.Access:
    # The newest record: the caller's may be from before an edit
    return _access({}, resolve(str(record["id"]))["web"])


def is_reached(record: Mapping[str, Any]) -> bool:
    return not (record.get("web") or {}).get("message")


def view(record: Mapping[str, Any]) -> dict[str, Any]:
    web = record.get("web") or {}
    return {
        **{key: web.get(key) or "" for key in ("protocol", "host", "username", "fingerprint", "message")},
        "port": web.get("port"),
        "uses_key": bool(web.get("private_key")),
    }


def save(payload: Mapping[str, Any], website_id: str | None = None) -> dict[str, Any]:
    """Add a web server, or change one. Nothing is stored that this server could not sign in to a moment ago."""
    from . import agents

    known = resolve(website_id) if website_id else None
    access = _access(payload, (known or {}).get("web"))
    name = _line(payload, "name") or (known or {}).get("hostname") or access.host
    _folder, _items, host_key = _look(access)
    now = utc_now()
    record = {
        **(known or {"id": str(uuid.uuid4()), "platform": WEB, "machine_id": "", "key_digest": "", "registered_at": now}),
        "hostname": name,
        "address": access.host,
        "last_seen_at": now,
        "web": {
            "protocol": access.protocol,
            "host": access.host,
            "port": access.port,
            "username": access.username,
            "password": encrypt_secret(access.password) if access.password else "",
            "private_key": encrypt_secret(access.private_key) if access.private_key else "",
            "fingerprint": access.fingerprint,
            "host_key": host_key,
            "message": "",
        },
    }
    with CATALOG_LOCK:
        if website_id:
            resolve(website_id)  # removed meanwhile
        persist_agent(record)
    return agents.agent_view(record)


def note(website_id: str, message: str) -> None:
    """Remember how the last connection went."""
    with CATALOG_LOCK:
        record = AGENTS.get(website_id)
        if record is None:
            return
        persist_agent({
            **record,
            "web": {**record["web"], "message": message},
            **({} if message else {"last_seen_at": utc_now()}),
        })


def check(website_id: str) -> dict[str, Any]:
    from . import agents

    record = resolve(website_id)
    try:
        _look(access_of(record))
    except Exception as exc:
        note(website_id, str(getattr(exc, "message", exc)))
        raise
    note(website_id, "")
    return agents.agent_view(resolve(website_id))


def browse(website_id: str, path: Any) -> dict[str, Any]:
    """The folders in a folder of a web server, for choosing what a job backs up."""
    asked = normalize_posix_path(str(path), "invalid_argument") if str(path or "").strip() else ""
    folder, items, _host_key = _look(access_of(resolve(website_id)), asked)
    return {
        "path": folder,
        "parent": posixpath.dirname(folder) if folder != "/" else None,
        "folders": [
            {"name": item.name, "path": posixpath.join(folder, item.name)}
            for item in sorted(items, key=lambda entry: entry.name.casefold())
            if item.kind == web_files.FOLDER
        ],
        "files": sum(item.kind == web_files.FILE for item in items),
    }
