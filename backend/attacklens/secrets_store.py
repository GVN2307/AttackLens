"""Secrets saved from the UI (Integrations page): data/secrets/integrations.json, every value DPAPI-encrypted.

- Windows: CryptProtectData, current-user scope (only this Windows account on this machine can decrypt). The file
  holds base64 ciphertext per reference ("elastic.api_key"); there is never a plaintext secret file.
- Elsewhere (Linux / Docker): no OS secret store without a third-party library, so saving is refused
  (SecretsUnavailable -> HTTP 501) and secrets come from the environment variables named in integrations.yaml.
- Location: $ATTACKLENS_SECRETS_DIR, default <repo>/data/secrets (data/ is gitignored).
- Values never go to logs, exceptions or API responses: errors name the reference only.

Readers go through integrations.secret() (the one resolver); this module is its storage backend.
"""

from __future__ import annotations

import base64
import ctypes
import json
import logging
import os
import re
import sys
import threading
from pathlib import Path

from attacklens.config import REPO_ROOT

log = logging.getLogger(__name__)

DIR_ENV = "ATTACKLENS_SECRETS_DIR"
KEY_ENV = "ATTACKLENS_SECRETS_KEY"
FILE_NAME = "integrations.json"
SCHEME = "dpapi-user"
FERNET_SCHEME = "fernet-env"
REF_RE = re.compile(r"^[a-z][a-z0-9_]{0,40}\.[a-z][a-z0-9_]{0,40}$")
_ENTROPY = b"attacklens-integrations-v1"
_LOCK = threading.Lock()  # serializes read-modify-write within one process (the API)


class SecretsUnavailable(RuntimeError):
    """No supported OS secret protection on this platform."""


def store_dir() -> Path:
    d = os.environ.get(DIR_ENV)
    return Path(d).resolve() if d else REPO_ROOT / "data" / "secrets"


def store_path() -> Path:
    return store_dir() / FILE_NAME


def _fernet_key() -> bytes | None:
    raw = os.environ.get(KEY_ENV, "").strip()
    return raw.encode("ascii") if raw else None


def _fernet_available() -> bool:
    if _fernet_key() is None:
        return False
    try:
        from cryptography.fernet import Fernet  # noqa: F401
        return True
    except ImportError:
        return False


def _active_scheme() -> str | None:
    if sys.platform == "win32":
        return SCHEME
    if _fernet_available():
        return FERNET_SCHEME
    return None


def available() -> bool:
    return _active_scheme() is not None


def _fernet_crypt(data: bytes, protect: bool) -> bytes:
    key = _fernet_key()
    if key is None:
        raise SecretsUnavailable(f"set {KEY_ENV} to a Fernet key to store encrypted secrets on this platform")
    try:
        from cryptography.fernet import Fernet, InvalidToken
    except ImportError as exc:
        raise SecretsUnavailable("cryptography package is required for non-Windows secret storage") from exc
    f = Fernet(key)
    try:
        return f.encrypt(data) if protect else f.decrypt(data)
    except (InvalidToken, ValueError) as exc:
        raise SecretsUnavailable("Fernet protect/unprotect failed") from exc


# ---- DPAPI (ctypes, stdlib only) -----------------------------------------------------------------------------------
class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(data: bytes, protect: bool) -> bytes:
    if not available():
        raise SecretsUnavailable("secret storage needs Windows DPAPI; set the environment variables instead")
    from ctypes import wintypes

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    fn.argtypes = [ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.POINTER(_Blob), ctypes.c_void_p,
                   ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_Blob)]
    fn.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    buf = ctypes.create_string_buffer(data, len(data))
    ent = ctypes.create_string_buffer(_ENTROPY, len(_ENTROPY))
    blob_in = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_ent = _Blob(len(_ENTROPY), ctypes.cast(ent, ctypes.POINTER(ctypes.c_char)))
    out = _Blob()
    ui_forbidden = 0x1
    if not fn(ctypes.byref(blob_in), None, ctypes.byref(blob_ent), None, None, ui_forbidden, ctypes.byref(out)):
        raise SecretsUnavailable(f"DPAPI {'protect' if protect else 'unprotect'} failed "
                                 f"(winerror {ctypes.get_last_error()})")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


# ---- file ----------------------------------------------------------------------------------------------------------
def _read() -> tuple[str, dict[str, str]]:
    active = _active_scheme() or SCHEME
    try:
        data = json.loads(store_path().read_text(encoding="utf-8"))
    except FileNotFoundError:
        return active, {}
    except (OSError, ValueError) as exc:
        log.warning("secrets: cannot read %s (%s); treating as empty", FILE_NAME, type(exc).__name__)
        return active, {}
    scheme = data.get("scheme") if isinstance(data, dict) else None
    if scheme not in (SCHEME, FERNET_SCHEME):
        return active, {}
    ent = data.get("entries")
    entries = {str(k): str(v) for k, v in ent.items() if isinstance(v, str)} if isinstance(ent, dict) else {}
    return str(scheme), entries


def _write(entries: dict[str, str], scheme: str | None = None) -> None:
    path = store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    sc = scheme or _active_scheme() or SCHEME
    tmp.write_text(json.dumps({"version": 1, "scheme": sc, "entries": entries}, indent=1), encoding="utf-8")
    os.replace(tmp, path)


def refs() -> set[str]:
    """References with a stored value (no decryption)."""
    _, entries = _read()
    return set(entries)


def get(ref: str) -> str | None:
    """Decrypted value of `ref` ("<integration id>.<field key>"), None if absent or undecryptable."""
    scheme, entries = _read()
    enc = entries.get(ref)
    if enc is None:
        return None
    try:
        raw = base64.b64decode(enc)
        if scheme == SCHEME:
            if sys.platform != "win32":
                return None
            return _dpapi(raw, protect=False).decode("utf-8") or None
        if scheme == FERNET_SCHEME:
            return _fernet_crypt(raw, protect=False).decode("utf-8") or None
    except (SecretsUnavailable, ValueError, UnicodeDecodeError):
        log.warning("secrets: cannot decrypt %s; ignored", ref)
        return None
    return None


def update(changes: dict[str, str | None]) -> None:
    """Set (str) or delete (None) references atomically. Raises SecretsUnavailable if a value must be stored on a
    platform without DPAPI or ATTACKLENS_SECRETS_KEY (deleting always works)."""
    for ref in changes:
        if not REF_RE.match(ref):
            raise ValueError("bad secret reference")
    with _LOCK:
        _, entries = _read()
        scheme = _active_scheme()
        for ref, value in changes.items():
            if value is None:
                entries.pop(ref, None)
            elif scheme == SCHEME:
                entries[ref] = base64.b64encode(_dpapi(value.encode("utf-8"), protect=True)).decode("ascii")
            elif scheme == FERNET_SCHEME:
                entries[ref] = base64.b64encode(_fernet_crypt(value.encode("utf-8"), protect=True)).decode("ascii")
            else:
                raise SecretsUnavailable(f"secret storage needs Windows DPAPI or {KEY_ENV} (Fernet key)")
        if entries or store_path().exists():
            _write(entries, scheme=scheme)


def delete_prefix(integration_id: str) -> int:
    """Remove every reference of one integration; returns how many were removed."""
    with _LOCK:
        scheme, entries = _read()
        gone = [r for r in entries if r.split(".", 1)[0] == integration_id]
        for r in gone:
            entries.pop(r)
        if gone:
            _write(entries, scheme=scheme)
    return len(gone)
