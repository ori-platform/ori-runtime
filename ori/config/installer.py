# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Install provisioning-generated Ori runtime configs after signature verification.

APK and assisted Termux provisioning paths need one narrow runtime
primitive: accept a generated config, prove it verifies with the same loader the
runtime uses, then atomically write it as ``ori.yaml``. This module deliberately
does not create configs, provision accounts, or store long-lived secrets; those
belong to the provisioning service / Android shell.
"""

from __future__ import annotations

import argparse
import asyncio
import http.client
import json
import os
import re
import sys
import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, cast
from urllib.error import HTTPError
from urllib.parse import urljoin, urlparse, urlsplit, urlunsplit
from urllib.request import (
    BaseHandler,
    HTTPRedirectHandler,
    ProxyHandler,
    Request,
    build_opener,
)

from ori.config import Config, ConfigValidationError
from ori.config._document import read_config_bytes
from ori.config._env import ENV_NAME_RE
from ori.config_set.location import (
    RecordLocation,
    RecordLocationError,
    record_location,
    service_uid,
)
from ori.config_set.lock import RecordLockError
from ori.config_set.occupancy import installation_state
from ori.config_set.start import candidate_refusal, holding_set
from ori.config_set.transitions import SetState
from ori.utils.net_utils import is_loopback_host
from ori.utils.path_utils import shown
from ori.utils.strict_json import unique_members

# Named apart from `ori.config._MAX_CONFIG_BYTES`, which bounds the runtime's own
# `ori.yaml` at 1 MiB. Two different documents, two different limits.
_MAX_SOURCE_CONFIG_BYTES = 512 * 1024
_DEFAULT_TIMEOUT_S = 10.0

# runtime-config-signing/v2 `ori-config-install`: this release loads
# runtime-config/v2, so `Accept` lists the v2 type; the other types name the
# legacy document.
_V2_CONFIG_TYPE = "application/vnd.ori.runtime-config.v2+yaml"
_ACCEPTED_TYPES = (
    "application/x-yaml",
    "text/yaml",
    "application/octet-stream",
    _V2_CONFIG_TYPE,
)
_ACCEPT = ", ".join(_ACCEPTED_TYPES)
_V2_REQUIRED_REASON = "runtime_config_v2_required"
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_OWS = " \t"
# A 409 `message` holding any of these is not one operator line.
_UNPRINTABLE_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp", "Cs"})
_DEFAULT_PORTS = {"http": 80, "https": 443}
_REDIRECT_REFUSED = (
    "config download redirect refused: it does not stay on the configured origin"
)


class ConfigInstallError(Exception):
    """Raised when a generated config cannot be safely installed."""


@dataclass(frozen=True)
class ConfigInstallResult:
    destination: Path
    device_id: str
    signer_id: str
    signed_at_ms: int | None
    dry_run: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "installed": not self.dry_run,
            "dry_run": self.dry_run,
            "destination": str(self.destination),
            "device_id": self.device_id,
            "signer_id": self.signer_id,
            "signed_at_ms": self.signed_at_ms,
        }


def install_signed_config(
    *,
    source: str,
    destination: str | Path,
    bearer_token_env: str | None = None,
    allow_insecure_loopback: bool = False,
    timeout_s: float = _DEFAULT_TIMEOUT_S,
    dry_run: bool = False,
) -> ConfigInstallResult:
    """Verify and atomically install a generated signed runtime config."""

    destination_path = Path(destination).expanduser()
    source_bytes = _read_source(
        source=source,
        bearer_token_env=bearer_token_env,
        allow_insecure_loopback=allow_insecure_loopback,
        timeout_s=timeout_s,
    )
    if not source_bytes.strip():
        raise ConfigInstallError("generated config is empty")
    if len(source_bytes) > _MAX_SOURCE_CONFIG_BYTES:
        raise ConfigInstallError(
            f"generated config exceeds {_MAX_SOURCE_CONFIG_BYTES} bytes"
        )

    destination_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        location = record_location()
        result = asyncio.run(
            _install_under_lock(location, source_bytes, destination_path, dry_run)
        )
    except (RecordLocationError, RecordLockError) as exc:
        raise ConfigInstallError(
            f"the configuration record cannot be held: {exc}"
        ) from None
    except OSError as exc:
        raise ConfigInstallError(f"the install could not complete: {exc}") from None
    return ConfigInstallResult(
        destination=destination_path,
        device_id=result.device.id,
        signer_id=str(result.security["config_signature"].get("signer_id") or ""),
        signed_at_ms=result.security["config_signature"].get("signed_at_ms"),
        dry_run=dry_run,
    )


async def _install_under_lock(
    location: RecordLocation, source_bytes: bytes, destination: Path, dry_run: bool
) -> Config:
    """Verify and replace *destination* with the record's acceptance lock held.

    The record is read and never written: a document a start would refuse over
    it is refused here, and the runtime decides the installed one when it next
    starts.
    """
    async with holding_set(
        directory=location.directory,
        runtime_state=installation_state(location, str(destination)),
        service_uid=service_uid(location),
    ) as held:
        if isinstance(held, str):
            raise ConfigInstallError(f"the install is refused: {held}")
        config = await asyncio.to_thread(
            _verify_with_runtime_loader,
            source_bytes=source_bytes,
            destination_parent=destination.parent,
            held=held,
        )
        if not dry_run:
            await asyncio.to_thread(_atomic_write, destination, source_bytes)
    return config


def _verify_with_runtime_loader(
    *, source_bytes: bytes, destination_parent: Path, held: SetState
) -> Config:
    fd = -1
    temp_path: Path | None = None
    try:
        fd, temp_name = tempfile.mkstemp(
            prefix=".ori-config-verify-",
            suffix=".yaml",
            dir=destination_parent,
        )
        temp_path = Path(temp_name)
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(source_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        config = Config.load(str(temp_path))
        refusal = candidate_refusal(held, str(temp_path))
    except ConfigValidationError as exc:
        raise ConfigInstallError(f"generated config failed validation: {exc}") from exc
    finally:
        if fd != -1:
            os.close(fd)
        if temp_path is not None:
            try:
                temp_path.unlink()
            except FileNotFoundError:
                # Cleanup is idempotent; another path may have already removed it.
                pass

    signature_cfg = config.security.get("config_signature") or {}
    if not isinstance(signature_cfg, dict) or signature_cfg.get("verified") is not True:
        raise ConfigInstallError(
            "generated config must carry a verified config_signature"
        )
    if refusal is not None:
        raise ConfigInstallError(
            f"the configuration record refuses the generated config: {refusal}"
        )
    return config


def _read_source(
    *,
    source: str,
    bearer_token_env: str | None,
    allow_insecure_loopback: bool,
    timeout_s: float,
) -> bytes:
    try:
        parsed = urlparse(source)
    except ValueError:  # a malformed bracketed host
        raise ConfigInstallError("source is not a valid URL.") from None
    if "@" in parsed.netloc:
        raise ConfigInstallError(
            "source must not carry a username or password; use --bearer-token-env."
        )
    if parsed.scheme in {"http", "https"}:
        return _fetch_https_source(
            source=source,
            bearer_token_env=bearer_token_env,
            allow_insecure_loopback=allow_insecure_loopback,
            timeout_s=timeout_s,
        )
    if parsed.scheme:
        raise ConfigInstallError("config source must be a local path or https URL")
    if bearer_token_env:
        raise ConfigInstallError("bearer-token-env is only valid for URL sources")
    path = Path(source).expanduser()
    # Admitted, not merely checked afterwards: reading the whole file first and
    # measuring it second is unbounded, and this path also followed a symlink
    # and would block on a FIFO. The cap is this module's own, deliberately
    # tighter than the runtime loader's, because what arrives here is a
    # generated document rather than one an operator may have grown.
    try:
        return read_config_bytes(str(path), max_bytes=_MAX_SOURCE_CONFIG_BYTES)
    except ConfigValidationError as exc:
        raise ConfigInstallError(
            f"cannot read generated config {shown(path)}: {exc}"
        ) from exc


def _fetch_https_source(
    *,
    source: str,
    bearer_token_env: str | None,
    allow_insecure_loopback: bool,
    timeout_s: float,
) -> bytes:
    if not _admitted_url(source, allow_insecure_loopback):
        raise ConfigInstallError(
            "remote generated configs must be fetched over https "
            "(http is allowed only for explicit loopback development)"
        )

    headers = {"Accept": _ACCEPT}
    if bearer_token_env:
        env_name = bearer_token_env.strip()
        if not ENV_NAME_RE.fullmatch(env_name):
            raise ConfigInstallError("bearer-token-env must be an environment name")
        token = os.environ.get(env_name, "").strip()
        if not token:
            raise ConfigInstallError(f"bearer token env {env_name!r} is not set")
        headers["Authorization"] = f"Bearer {token}"

    origin = _origin(source)
    if origin is None:
        raise ConfigInstallError("generated config URL names no host")
    request = Request(source, headers=headers, method="GET")
    try:
        with _open(request, timeout_s, origin) as response:
            if _origin(response.geturl()) != origin:
                raise ConfigInstallError(_REDIRECT_REFUSED)
            _check_content_type(response.headers.get_all("Content-Type") or [])
            data = response.read(_MAX_SOURCE_CONFIG_BYTES + 1)
    except ConfigInstallError:
        raise
    except HTTPError as exc:
        raise _status_refusal(exc) from None
    except http.client.HTTPException as exc:
        # Its text can quote the server's status line; name the failure only.
        raise ConfigInstallError(
            f"cannot fetch generated config: {type(exc).__name__}"
        ) from exc
    except Exception as exc:
        raise ConfigInstallError(f"cannot fetch generated config: {exc}") from exc

    if len(data) > _MAX_SOURCE_CONFIG_BYTES:
        raise ConfigInstallError(
            f"generated config exceeds {_MAX_SOURCE_CONFIG_BYTES} bytes"
        )
    return data


def _admitted_url(url: str, allow_insecure_loopback: bool) -> bool:
    parsed = urlparse(url)
    return parsed.scheme == "https" or (
        allow_insecure_loopback
        and parsed.scheme == "http"
        and is_loopback_host(parsed.hostname)
    )


_Origin = tuple[str, str, int]


def _origin(url: str) -> _Origin | None:
    """Scheme, host and effective port; userinfo is no part of it.

    `urlsplit` lowers the scheme and host, so both compare case-insensitively.
    """
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme
    if scheme not in _DEFAULT_PORTS or not parsed.hostname:
        return None
    return (
        scheme,
        parsed.hostname,
        _DEFAULT_PORTS[scheme] if port is None else port,
    )


def _redirect_target(
    location: str | None, answering_url: str, origin: _Origin
) -> str | None:
    """`Location` resolved against the URL that answered, if it stays on `origin`."""
    if not location or any(
        char in "\\ " or unicodedata.category(char) == "Cc" for char in location
    ):
        return None
    try:
        resolved = urljoin(answering_url, location)
    except ValueError:
        return None
    return resolved if _origin(resolved) == origin else None


class _SameOriginRedirects(HTTPRedirectHandler):
    """Follow a redirect only on the configured origin, checked before it is followed.

    urllib forwards `Authorization` to the redirect target, so a check after the
    download would already have sent the bearer token to it.
    """

    def __init__(self, origin: _Origin) -> None:
        self._origin = origin

    def http_error_302(
        self,
        req: Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
    ) -> IO[bytes] | None:
        if (
            _redirect_target(headers.get("Location"), req.full_url, self._origin)
            is None
        ):
            fp.close()
            raise ConfigInstallError(_REDIRECT_REFUSED)
        return super().http_error_302(req, fp, code, msg, headers)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(
        self,
        req: Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> Request | None:
        if _origin(newurl) != self._origin:
            raise ConfigInstallError(_REDIRECT_REFUSED)
        # Userinfo is no part of the origin, and urllib cannot open a URL that has it.
        parts = urlsplit(newurl)
        newurl = urlunsplit(parts._replace(netloc=parts.netloc.rpartition("@")[2]))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(
    request: Request, timeout_s: float, origin: _Origin
) -> http.client.HTTPResponse:
    handlers: list[BaseHandler] = [_SameOriginRedirects(origin)]
    if origin[0] == "http":
        # A proxy would receive the bearer token in plain text; https tunnels it.
        handlers.append(ProxyHandler({}))
    opener = build_opener(*handlers)
    return cast(http.client.HTTPResponse, opener.open(request, timeout=timeout_s))


def _status_refusal(error: HTTPError) -> ConfigInstallError:
    """A non-2xx answer: the status alone, or a 409's message in the contract's form.

    The reason phrase and any other body are the server's text and are never shown.
    """
    status = f"provisioning backend answered HTTP {error.code}"
    if error.code != 409:
        return ConfigInstallError(status)
    try:
        body = error.read(_MAX_SOURCE_CONFIG_BYTES + 1)
    except Exception:  # noqa: BLE001 - an unreadable body reports the status alone
        return ConfigInstallError(status)
    finally:
        error.close()
    message = _conflict_message(body)
    if message is None:
        return ConfigInstallError(status)
    return ConfigInstallError(f"{status}: {message}")


def _conflict_message(body: bytes) -> str | None:
    """`message` of a body of exactly `reason` and a one-line `message`, else None."""
    if len(body) > _MAX_SOURCE_CONFIG_BYTES:
        return None
    try:
        document = json.loads(body.decode("utf-8"), object_pairs_hook=unique_members())
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(document, dict) or set(document) != {"reason", "message"}:
        return None
    message = document["message"]
    if document["reason"] != _V2_REQUIRED_REASON or not isinstance(message, str):
        return None
    if any(unicodedata.category(char) in _UNPRINTABLE_CATEGORIES for char in message):
        return None
    return message


def _check_content_type(fields: list[str]) -> None:
    """Refuse a 2xx response whose `Content-Type` is not one `Accept` listed.

    One field, a listed type and subtype compared case-insensitively, and no
    parameter but a single `charset` of `utf-8`; an unparseable field is refused.
    """
    refusal = ConfigInstallError(
        "config download refused: its Content-Type is not one the installer asked for"
    )
    if len(fields) != 1:
        raise refusal
    parsed = _media_type(fields[0])
    if parsed is None:
        raise refusal
    media_type, parameters = parsed
    if media_type not in _ACCEPTED_TYPES:
        raise refusal
    if parameters and (
        len(parameters) != 1
        or parameters[0][0] != "charset"
        or parameters[0][1].lower() != "utf-8"
    ):
        raise refusal


def _media_type(field: str) -> tuple[str, list[tuple[str, str]]] | None:
    """RFC 9110 `type/subtype *( OWS ";" OWS name=value )`, lowered, or None.

    Splitting at every `;` ignores quoting: a quoted `;` can never form the one
    `charset=utf-8` parameter the check admits, so the field is refused either way.
    """
    parts = [piece.strip(_OWS) for piece in field.split(";")]
    halves = parts[0].split("/")
    if len(halves) != 2 or not all(_TOKEN.fullmatch(half) for half in halves):
        return None
    parameters: list[tuple[str, str]] = []
    for part in parts[1:]:
        name, _, raw = part.partition("=")
        value = _parameter_value(raw)
        if not _TOKEN.fullmatch(name) or value is None:
            return None
        parameters.append((name.lower(), value))
    return parts[0].lower(), parameters


def _parameter_value(raw: str) -> str | None:
    """A token, or a quoted-string with its quoted-pairs decoded; None otherwise."""
    if _TOKEN.fullmatch(raw):
        return raw
    if len(raw) < 2 or raw[0] != '"' or raw[-1] != '"':
        return None
    decoded: list[str] = []
    escaped = False
    for char in raw[1:-1]:
        if escaped:
            decoded.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == '"':
            return None
        else:
            decoded.append(char)
    return None if escaped else "".join(decoded)


def _atomic_write(destination: Path, data: bytes) -> None:
    destination_parent = destination.parent
    destination_parent.mkdir(parents=True, exist_ok=True)
    fd = -1
    temp_path: Path | None = None
    try:
        fd, temp_name = tempfile.mkstemp(
            prefix=f".{destination.name}.",
            suffix=".tmp",
            dir=destination_parent,
        )
        temp_path = Path(temp_name)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(temp_path, destination)
        _fsync_directory(destination_parent)
    finally:
        if fd != -1:
            os.close(fd)
        if temp_path is not None:
            try:
                temp_path.unlink()
            except FileNotFoundError:
                # os.replace() may have already moved it into destination.
                pass


def _fsync_directory(path: Path) -> None:
    try:
        dir_fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verify a backend-generated signed Ori config and atomically install it."
        )
    )
    parser.add_argument(
        "--source",
        required=True,
        help="Local signed config path or HTTPS URL.",
    )
    parser.add_argument(
        "--destination",
        default="ori.yaml",
        help="Destination config path to replace after verification.",
    )
    parser.add_argument(
        "--bearer-token-env",
        help="Environment variable containing a bearer token for HTTPS sources.",
    )
    parser.add_argument(
        "--allow-insecure-loopback",
        action="store_true",
        help="Allow http://localhost or http://127.0.0.1 sources for development only.",
    )
    parser.add_argument(
        "--timeout-s",
        type=float,
        default=_DEFAULT_TIMEOUT_S,
        help="HTTPS fetch timeout in seconds.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Verify without writing the destination file.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON.",
    )
    args = parser.parse_args(argv)

    try:
        result = install_signed_config(
            source=args.source,
            destination=args.destination,
            bearer_token_env=args.bearer_token_env,
            allow_insecure_loopback=args.allow_insecure_loopback,
            timeout_s=args.timeout_s,
            dry_run=args.dry_run,
        )
    except ConfigInstallError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({"ok": True, **result.to_dict()}, sort_keys=True))
    elif result.dry_run:
        print(
            "Verified signed Ori config for "
            f"{result.device_id}; dry run did not write {shown(result.destination)}."
        )
    else:
        print(
            "Installed signed Ori config for "
            f"{result.device_id} at {shown(result.destination)}."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
