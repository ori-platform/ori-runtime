# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""runtime-config-signing/v2 `ori-config-install`: what the installer asks for and accepts.

Every case runs through the installer's real URL path against a loopback server
that answers with exact bytes, and every refusal leaves the destination as it was.
"""

from __future__ import annotations

import json
import socketserver
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from urllib.request import Request

import pytest

from ori.config import installer
from ori.config.installer import (
    ConfigInstallError,
    ConfigInstallResult,
    install_signed_config,
    main,
)
from tests.test_config_installer import _write_signed_config
from tests.waiting import HOLD_S

CORPUS = json.loads(
    (
        Path(__file__).resolve().parent
        / "vectors"
        / "runtime_config_signing"
        / "install-negotiation-v2.json"
    ).read_text(encoding="utf-8")
)
INSTALLER_CASES = {case["name"]: case for case in CORPUS["installer_cases"]}
# HTTP framing ends a header line at LF, so this field value cannot be sent;
# the corpus case is decided by the parser test below.
NOT_ON_THE_WIRE = {"trailing_newline_after_the_type_refused"}
PRIOR = b"device:\n  id: prior\n"
STATUS_409 = "provisioning backend answered HTTP 409"
REDIRECT_REFUSED = installer._REDIRECT_REFUSED


@dataclass
class _Answer:
    status: int = 200
    reason: str = "OK"
    content_types: list[str] = field(default_factory=list)
    body: bytes = b""
    raw_status_line: bytes | None = None
    # Each field is sent as a `Location` line, verbatim.
    locations: list[str] = field(default_factory=list)
    # When set, the head is sent and the body is held until it is set.
    stall: threading.Event | None = None


@dataclass
class _Backend:
    url: str
    answer: _Answer
    requests: list[list[tuple[str, str]]]
    queue: list[_Answer] = field(default_factory=list)


class _Handler(socketserver.StreamRequestHandler):
    backend: _Backend

    def handle(self) -> None:
        headers: list[tuple[str, str]] = []
        self.rfile.readline()
        while True:
            line = self.rfile.readline(65537)
            if line in (b"\r\n", b"\n", b""):
                break
            name, _, value = line.decode("latin-1").partition(":")
            headers.append((name.strip(), value.strip()))
        self.backend.requests.append(headers)
        answer = (
            self.backend.queue.pop(0) if self.backend.queue else self.backend.answer
        )
        status_line = answer.raw_status_line or (
            f"HTTP/1.1 {answer.status} {answer.reason}\r\n".encode("latin-1")
        )
        head = b"".join(
            b"Content-Type: " + _wire(value) + b"\r\n" for value in answer.content_types
        )
        head += b"".join(
            b"Location: " + _wire(value) + b"\r\n" for value in answer.locations
        )
        head += (
            f"Content-Length: {len(answer.body)}\r\nConnection: close\r\n\r\n".encode()
        )
        self.wfile.write(status_line + head)
        if answer.stall is not None:
            self.wfile.flush()
            answer.stall.wait(HOLD_S)
        self.wfile.write(answer.body)


def _wire(value: str) -> bytes:
    """Latin-1, as HTTP reads a field; UTF-8 where Latin-1 cannot carry it."""
    try:
        return value.encode("latin-1")
    except UnicodeEncodeError:
        return value.encode("utf-8")


@pytest.fixture
def backend() -> Iterator[_Backend]:
    state = _Backend(url="", answer=_Answer(), requests=[])
    handler = type("Handler", (_Handler,), {"backend": state})
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    state.url = f"http://127.0.0.1:{server.server_address[1]}/runtime-config/t"
    thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def signed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> bytes:
    return _write_signed_config(tmp_path, monkeypatch).read_bytes()


def _install(backend: _Backend, destination: Path) -> ConfigInstallResult:
    return install_signed_config(
        source=backend.url,
        destination=destination,
        allow_insecure_loopback=True,
        timeout_s=5.0,
    )


def _refused(backend: _Backend, tmp_path: Path) -> ConfigInstallError:
    """Install into a directory holding a config; assert it is untouched."""
    root = tmp_path / "root"
    root.mkdir()
    destination = root / "ori.yaml"
    destination.write_bytes(PRIOR)
    with pytest.raises(ConfigInstallError) as refused:
        _install(backend, destination)
    assert destination.read_bytes() == PRIOR
    assert sorted(p.name for p in root.iterdir()) == ["ori.yaml"]
    return refused.value


def _body(case: dict[str, Any]) -> bytes:
    body = case.get("body")
    if body is None:
        return b""
    if isinstance(body, str):
        return body.encode("utf-8")
    return json.dumps(body).encode("utf-8")


def test_the_corpus_names_this_installer_s_accept_and_v2_type() -> None:
    assert CORPUS["contract"] == "runtime-config-signing/v2"
    assert CORPUS["v2_type"] == installer._V2_CONFIG_TYPE
    assert CORPUS["installer_accept"] == installer._ACCEPT


def test_the_request_asks_for_v2_by_name_with_no_parameter(
    backend: _Backend, signed: bytes, tmp_path: Path
) -> None:
    backend.answer = _Answer(content_types=[installer._V2_CONFIG_TYPE], body=signed)
    _install(backend, tmp_path / "ori.yaml")
    (request,) = backend.requests
    accept = [value for name, value in request if name.lower() == "accept"]
    assert accept == [CORPUS["installer_accept"]]
    ranges = [item.strip() for item in accept[0].split(",")]
    assert installer._V2_CONFIG_TYPE in ranges


def _on_the_backend(location: str, backend: _Backend) -> str:
    """A followed absolute `Location` moved to the loopback origin, its userinfo kept."""
    parts = urlsplit(location)
    if not parts.scheme:
        return location
    served = urlsplit(backend.url)
    userinfo = parts.netloc.rpartition("@")[0]
    netloc = f"{userinfo}@{served.netloc}" if userinfo else served.netloc
    return urlunsplit((served.scheme, netloc, parts.path, parts.query, parts.fragment))


@pytest.mark.parametrize("name", sorted(INSTALLER_CASES))
def test_each_installer_case_through_the_url_path(
    name: str, backend: _Backend, signed: bytes, tmp_path: Path
) -> None:
    """A refused `Location` is sent as written; a followed one on the loopback origin."""
    if name in NOT_ON_THE_WIRE:
        pytest.skip("not representable in HTTP framing; decided by the parser test")
    case = INSTALLER_CASES[name]
    expect = case["expect"]
    redirects = case.get("redirects", [])
    for location in redirects:
        if expect != "redirect_refused":
            location = _on_the_backend(location, backend)
        backend.queue.append(_Answer(status=302, reason="Found", locations=[location]))
    backend.answer = _Answer(
        status=case["status"],
        reason="Reason",
        content_types=case.get("content_type_fields", ["application/json"]),
        body=signed if expect in ("v2", "legacy") else _body(case),
    )
    if expect in ("v2", "legacy"):
        destination = tmp_path / "ori.yaml"
        destination.write_bytes(PRIOR)
        result = _install(backend, destination)
        assert destination.read_bytes() == signed
        assert result.device_id == "phone-01"
        return
    refused = str(_refused(backend, tmp_path))
    if expect == "redirect_refused":
        assert refused == REDIRECT_REFUSED
        assert len(backend.requests) == len(redirects)
    elif expect == "conflict_message":
        assert refused == f"{STATUS_409}: {case['body']['message']}"
    elif expect == "conflict_status_only":
        assert refused == STATUS_409
    elif case["status"] == 200:
        assert "Content-Type is not one the installer asked for" in refused
    else:
        assert refused == f"provisioning backend answered HTTP {case['status']}"


@pytest.mark.parametrize("name", sorted(INSTALLER_CASES))
def test_each_installer_case_through_the_content_type_check(name: str) -> None:
    case = INSTALLER_CASES[name]
    if case["status"] != 200:
        pytest.skip("a non-2xx answer is decided by its status")
    if case["expect"] == "redirect_refused":
        pytest.skip("decided by the redirect check")
    fields = case["content_type_fields"]
    if case["expect"] == "refused":
        with pytest.raises(ConfigInstallError):
            installer._check_content_type(fields)
        return
    installer._check_content_type(fields)
    parsed = installer._media_type(fields[0])
    assert parsed is not None
    assert (parsed[0] == installer._V2_CONFIG_TYPE) is (case["expect"] == "v2")


@pytest.mark.parametrize("listed", installer._ACCEPTED_TYPES)
def test_a_document_served_as_any_listed_type_installs(
    listed: str, backend: _Backend, signed: bytes, tmp_path: Path
) -> None:
    """The legacy document stays installable as each type `Accept` listed."""
    backend.answer = _Answer(content_types=[listed.upper()], body=signed)
    destination = tmp_path / "ori.yaml"
    _install(backend, destination)
    assert destination.read_bytes() == signed


@pytest.mark.parametrize(
    "content_types",
    [
        [],
        ["application/x-yaml", "application/x-yaml"],
        ["application/json"],
        ["application/yaml"],
        ["text/*"],
        ["application/vnd.ori.runtime-config.v2+yaml; q=1"],
        ["application/vnd.ori.runtime-config.v2+yaml; charset=utf-8; foo=bar"],
        ["application/vnd.ori.runtime-config.v2+yaml;"],
        ["application/vnd.ori.runtime-config.v2+yaml; charset="],
        ["application/vnd.ori.runtime-config.v2+yaml; charset=utf8"],
        ["application/x-yaml; format=utf-8"],
        ['application/x-yaml; charset="utf-8;"'],
        ['application/x-yaml; charset="utf-8'],
        ["application/x-yaml; charset"],
        ["application/vnd.orı.runtime-config.v2+yaml"],
        ["APPLİCATİON/VND.ORİ.RUNTİME-CONFİG.V2+YAML"],
        ["application/vnd.ori.runtime-config.v2+yaml/x"],
        ["application"],
        ['"application/x-yaml"'],
    ],
)
def test_a_type_not_asked_for_is_refused_and_writes_nothing(
    content_types: list[str], backend: _Backend, signed: bytes, tmp_path: Path
) -> None:
    backend.answer = _Answer(content_types=content_types, body=signed)
    refused = _refused(backend, tmp_path)
    assert "Content-Type is not one the installer asked for" in str(refused)


@pytest.mark.parametrize(
    "spelling",
    [
        "Application/VND.Ori.Runtime-Config.V2+YAML",
        "APPLICATION/X-YAML",
        "Text/Yaml; CHARSET=UTF-8",
        'application/octet-stream;Charset="Utf-8"',
    ],
)
def test_type_and_charset_are_compared_case_insensitively(
    spelling: str, backend: _Backend, signed: bytes, tmp_path: Path
) -> None:
    backend.answer = _Answer(content_types=[spelling], body=signed)
    destination = tmp_path / "ori.yaml"
    _install(backend, destination)
    assert destination.read_bytes() == signed


@pytest.mark.parametrize(
    "body",
    [
        b'{"reason": "runtime_config_v2_required", "reason": "x", "message": "m"}',
        b'{"reason": "x", "reason": "runtime_config_v2_required", "message": "m"}',
        b'{"reason": "runtime_config_v2_required", "message": "a", "message": "m"}',
        b'{"reason": "runtime_config_v2_required", "message": 1}',
        b'{"reason": "runtime_config_v2_required"}',
        b'["runtime_config_v2_required", "m"]',
        b'{"reason": "runtime_config_v2_required", "message": "a\\u0085b"}',
        b'{"reason": "runtime_config_v2_required", "message": "a\\u007fb"}',
        b'{"reason": "runtime_config_v2_required", "message": "a\\tb"}',
        b'{"reason": "runtime_config_v2_required", "message": "a\\u2028b"}',
        b'{"reason": "RUNTIME_CONFIG_V2_REQUIRED", "message": "m"}',
        b'{"reason": "runtime_config_v2_required", "message": "m"',
        b"\xff\xfe",
        b"",
    ],
)
def test_a_409_not_in_the_contract_s_form_reports_the_status_alone(
    body: bytes, backend: _Backend, tmp_path: Path
) -> None:
    backend.answer = _Answer(status=409, content_types=["application/json"], body=body)
    assert str(_refused(backend, tmp_path)) == STATUS_409


def test_an_oversized_409_reports_the_status_alone(
    backend: _Backend, tmp_path: Path
) -> None:
    """One byte over the cap, and valid JSON, so only the cap refuses it."""
    form = '{"reason": "runtime_config_v2_required", "message": "m"}'
    padding = " " * (installer._MAX_SOURCE_CONFIG_BYTES + 1 - len(form))
    body = (form[:-1] + padding + "}").encode()
    assert len(body) == installer._MAX_SOURCE_CONFIG_BYTES + 1
    backend.answer = _Answer(status=409, content_types=["application/json"], body=body)
    assert str(_refused(backend, tmp_path)) == STATUS_409


@pytest.mark.parametrize(
    "bomb",
    [b"[" * 100_000 + b"]" * 100_000, b'{"a":' * 50_000 + b"1" + b"}" * 50_000],
)
def test_a_deeply_nested_409_reports_the_status_alone(
    bomb: bytes, backend: _Backend, tmp_path: Path
) -> None:
    assert len(bomb) <= installer._MAX_SOURCE_CONFIG_BYTES
    backend.answer = _Answer(status=409, content_types=["application/json"], body=bomb)
    assert str(_refused(backend, tmp_path)) == STATUS_409


def _stalled_refusal(backend: _Backend, tmp_path: Path, answer: _Answer) -> str:
    answer.stall = threading.Event()
    answer.body = b"x"
    backend.answer = answer
    destination = tmp_path / "ori.yaml"
    destination.write_bytes(PRIOR)
    try:
        with pytest.raises(ConfigInstallError) as refused:
            install_signed_config(
                source=backend.url,
                destination=destination,
                allow_insecure_loopback=True,
                timeout_s=0.5,
            )
    finally:
        answer.stall.set()
    assert destination.read_bytes() == PRIOR
    return str(refused.value)


def test_a_409_whose_body_stalls_reports_the_status_alone(
    backend: _Backend, tmp_path: Path
) -> None:
    answer = _Answer(status=409, content_types=["application/json"])
    assert _stalled_refusal(backend, tmp_path, answer) == STATUS_409


def test_the_type_is_refused_before_the_body_is_read(
    backend: _Backend, tmp_path: Path
) -> None:
    """A body that never arrives would time the read out; the type refuses first."""
    answer = _Answer(content_types=["text/html"])
    assert "Content-Type is not one the installer asked for" in _stalled_refusal(
        backend, tmp_path, answer
    )


def test_an_unterminated_quoted_charset_is_refused() -> None:
    with pytest.raises(ConfigInstallError):
        installer._check_content_type(['application/x-yaml; charset="utf-8\\"'])


@pytest.mark.parametrize("status", [400, 401, 403, 404, 410, 429, 500, 502, 503])
def test_another_status_reports_itself_and_never_the_server_s_text(
    status: int, backend: _Backend, tmp_path: Path
) -> None:
    backend.answer = _Answer(
        status=status,
        reason="SERVER-REASON",
        content_types=["application/json"],
        body=json.dumps(
            {"reason": "runtime_config_v2_required", "message": "SERVER-BODY"}
        ).encode(),
    )
    refused = _refused(backend, tmp_path)
    assert str(refused) == f"provisioning backend answered HTTP {status}"
    assert refused.__cause__ is None


def test_a_409_reason_phrase_is_never_shown(backend: _Backend, tmp_path: Path) -> None:
    backend.answer = _Answer(
        status=409, reason="SERVER-REASON", content_types=["text/plain"], body=b"BODY"
    )
    assert str(_refused(backend, tmp_path)) == STATUS_409


def test_a_malformed_status_line_is_named_not_quoted(
    backend: _Backend, tmp_path: Path
) -> None:
    backend.answer = _Answer(raw_status_line=b"HTTP/1.1 2x0 SERVER-TEXT\r\n")
    refused = str(_refused(backend, tmp_path))
    assert refused == "cannot fetch generated config: BadStatusLine"


def test_the_cli_prints_the_conflict_message_and_writes_nothing(
    backend: _Backend, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    case = INSTALLER_CASES["conflict_prints_its_message"]
    backend.answer = _Answer(
        status=409, content_types=["application/json"], body=_body(case)
    )
    destination = tmp_path / "ori.yaml"
    argv = ["--source", backend.url, "--destination", str(destination)]
    assert main([*argv, "--allow-insecure-loopback"]) == 2
    err = capsys.readouterr().err
    assert err == f"ERROR: {STATUS_409}: {case['body']['message']}\n"
    assert not destination.exists()


def test_a_dry_run_checks_the_type_too(
    backend: _Backend, signed: bytes, tmp_path: Path
) -> None:
    backend.answer = _Answer(content_types=["text/plain"], body=signed)
    with pytest.raises(ConfigInstallError, match="Content-Type"):
        install_signed_config(
            source=backend.url,
            destination=tmp_path / "ori.yaml",
            allow_insecure_loopback=True,
            dry_run=True,
        )


REDIRECT_CASES = [case for case in CORPUS["installer_cases"] if "redirects" in case]


@pytest.mark.parametrize("case", REDIRECT_CASES, ids=lambda case: case["name"])
def test_each_redirect_case_against_the_corpus_s_configured_url(
    case: dict[str, Any],
) -> None:
    """Every hop as the corpus writes it, resolved against the URL that answered."""
    configured = CORPUS["configured_url"]
    origin = installer._origin(configured)
    assert origin is not None
    answering: str | None = configured
    for location in case["redirects"]:
        assert answering is not None
        answering = installer._redirect_target(location, answering, origin)
    assert (answering is None) is (case["expect"] == "redirect_refused")


@pytest.mark.parametrize(
    "location",
    [
        "http://192.0.2.1/c",
        "ftp://192.0.2.1/c",
        "file:///etc/passwd",
        "http://127.0.0.2/runtime-config/t",
        "/ok\x01/c",
    ],
)
def test_a_redirect_off_its_origin_is_refused_before_it_is_followed(
    location: str,
    backend: _Backend,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """urllib forwards the bearer token to a redirect target, so it is never followed."""
    followed: list[str] = []

    def record(self: object, request: Request, *args: object, **kwargs: object) -> None:
        followed.append(request.full_url)
        raise AssertionError("followed a redirect off https")

    monkeypatch.setattr(installer._SameOriginRedirects, "redirect_request", record)
    monkeypatch.setenv("ORI_TEST_TOKEN", "token-value")
    backend.answer = _Answer(
        raw_status_line=f"HTTP/1.1 302 Found\r\nLocation: {location}\r\n".encode()
    )
    root = tmp_path / "root"
    root.mkdir()
    with pytest.raises(ConfigInstallError) as refused:
        install_signed_config(
            source=backend.url,
            destination=root / "ori.yaml",
            bearer_token_env="ORI_TEST_TOKEN",
            allow_insecure_loopback=True,
            timeout_s=5.0,
        )
    assert str(refused.value) == REDIRECT_REFUSED
    assert followed == []
    assert list(root.iterdir()) == []
    assert len(backend.requests) == 1


@pytest.mark.parametrize(
    "header", [b"", b"URI: /runtime-config/t/next\r\n"], ids=["none", "uri_only"]
)
def test_a_redirect_with_no_location_is_refused(
    header: bytes, backend: _Backend, tmp_path: Path
) -> None:
    backend.answer = _Answer(raw_status_line=b"HTTP/1.1 302 Found\r\n" + header)
    assert str(_refused(backend, tmp_path)) == REDIRECT_REFUSED
    assert len(backend.requests) == 1


def test_a_loopback_redirect_is_followed_when_loopback_is_allowed(
    backend: _Backend, signed: bytes, tmp_path: Path
) -> None:
    location = backend.url + "/next"
    backend.queue.append(
        _Answer(
            raw_status_line=f"HTTP/1.1 302 Found\r\nLocation: {location}\r\n".encode()
        )
    )
    backend.answer = _Answer(content_types=["application/x-yaml"], body=signed)
    destination = tmp_path / "ori.yaml"
    _install(backend, destination)
    assert destination.read_bytes() == signed
    assert len(backend.requests) == 2


def test_a_response_from_a_non_https_url_is_refused_on_its_own(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The check after the download holds even if a redirect got past the handler."""

    class Landed:
        headers = {"Content-Type": "application/x-yaml"}

        def __enter__(self) -> Landed:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def geturl(self) -> str:
            return "http://192.0.2.1/c"

    monkeypatch.setattr(installer, "_open", lambda *args: Landed())
    with pytest.raises(ConfigInstallError, match=REDIRECT_REFUSED):
        install_signed_config(
            source="https://provisioning.invalid/c", destination=tmp_path / "ori.yaml"
        )
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "newurl",
    [
        "https://attacker.test/c",
        "http://provisioning.invalid/c",
        "https://provisioning.invalid:8443/c",
    ],
)
def test_the_follow_step_refuses_another_origin_on_its_own(newurl: str) -> None:
    """urllib's own resolution of `Location` is checked again before the request."""
    origin = installer._origin("https://provisioning.invalid/c")
    assert origin is not None
    handler = installer._SameOriginRedirects(origin)
    request = Request("https://provisioning.invalid/c")
    with pytest.raises(ConfigInstallError, match=REDIRECT_REFUSED):
        handler.redirect_request(request, None, 302, "Found", None, newurl)  # type: ignore[arg-type]


def test_a_response_landing_on_another_https_origin_is_refused_on_its_own(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Landed:
        headers = {"Content-Type": "application/x-yaml"}

        def __enter__(self) -> Landed:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def geturl(self) -> str:
            return "https://attacker.test/c"

    monkeypatch.setattr(installer, "_open", lambda *args: Landed())
    with pytest.raises(ConfigInstallError, match=REDIRECT_REFUSED):
        install_signed_config(
            source="https://provisioning.invalid/c", destination=tmp_path / "ori.yaml"
        )
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_every_redirect_status_is_checked_before_it_is_followed(
    status: int, backend: _Backend, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def record(self: object, *args: object, **kwargs: object) -> None:
        raise AssertionError("reached the follow step")

    monkeypatch.setattr(installer._SameOriginRedirects, "redirect_request", record)
    backend.answer = _Answer(
        status=status, reason="Moved", locations=["https://attacker.test/c"]
    )
    assert str(_refused(backend, tmp_path)) == REDIRECT_REFUSED
    assert len(backend.requests) == 1


def test_a_loopback_http_download_ignores_a_proxy(
    backend: _Backend, signed: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The token would cross to the proxy in plain text, so http goes direct."""
    monkeypatch.setenv("http_proxy", "http://192.0.2.1:9")
    monkeypatch.setenv("HTTP_PROXY", "http://192.0.2.1:9")
    monkeypatch.setenv("no_proxy", "")
    monkeypatch.setenv("NO_PROXY", "")
    backend.answer = _Answer(content_types=["application/x-yaml"], body=signed)
    destination = tmp_path / "ori.yaml"
    _install(backend, destination)
    assert destination.read_bytes() == signed
    assert len(backend.requests) == 1
