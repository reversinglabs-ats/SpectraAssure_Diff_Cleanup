"""Portal fetch: URL building, error mapping, token hygiene, and the CLI path.

No network: urllib is replaced with a fake opener. These prove the plumbing, not
live Portal behavior.
"""

import http.client
import io
import json
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path

import pytest

from diff_cleanup import clean_report, portal
from diff_cleanup.__main__ import main

GLASSWORM = Path(__file__).parent / "data" / "report.rl-diff-glassworm-malicious.json"
TOKEN = "rlp_SECRET-token-value"


class FakeResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    """Records the request; returns a canned status/body or raises HTTPError for >= 400."""

    def __init__(self, status: int = 200, body: bytes = b"{}", headers: dict | None = None):
        self.status, self.body, self.headers = status, body, headers or {}
        self.requests: list[urllib.request.Request] = []

    def open(self, req, timeout):
        self.requests.append(req)
        if self.status >= 400:
            hdrs = Message()
            for k, v in self.headers.items():
                hdrs[k] = v
            raise urllib.error.HTTPError(
                req.full_url, self.status, "err", hdrs, io.BytesIO(self.body)
            )
        return FakeResponse(self.status, self.body)


def fetch(opener, purl="proj/pkg@1.0", token=TOKEN):
    return portal.fetch_rl_diff(
        host="my.secure.software",
        server="demo",
        org="Org",
        group="Default",
        purl=purl,
        token=token,
        opener=opener,
    )


def err_body(msg: str) -> bytes:
    return json.dumps({"error": msg}).encode()


# --- URL building ------------------------------------------------------------


def test_report_url_shape():
    url = portal.report_url("my.secure.software", "demo", "Org", "Default", "proj/pkg@1.2.3")
    assert url == (
        "https://my.secure.software/demo/api/public/v1/report/Org/Default/rl-diff/"
        "pkg:rl/proj/pkg@1.2.3"
    )


def test_report_url_without_server_for_root_hosted_portal():
    url = portal.report_url("playground.secure.software", "", "Org", "Default", "proj/pkg@1.0")
    assert url == (
        "https://playground.secure.software/api/public/v1/report/Org/Default/rl-diff/"
        "pkg:rl/proj/pkg@1.0"
    )


def test_report_url_accepts_pkg_rl_prefix():
    a = portal.report_url("h.example", "s", "o", "g", "pkg:rl/proj/pkg@1.0")
    b = portal.report_url("h.example", "s", "o", "g", "proj/pkg@1.0")
    assert a == b


def test_report_url_percent_encodes_segments():
    url = portal.report_url("h.example", "s", "My Org", "a/b", "my proj/pkg@1.0+build")
    assert "/My%20Org/a%2Fb/rl-diff/pkg:rl/my%20proj/pkg@1.0%2Bbuild" in url


@pytest.mark.parametrize("purl", ["pkg@1.0", "proj/pkg", "a/b/c@1", "proj/pkg@", ""])
def test_parse_purl_rejects_malformed(purl):
    with pytest.raises(portal.PortalError, match="invalid package URL"):
        portal.parse_purl(purl)


@pytest.mark.parametrize(
    "host", ["https://my.secure.software", "my.secure.software/demo", "", "h.example\n"]
)
def test_report_url_rejects_bad_host(host):
    with pytest.raises(portal.PortalError, match="invalid Portal host"):
        portal.report_url(host, "s", "o", "g", "p/k@1")


@pytest.mark.parametrize("field", ["server", "org", "group"])
def test_report_url_rejects_dot_segments(field):
    args = {"server": "s", "org": "o", "group": "g"}
    args[field] = ".."
    with pytest.raises(portal.PortalError, match="path segment"):
        portal.report_url("h.example", args["server"], args["org"], args["group"], "p/k@1")


def test_report_url_rejects_dot_dot_project():
    with pytest.raises(portal.PortalError, match="path segment"):
        portal.report_url("h.example", "s", "o", "g", "../k@1")


# --- request and responses -----------------------------------------------------


def test_fetch_sends_bearer_token_and_returns_report():
    opener = FakeOpener(200, GLASSWORM.read_bytes())
    report = fetch(opener)
    assert len(report["report"]["diff"]) == 17
    req = opener.requests[0]
    assert req.get_header("Authorization") == f"Bearer {TOKEN}"
    assert TOKEN not in req.full_url


def test_fetch_requires_token():
    with pytest.raises(portal.PortalError, match=portal.TOKEN_ENV):
        fetch(FakeOpener(), token="")


def test_202_means_analysis_not_finished():
    body = err_body("Cannot get report for version that is not done with analysis")
    with pytest.raises(portal.PortalError, match="analysis is not finished"):
        fetch(FakeOpener(202, body))


def test_404_without_predecessor_explains_diff_with():
    body = err_body("Cannot get rl-diff report for version without a predecessor")
    with pytest.raises(portal.PortalError, match="diff_with"):
        fetch(FakeOpener(404, body))


def test_404_missing_version():
    with pytest.raises(portal.PortalError, match="not found on Portal"):
        fetch(FakeOpener(404, err_body("Provided version doesn't exist")))


def test_401_points_at_token_env_var():
    with pytest.raises(portal.PortalError, match=portal.TOKEN_ENV):
        fetch(FakeOpener(401, err_body("Invalid token")))


def test_429_reports_retry_after():
    opener = FakeOpener(429, err_body("Too many requests"), headers={"Retry-After": "42"})
    with pytest.raises(portal.PortalError, match="retry after 42s"):
        fetch(opener)


def test_json_error_text_is_sanitized_and_capped():
    body = err_body("\x1b[31mred\x1b[0m " + "y" * 5000)
    with pytest.raises(portal.PortalError) as exc:
        fetch(FakeOpener(500, body))
    msg = str(exc.value)
    assert "\x1b" not in msg
    assert len(msg) < 500


def test_403_message():
    with pytest.raises(portal.PortalError, match="denied access"):
        fetch(FakeOpener(403, err_body("Forbidden")))


def test_429_with_http_date_retry_after():
    when = "Wed, 21 Oct 2026 07:28:00 GMT"
    opener = FakeOpener(429, err_body("slow down"), headers={"Retry-After": when})
    with pytest.raises(portal.PortalError) as exc:
        fetch(opener)
    assert f"retry after {when}" in str(exc.value)
    assert "GMTs" not in str(exc.value)


def test_429_without_retry_after():
    with pytest.raises(portal.PortalError, match="wait a minute"):
        fetch(FakeOpener(429, err_body("slow down")))


def test_report_value_not_a_dict_is_rejected():
    body = json.dumps({"report": []}).encode()
    with pytest.raises(portal.PortalError, match="not an rl-diff report"):
        fetch(FakeOpener(200, body))


def test_non_json_error_body_is_truncated():
    with pytest.raises(portal.PortalError) as exc:
        fetch(FakeOpener(500, b"<html>" + b"x" * 5000))
    assert len(str(exc.value)) < 500


def test_report_without_diff_is_rejected():
    body = json.dumps({"report": {"info": {}}}).encode()
    with pytest.raises(portal.PortalError, match="no diff"):
        fetch(FakeOpener(200, body))


def test_non_json_success_body_is_rejected():
    with pytest.raises(portal.PortalError, match="not JSON"):
        fetch(FakeOpener(200, b"%PDF-1.7"))


@pytest.mark.parametrize("bad", ["rlp_FAKE\rtoken", "rlp_FAKE\ntoken", "rlp FAKE token"])
def test_token_with_control_chars_or_spaces_is_rejected_without_echo(bad):
    # Uses the real opener: validation must happen before http.client sees the
    # value, because its error message would echo the whole Authorization header.
    with pytest.raises(portal.PortalError, match="invalid characters") as exc:
        portal.fetch_rl_diff(
            host="127.0.0.1:9", server="", org="o", group="g", purl="p/k@1", token=bad
        )
    assert "FAKE" not in str(exc.value)


@pytest.mark.parametrize("suffix", ["\n", "\r", "\r\n", " "])
def test_trailing_whitespace_on_token_is_stripped(suffix):
    # e.g. a token read with $(cat token.txt) from a file with Windows line endings
    opener = FakeOpener(200, GLASSWORM.read_bytes())
    fetch(opener, token=TOKEN + suffix)
    assert opener.requests[0].get_header("Authorization") == f"Bearer {TOKEN}"


class RaisingOpener:
    def __init__(self, exc):
        self.exc = exc

    def open(self, req, timeout):
        raise self.exc


def test_header_value_error_from_http_client_is_not_echoed():
    leak = ValueError(f"Invalid header value b'Bearer {TOKEN}'")
    with pytest.raises(portal.PortalError) as exc:
        fetch(RaisingOpener(leak))
    assert TOKEN not in str(exc.value)


def test_incomplete_read_becomes_portal_error():
    class Truncated(FakeResponse):
        def read(self):
            raise http.client.IncompleteRead(b"partial", 100)

    class Opener:
        def open(self, req, timeout):
            return Truncated(200, b"")

    with pytest.raises(portal.PortalError, match="IncompleteRead"):
        fetch(Opener())


def test_url_error_propagates_as_oserror():
    with pytest.raises(OSError):
        fetch(RaisingOpener(urllib.error.URLError("connection refused")))


@pytest.mark.parametrize("status", [401, 403, 404, 429, 500])
def test_token_never_appears_in_errors(status):
    # Even if the server echoed the token back, our message must not carry it in
    # from the request side; we only check that we never add it ourselves.
    with pytest.raises(portal.PortalError) as exc:
        fetch(FakeOpener(status, err_body("nope")))
    assert TOKEN not in str(exc.value)


# --- redirects -------------------------------------------------------------------


def _redirect(newurl):
    handler = portal._SameHostAuthRedirect(TOKEN, "my.secure.software")
    req = urllib.request.Request("https://my.secure.software/demo/api/public/v1/report/x")
    req.add_unredirected_header("Authorization", f"Bearer {TOKEN}")
    return handler.redirect_request(req, None, 302, "Found", Message(), newurl)


def test_redirect_to_same_host_keeps_token():
    new = _redirect("https://my.secure.software/demo/other")
    assert new.get_header("Authorization") == f"Bearer {TOKEN}"


def test_redirect_off_host_drops_token():
    new = _redirect("https://storage.example.com/report.json")
    assert not new.has_header("Authorization")


@pytest.mark.parametrize(
    "newurl", ["http://my.secure.software/demo/other", "ftp://my.secure.software/x"]
)
def test_redirect_to_non_https_is_refused(newurl):
    with pytest.raises(urllib.error.HTTPError, match="non-https"):
        _redirect(newurl)


def test_refused_redirect_reason_reaches_user():
    refused = urllib.error.HTTPError(
        "http://x/", 302, "refusing redirect to a non-https URL", Message(), None
    )
    with pytest.raises(portal.PortalError, match="refusing redirect to a non-https URL"):
        fetch(RaisingOpener(refused))


def test_real_opener_uses_same_host_redirect_handler(monkeypatch):
    seen: list[object] = []

    def fake_build_opener(*handlers):
        seen.extend(handlers)
        return FakeOpener(200, GLASSWORM.read_bytes())

    monkeypatch.setattr(portal.urllib.request, "build_opener", fake_build_opener)
    portal.fetch_rl_diff(
        host="my.secure.software", server="demo", org="o", group="g", purl="p/k@1", token=TOKEN
    )
    assert any(isinstance(h, portal._SameHostAuthRedirect) for h in seen)


# --- CLI ---------------------------------------------------------------------------


@pytest.fixture
def portal_env(monkeypatch):
    monkeypatch.setenv(portal.TOKEN_ENV, TOKEN)
    opener = FakeOpener(200, GLASSWORM.read_bytes())
    monkeypatch.setattr(portal.urllib.request, "build_opener", lambda *h: opener)
    return opener


def test_cli_portal_fetches_and_cleans(portal_env, tmp_path, capsys):
    out = tmp_path / "cleaned.json"
    rc = main(
        [
            "--portal",
            "proj/pkg@1.0",
            "--server",
            "demo",
            "--org",
            "Org",
            "--group",
            "Default",
            "-o",
            str(out),
            "--explain",
        ]
    )
    assert rc == 0
    cleaned = json.loads(out.read_text())
    expected, _, _ = clean_report(json.loads(GLASSWORM.read_text()))
    assert cleaned == expected
    err = capsys.readouterr().err
    assert "kept" in err
    assert TOKEN not in err
    assert portal_env.requests[0].full_url.endswith("/rl-diff/pkg:rl/proj/pkg@1.0")


def test_cli_portal_settings_from_env(portal_env, monkeypatch, capsys):
    monkeypatch.setenv(portal.SERVER_ENV, "demo")
    monkeypatch.setenv(portal.ORG_ENV, "Org")
    monkeypatch.setenv(portal.GROUP_ENV, "Default")
    assert main(["--portal", "proj/pkg@1.0"]) == 0
    assert json.loads(capsys.readouterr().out)["report"]["diff"]


def test_cli_portal_host_from_env_and_no_server(portal_env, monkeypatch, capsys):
    monkeypatch.delenv(portal.SERVER_ENV, raising=False)
    monkeypatch.setenv(portal.HOST_ENV, "playground.secure.software")
    assert main(["--portal", "proj/pkg@1.0", "--org", "Org", "--group", "Default"]) == 0
    assert portal_env.requests[0].full_url.startswith(
        "https://playground.secure.software/api/public/v1/report/Org/Default/"
    )


def test_cli_portal_reports_missing_settings(portal_env, monkeypatch, capsys):
    for env in (portal.SERVER_ENV, portal.ORG_ENV, portal.GROUP_ENV):
        monkeypatch.delenv(env, raising=False)
    assert main(["--portal", "proj/pkg@1.0"]) == 1
    err = capsys.readouterr().err
    assert "--org" in err and "--group" in err


def test_cli_portal_and_input_are_exclusive(capsys):
    assert main(["report.json", "--portal", "proj/pkg@1.0"]) == 1
    assert "diff_cleanup: give either an input path or --portal" in capsys.readouterr().err


def test_cli_empty_portal_is_rejected_not_read_from_stdin(portal_env, capsys):
    assert main(["--portal", "", "--org", "o", "--group", "g"]) == 1
    assert "invalid package URL" in capsys.readouterr().err


def test_cli_empty_server_flag_overrides_env(portal_env, monkeypatch):
    monkeypatch.setenv(portal.SERVER_ENV, "acme")
    argv = ["--portal", "p/k@1", "--server", "", "--org", "o", "--group", "g"]
    assert main(argv) == 0
    assert portal_env.requests[0].full_url.startswith("https://my.secure.software/api/public/v1/")


def test_cli_portal_error_exits_nonzero(monkeypatch, capsys):
    monkeypatch.setenv(portal.TOKEN_ENV, TOKEN)
    opener = FakeOpener(401, err_body("Invalid token"))
    monkeypatch.setattr(portal.urllib.request, "build_opener", lambda *h: opener)
    rc = main(["--portal", "p/k@1", "--server", "s", "--org", "o", "--group", "g"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "diff_cleanup: Portal rejected the token" in err
    assert TOKEN not in err
