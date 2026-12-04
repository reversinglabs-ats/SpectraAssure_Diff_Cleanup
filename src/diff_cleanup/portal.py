"""Fetch an ``rl-diff`` report from the Spectra Assure Portal API.

The Portal exports the same ``rl-diff`` JSON that ``rl-secure report rl-diff``
writes, so once fetched it goes through :func:`diff_cleanup.clean_report`
unchanged. This module is transport only:

    GET https://{host}[/{server}]/api/public/v1/report/{org}/{group}/rl-diff/pkg:rl/{project}/{package}@{version}
    Authorization: Bearer <personal access token>

``server`` is the instance path segment used on shared hosts such as
``my.secure.software/<instance>``; hosts that serve one instance at the root (for
example ``playground.secure.software``) take no server.

Behavior per the Portal's public OpenAPI spec (``getVersionReport``):

* ``200`` — the report JSON.
* ``202`` — the version has not finished analysis yet (body: ``{"error": ...}``).
* ``404`` — version missing, or "Cannot get rl-diff report for version without a
  predecessor" when there is nothing to diff against.
* ``401``/``403``/``429``/... — ``{"error": ...}`` bodies.

The Portal API has no ``rl-html`` export, so only the JSON path is supported here.

Stdlib only (``urllib``), matching the project's no-dependency rule. The token is
sent with :meth:`~urllib.request.Request.add_unredirected_header` and re-attached
on a redirect only when it stays on the same https host, so it is never forwarded
to another server.
"""

import http.client
import json
import re
import urllib.error
import urllib.request
from typing import Any, Protocol
from urllib.parse import quote, urlsplit

DEFAULT_HOST = "my.secure.software"
# Name of the env var holding the token, not a secret (Bandit B105 false positive).
TOKEN_ENV = "RLPORTAL_ACCESS_TOKEN"  # nosec B105
HOST_ENV = "RLPORTAL_HOST"
SERVER_ENV = "RLPORTAL_SERVER"
ORG_ENV = "RLPORTAL_ORG"
GROUP_ENV = "RLPORTAL_GROUP"

_TIMEOUT = 120  # seconds; large diffs can take a while to render server-side
_MAX_ERROR_TEXT = 300

# All matched with fullmatch: ``$`` alone would also accept a trailing newline.
_PURL_RE = re.compile(r"(?:pkg:rl/)?([^/@]+)/([^/@]+)@([^/]+)")
_HOST_RE = re.compile(r"[A-Za-z0-9.-]+(?::\d+)?")
# Visible ASCII only: anything else (CR, LF, spaces) would make http.client raise
# an error whose message echoes the whole Authorization header.
_TOKEN_RE = re.compile(r"[\x21-\x7e]+")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


class PortalError(ValueError):
    """A Portal request failed in a way the user can act on."""


class _Opener(Protocol):
    def open(self, req: urllib.request.Request, timeout: float) -> Any: ...


def parse_purl(purl: str) -> tuple[str, str, str]:
    """Split ``[pkg:rl/]project/package@version`` into its three parts."""
    m = _PURL_RE.fullmatch(purl.strip())
    if not m:
        raise PortalError(
            f"invalid package URL {purl!r}: expected project/package@version "
            "(optionally prefixed with pkg:rl/)"
        )
    project, package, version = m.groups()
    return project, package, version


def report_url(host: str, server: str, org: str, group: str, purl: str) -> str:
    """Build the ``rl-diff`` export URL, percent-encoding each user-supplied segment."""
    if not _HOST_RE.fullmatch(host):
        raise PortalError(
            f"invalid Portal host {host!r}: give a bare host name like {DEFAULT_HOST}"
        )
    for label, value in (("organization", org), ("group", group)):
        if not value:
            raise PortalError(f"Portal {label} is empty")
    project, package, version = parse_purl(purl)
    for value in (server, org, group, project, package, version):
        if value in (".", ".."):
            raise PortalError(f"invalid Portal path segment {value!r}")

    def q(s: str) -> str:
        return quote(s, safe="")

    instance = f"/{q(server)}" if server else ""
    return (
        f"https://{host}{instance}/api/public/v1/report/{q(org)}/{q(group)}/rl-diff/"
        f"pkg:rl/{q(project)}/{q(package)}@{q(version)}"
    )


class _SameHostAuthRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse non-https redirects; re-attach the bearer token only to the same host."""

    def __init__(self, token: str, netloc: str) -> None:
        self._token = token
        self._netloc = netloc

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        target = urlsplit(newurl)
        if target.scheme != "https":
            raise urllib.error.HTTPError(
                newurl, code, "refusing redirect to a non-https URL", headers, fp
            )
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and target.netloc == self._netloc:
            new.add_unredirected_header("Authorization", f"Bearer {self._token}")
        return new


def _error_text(body: bytes) -> str:
    """Pull the Portal's ``error``/``message`` out of a response body, or a short excerpt.

    Server text is untrusted: control characters are replaced and length is capped
    so a hostile response can't flood or restyle the terminal.
    """
    try:
        data = json.loads(body)
    except ValueError:
        data = None
    text = None
    if isinstance(data, dict):
        for key in ("error", "message", "detail"):
            if isinstance(data.get(key), str):
                text = data[key]
                break
    if text is None:
        text = body.decode("utf-8", errors="replace")
    text = _CONTROL_RE.sub(" ", text).strip()
    return text[:_MAX_ERROR_TEXT] or "(empty response)"


def fetch_rl_diff(
    *,
    host: str,
    server: str,
    org: str,
    group: str,
    purl: str,
    token: str,
    opener: _Opener | None = None,
) -> dict:
    """Download a version's ``rl-diff`` report from the Portal and return it as a dict.

    Raises :class:`PortalError` with an actionable message on any non-200 response,
    a malformed response, or a body that is not an ``rl-diff`` report. Connection
    failures surface as ``urllib.error.URLError`` (an ``OSError``).
    """
    token = token.strip()
    if not token:
        raise PortalError(f"no Portal token: set the {TOKEN_ENV} environment variable")
    if not _TOKEN_RE.fullmatch(token):
        # Never echo the value: it is (almost) a secret.
        raise PortalError(f"{TOKEN_ENV} contains invalid characters (spaces or control characters)")
    url = report_url(host, server, org, group, purl)
    netloc = urlsplit(url).netloc
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    req.add_unredirected_header("Authorization", f"Bearer {token}")
    active: Any = opener or urllib.request.build_opener(_SameHostAuthRedirect(token, netloc))

    try:
        with active.open(req, timeout=_TIMEOUT) as resp:
            status = resp.status
            body = resp.read()
    except urllib.error.HTTPError as err:
        if 300 <= err.code < 400:
            # Only reached when our redirect handler refused the redirect.
            raise PortalError(f"{purl}: Portal sent HTTP {err.code}: {err.msg}") from None
        try:
            err_body = err.read()
        except (OSError, http.client.HTTPException):
            err_body = b""
        raise PortalError(_describe_http_error(err.code, err_body, err.headers, purl)) from None
    except http.client.HTTPException as err:
        # Not an OSError (e.g. IncompleteRead on a dropped connection): report it cleanly.
        raise PortalError(f"{purl}: connection to Portal failed ({type(err).__name__})") from None
    except ValueError:
        # http.client raises ValueError for malformed header values, with the value
        # in the message; it may contain the token, so never pass the message on.
        raise PortalError(f"{purl}: could not build a valid request to the Portal") from None

    if status == 202:
        raise PortalError(
            f"{purl}: analysis is not finished yet ({_error_text(body)}); try again later"
        )
    if status != 200:
        raise PortalError(f"{purl}: unexpected HTTP {status} from Portal: {_error_text(body)}")

    try:
        report = json.loads(body)
    except ValueError as err:
        raise PortalError(f"{purl}: Portal returned a response that is not JSON ({err})") from None
    if not isinstance(report, dict) or not isinstance(report.get("report"), dict):
        raise PortalError(f"{purl}: Portal response is not an rl-diff report")
    if "diff" not in report["report"]:
        raise PortalError(
            f"{purl}: Portal report has no diff; the version may have no predecessor "
            "to compare against (upload it with diff_with set)"
        )
    return report


def _describe_http_error(code: int, body: bytes, headers: Any, purl: str) -> str:
    reason = _error_text(body)
    if code == 401:
        return f"Portal rejected the token ({reason}); check {TOKEN_ENV}"
    if code == 403:
        return (
            f"Portal denied access to {purl} ({reason}); check the org/group and token permissions"
        )
    if code == 404:
        if "predecessor" in reason.lower():
            return (
                f"{purl}: {reason}. Upload the version with diff_with set to an earlier "
                "version so the Portal has something to diff against"
            )
        return f"{purl}: not found on Portal ({reason}); check server, org, group and package URL"
    if code == 429:
        retry = (headers.get("Retry-After") or "").strip() if headers is not None else ""
        if retry.isdigit():
            hint = f"; retry after {retry}s"
        elif retry:
            hint = f"; retry after {_CONTROL_RE.sub(' ', retry)[:64]}"
        else:
            hint = "; wait a minute and try again"
        return f"Portal rate limit hit ({reason}){hint}"
    return f"{purl}: Portal returned HTTP {code}: {reason}"
