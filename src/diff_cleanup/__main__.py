"""CLI: read an ``rl-diff`` JSON report, write a noise-reduced copy."""

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

from diff_cleanup import (
    DEFAULT_DENY_KEYS,
    clean_report,
    html_report,
    is_signal,
    load_deny_keys,
    portal,
)


def _load(path: str | None) -> dict:
    if path:
        with open(path) as f:
            return json.load(f)
    return json.load(sys.stdin)


def _dump(report: dict, path: str | None) -> None:
    if path:
        with open(path, "w") as f:
            json.dump(report, f, indent=2)
            f.write("\n")
    else:
        json.dump(report, sys.stdout, indent=2)
        sys.stdout.write("\n")


def _fetch_from_portal(args: argparse.Namespace) -> dict:
    """Resolve Portal settings (flags, then environment) and download the rl-diff report.

    A flag given on the command line always wins, even when empty, so ``--server ""``
    clears an exported RLPORTAL_SERVER (needed for root-hosted Portals).
    """

    def setting(flag_value: str | None, env: str, default: str = "") -> str:
        return flag_value if flag_value is not None else os.environ.get(env, default)

    server = setting(args.server, portal.SERVER_ENV)
    org = setting(args.org, portal.ORG_ENV)
    group = setting(args.group, portal.GROUP_ENV)
    host = setting(args.portal_host, portal.HOST_ENV) or portal.DEFAULT_HOST
    missing = [
        f"--{flag} (or {env})"
        for flag, env, value in (
            ("org", portal.ORG_ENV, org),
            ("group", portal.GROUP_ENV, group),
        )
        if not value
    ]
    if missing:
        raise ValueError("--portal needs " + ", ".join(missing))
    print(f"fetching rl-diff for {args.portal} from Portal ...", file=sys.stderr)
    return portal.fetch_rl_diff(
        host=host,
        server=server,
        org=org,
        group=group,
        purl=args.portal,
        token=os.environ.get(portal.TOKEN_ENV, ""),
    )


def _run_html(args: argparse.Namespace, deny_keys: frozenset[str]) -> int:
    """Filter the diff inside an rl-html report directory, writing a cleaned copy."""
    if not args.output:
        raise ValueError("an rl-html report needs -o OUTPUT_DIR (the report is a directory)")
    src, dst = Path(args.input), Path(args.output)
    if dst.exists():
        raise ValueError(f"output directory already exists: {dst}")

    # Validate and filter up front, before copying anything, so an unreadable or
    # unsupported report fails fast instead of leaving a half-written output dir.
    text = (src / "__deps" / "data.js").read_text(encoding="latin-1")
    new_text, kept, suppressed = html_report.clean_data_js(text, deny_keys)

    if args.explain:
        _, diff = html_report.decode_blob(html_report.read_blob(text, "diffData"))
        for e in html_report.suppressed_entries(diff, deny_keys):
            keys = ", ".join(sorted(e[html_report._CHANGES]))
            print(f"suppressed  {html_report.entry_path(e)}  [{keys}]", file=sys.stderr)

    shutil.copytree(src, dst)
    (dst / "__deps" / "data.js").write_text(new_text, encoding="latin-1")
    print(
        f"kept {kept} / {kept + suppressed} entries ({suppressed} suppressed) -> {dst}",
        file=sys.stderr,
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="diff_cleanup",
        description="Suppress noise in a Spectra Assure rl-diff JSON report.",
    )
    parser.add_argument(
        "input",
        nargs="?",
        help="Path to the rl-diff JSON report, or an rl-html report directory "
        "(default: stdin for JSON).",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Where to write the cleaned report (default: stdout for JSON; "
        "required output directory for an rl-html report).",
    )
    parser.add_argument(
        "-c",
        "--config",
        help="Override the bundled allow/deny TOML with an alternate config file.",
    )
    parser.add_argument(
        "--explain",
        action="store_true",
        help="Print the change keys for each suppressed entry to stderr.",
    )
    p = parser.add_argument_group(
        "Spectra Assure Portal",
        f"Fetch the rl-diff report from the Portal instead of reading a file. The "
        f"personal access token is read only from ${portal.TOKEN_ENV}.",
    )
    p.add_argument(
        "--portal",
        metavar="PURL",
        help="Package version to fetch, as project/package@version (pkg:rl/ prefix optional).",
    )
    p.add_argument(
        "--server",
        help="Portal instance name, the <instance> in my.secure.software/<instance>; omit for "
        f"hosts that serve one instance at the root (default: ${portal.SERVER_ENV}).",
    )
    p.add_argument("--org", help=f"Portal organization (default: ${portal.ORG_ENV}).")
    p.add_argument("--group", help=f"Portal group (default: ${portal.GROUP_ENV}).")
    p.add_argument(
        "--portal-host",
        help=f"Portal host name (default: ${portal.HOST_ENV}, else {portal.DEFAULT_HOST}).",
    )
    args = parser.parse_args(argv)
    if args.portal is not None and args.input:
        print("diff_cleanup: give either an input path or --portal, not both", file=sys.stderr)
        return 1

    try:
        deny_keys = load_deny_keys(args.config) if args.config else DEFAULT_DENY_KEYS
        if args.portal is not None:
            report = _fetch_from_portal(args)
        elif args.input and Path(args.input).is_dir():
            return _run_html(args, deny_keys)
        else:
            report = _load(args.input)
        cleaned, kept, suppressed = clean_report(report, deny_keys)
    except (OSError, json.JSONDecodeError, ValueError) as err:
        print(f"diff_cleanup: {err}", file=sys.stderr)
        return 1

    if args.portal is not None and kept + suppressed == 0:
        print(
            "note: the Portal diff has no entries; the two versions may be identical",
            file=sys.stderr,
        )

    if args.explain:
        for e in report["report"]["diff"]:
            if not is_signal(e, deny_keys):
                path = e.get("file", {}).get("path") or e.get("file", {}).get("name", "<unknown>")
                keys = ", ".join(sorted(e.get("changes", {})))
                print(f"suppressed  {path}  [{keys}]", file=sys.stderr)

    _dump(cleaned, args.output)
    print(
        f"kept {kept} / {kept + suppressed} entries ({suppressed} suppressed)",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
