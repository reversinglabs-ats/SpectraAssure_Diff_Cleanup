# Cleaning diffs from the Spectra Assure Portal

`diff-cleanup --portal` downloads a package version's `rl-diff` report from the
Spectra Assure Portal and cleans it in one step. You don't need to run `rl-secure`
locally or export the report by hand.

The Portal returns the same `rl-diff` JSON as the CLI, so the filter is identical:
`-o`, `--config`, `--explain`, and the stdout/stderr behavior all work as they do
for a local file.

## Before you start

- **A Personal Access Token.** Create one in the Portal under the user icon →
  *Personal access tokens*. Tokens expire after 90 days by default and only see
  what your account can see.
- **A version with a diff.** The Portal diffs a version against an earlier one
  (its *predecessor*), which you set with `diff_with` when uploading. The first
  version of a package has nothing to compare against, so it has no diff.
- **Analysis finished.** The diff is available only after the Portal has finished
  analyzing the version.

## Quick start

```bash
export RLPORTAL_ACCESS_TOKEN=...   # your Personal Access Token

diff-cleanup --portal my-project/my-package@1.2.0 \
  --server acme --org Acme --group Default \
  -o cleaned.json
```

```text
fetching rl-diff for my-project/my-package@1.2.0 from Portal ...
kept 139 / 1757 entries (1618 suppressed)
```

Add `--explain` to list each suppressed entry and why it was dropped.

## Where to find each value

Read them off the Portal URL you use in the browser:

| Portal URL | `--portal-host` | `--server` |
|------------|-----------------|------------|
| `https://my.secure.software/acme/...` | *(default)* | `acme` |
| `https://ca.secure.software/acme/...` | `ca.secure.software` | `acme` |
| `https://playground.secure.software/...` | `playground.secure.software` | *(leave out)* |

`--org` and `--group` are the organization and group that contain the project.
Names with spaces are fine; quote them in the shell (`--group "Team Demo"`).

## Options

| Option | Meaning | Default |
|--------|---------|---------|
| `--portal PURL` | Version to fetch: `project/package@version` (`pkg:rl/` prefix optional). Turns on Portal mode | — |
| `--server` | Instance name in `https://<host>/<instance>`. Leave out for a Portal served at the root of its host | `$RLPORTAL_SERVER` |
| `--org` | Organization | `$RLPORTAL_ORG` |
| `--group` | Group | `$RLPORTAL_GROUP` |
| `--portal-host` | Portal host name | `$RLPORTAL_HOST`, else `my.secure.software` |

The token is read **only** from `RLPORTAL_ACCESS_TOKEN`. There is no flag for it,
so it stays out of shell history and process listings.

A flag always overrides its environment variable, even when empty: `--server ""`
clears an exported `RLPORTAL_SERVER`. To avoid retyping them, export the
environment variables once:

```bash
export RLPORTAL_HOST=playground.secure.software
export RLPORTAL_ORG=Acme
export RLPORTAL_GROUP="Team Demo"

diff-cleanup --portal my-project/my-package@1.2.0 > cleaned.json
```

`--portal` cannot be combined with an input path.

## Errors

If the tool can't get a report, it prints `diff_cleanup: <reason>` to stderr and
exits with status 1.

| Message says | Cause | What to do |
|--------------|-------|------------|
| `version without a predecessor` | The version has nothing to diff against | Pick a later version, or re-upload with `diff_with` set |
| `analysis is not finished yet` | The Portal is still analyzing the version | Run again later |
| `no Portal token` | `RLPORTAL_ACCESS_TOKEN` is not set or empty | Export the token |
| `contains invalid characters` | The token has spaces or control characters inside it (trailing whitespace is stripped) | Re-copy the token |
| `Portal rejected the token` | Token is wrong, expired, or revoked | Check `RLPORTAL_ACCESS_TOKEN` |
| `Portal denied access` | The token's account can't see that org or group | Check the org, group, and your permissions |
| `not found on Portal` | Wrong host, server, org, group, or package URL | Compare with the Portal URL in your browser |
| `rate limit hit` | Too many API requests (the Portal API reference lists 30 report exports per minute) | Wait as the message says, then retry |

If the diff comes back with no entries, the tool prints a note but still succeeds:
two identical versions legitimately have an empty diff.

## Limitations

- **JSON only.** The Portal API has no `rl-html` export. To clean the interactive
  HTML report, generate it locally with `rl-secure report rl-html` and pass the
  directory.
- **Fetch only.** The tool doesn't upload or scan anything. The version and its
  diff must already exist on the Portal.

## How it works

The tool makes one request to the Portal's *Export analysis report* endpoint:

```text
GET https://<host>[/<server>]/api/public/v1/report/<org>/<group>/rl-diff/pkg:rl/<project>/<package>@<version>
Authorization: Bearer <token>
```

It percent-encodes each URL segment and uses HTTPS only: a redirect to a plain
`http://` URL is refused. The token is sent only to the Portal host: if the
request is redirected to any other host, it is sent without the token. Error text
from the server is shortened and stripped of control characters before printing,
and the token is never printed. The code is in
[`src/diff_cleanup/portal.py`](../src/diff_cleanup/portal.py) and uses only the
Python standard library.
