"""./deploy.sh --upgrade: move one container to its next major version (PLAN.md §11).

Tracks live in ansible/group_vars/all.yml. Nightly maintenance never leaves a track, so a
major upgrade means rewriting that track and re-deploying the service.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request

import yaml

from wizard.settings import ANSIBLE_DIR

GROUP_VARS = ANSIBLE_DIR / "group_vars" / "all.yml"
# --upgrade name -> key under `images:` in group_vars, which is also the role/tag name.
SERVICES = {"adguard": "adguard", "wg-easy": "wg_easy", "authelia": "authelia", "caddy": "caddy"}


def split_ref(ref: str) -> tuple[str, str]:
    slash, colon = ref.rfind("/"), ref.rfind(":")
    return (ref[:colon], ref[colon + 1 :]) if colon > slash else (ref, "latest")


def _version(tag: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", tag))


def next_track(track: str, tags: list[str]) -> str | None:
    """The track for the newest major above `track`, or None if it's already the newest.

    'caddy:2' -> 'caddy:3'. 'repo:v1.0.*' -> 'repo:v1.1.*' (AdGuard: minors can break too).
    """
    repo, tag = split_ref(track)
    if tag.isdigit():
        newer = [int(t) for t in tags if t.isdigit() and int(t) > int(tag)]
        return f"{repo}:{max(newer)}" if newer else None
    if tag.endswith("*"):
        prefix = tag[:-1]
        lead = re.match(r"\D*", prefix).group()
        current = _version(prefix)
        stable = [_version(t) for t in tags if re.fullmatch(re.escape(lead) + r"\d+(\.\d+)+", t)]
        newer = [v[: len(current)] for v in stable if len(v) > len(current) and v[: len(current)] > current]
        return f"{repo}:{lead}{'.'.join(map(str, max(newer)))}.*" if newer else None
    raise SystemExit(f"Can't work out the next major for '{track}'. Edit {GROUP_VARS} by hand.")


def registry_tags(repo: str) -> list[str]:
    """All tags of an image, via the registry API (anonymous token, works for Docker Hub and ghcr.io)."""
    host, _, path = repo.partition("/")
    if not ("." in host or ":" in host or host == "localhost"):
        host, path = "docker.io", repo
    if host == "docker.io":
        host = "registry-1.docker.io"
        path = path if "/" in path else f"library/{path}"
    url: str | None = f"https://{host}/v2/{path}/tags/list?n=1000"
    headers: dict[str, str] = {}
    tags: list[str] = []
    while url:
        try:
            resp = urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30)  # noqa: S310
        except urllib.error.HTTPError as exc:
            if exc.code != 401 or headers:
                raise SystemExit(f"Couldn't list tags for {repo}: {exc}") from exc
            challenge = dict(re.findall(r'(\w+)="([^"]*)"', exc.headers.get("WWW-Authenticate", "")))
            query = urllib.parse.urlencode({k: challenge[k] for k in ("service", "scope") if k in challenge})
            with urllib.request.urlopen(f"{challenge['realm']}?{query}", timeout=30) as tok:  # noqa: S310
                token = json.load(tok)
            headers = {"Authorization": f"Bearer {token.get('token') or token['access_token']}"}
            continue
        except OSError as exc:
            raise SystemExit(f"Couldn't list tags for {repo}: {exc}") from exc
        with resp:
            tags += json.load(resp).get("tags") or []
            link = re.search(r'<([^>]+)>;\s*rel="next"', resp.headers.get("Link", ""))
            url = urllib.parse.urljoin(url, link.group(1)) if link else None
    return tags


def current_track(key: str) -> str:
    return yaml.safe_load(GROUP_VARS.read_text())["images"][key]


def set_track(key: str, old: str, new: str) -> None:
    text, count = re.subn(
        rf"^([ \t]+{re.escape(key)}:[ \t]*){re.escape(old)}[ \t]*$",
        rf"\g<1>{new}",
        GROUP_VARS.read_text(),
        flags=re.M,
    )
    if count != 1:
        raise SystemExit(f"Couldn't find 'images.{key}: {old}' in {GROUP_VARS}. Edit it by hand.")
    GROUP_VARS.write_text(text)
