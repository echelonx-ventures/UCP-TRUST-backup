"""Branding, message texts and request limits the operator sets on screen."""
from __future__ import annotations

import re

from ..core.errors import InvalidRequest

NAME = re.compile(r"\{([a-z_]+)\}")
DEFAULT_BRAND = {"name": "UCP-TRUST", "support_url": ""}


def check_brand(d: dict) -> dict:
    name, url = str(d.get("name") or "").strip(), str(d.get("support_url") or "").strip()
    if not 1 <= len(name) <= 60 or any(c in name for c in "<>{}\r\n"):
        raise InvalidRequest("the product name must be 1 to 60 characters, without < > { }")
    if url and not re.match(r"^(https://|mailto:)\S+$", url):
        raise InvalidRequest("the support address must start with https:// or mailto:")
    return {"name": name, "support_url": url}


def placeholders(t: dict) -> tuple[list[str], list[str]]:
    """What a message may contain, and the secret part (code or link) of which it must contain at least one."""
    return sorted({n for s, b in t["variants"].values() for n in NAME.findall(s + b)}), list(t["secret"])


def check_texts(d: dict, builtin: dict, canonical) -> dict:
    """{message: {language: {subject, body}}}. Only plain {name} placeholders of that message are allowed: the texts go through a
    formatter, and anything cleverer could read more than the message's own values."""
    if not isinstance(d, dict):
        raise InvalidRequest("texts must be an object")
    out: dict = {}
    for key, langs in d.items():
        if key not in builtin or not isinstance(langs, dict):
            raise InvalidRequest(f"there is no message {key}")
        may, secret = placeholders(builtin[key])
        for lang, v in langs.items():
            if not isinstance(v, dict) or not all(isinstance(v.get(k), str) and v[k].strip() for k in ("subject", "body")):
                raise InvalidRequest(f"{key} ({lang}) needs a subject and a text")
            subject, body = v["subject"].strip(), v["body"].strip()
            if len(subject) > 200 or len(body) > 10_000 or "\n" in subject or "\r" in subject:
                raise InvalidRequest(f"{key} ({lang}): the subject is one line of up to 200 characters, the text up to 10,000")
            used = set(NAME.findall(subject + body))
            if set("{}") & set(NAME.sub("", subject + body)) or used - set(may):
                raise InvalidRequest(f"{key} ({lang}) may only use {', '.join('{' + p + '}' for p in may) or 'no placeholders'}")
            if secret and not used & set(secret):
                raise InvalidRequest(f"{key} ({lang}) must contain {' or '.join('{' + p + '}' for p in secret)}, or people cannot continue")
            if set(NAME.findall(subject)) & set(secret):
                raise InvalidRequest(f"{key} ({lang}): codes and links belong in the text, not in the subject")
            out.setdefault(key, {})[canonical(lang)] = [subject, body]
    return out


def check_limits(d: dict, defaults: dict) -> dict:
    """{bucket: {per_minute, at_once}}; a floor keeps the operator from locking everyone out, themselves included."""
    out = {}
    if not isinstance(d, dict):
        raise InvalidRequest("limits must be an object")
    for k, v in d.items():
        if k not in defaults:
            raise InvalidRequest(f"there is no limit {k}")
        nums = [v.get("per_minute"), v.get("at_once")] if isinstance(v, dict) else [None]
        if len(nums) != 2 or any(isinstance(x, bool) or not isinstance(x, (int, float)) or not 0 < x <= 10_000_000 for x in nums):
            raise InvalidRequest(f"{k} needs per_minute and at_once, both above 0")
        if nums[1] < (1 if k.startswith("signup") else 10):
            raise InvalidRequest(f"{k}: at least 10 at once, or normal use stops working")
        out[k] = {"per_minute": nums[0], "at_once": nums[1]}
    return out


def check_origins(d: dict) -> dict:
    """{origins: [...]}: sites whose pages may call the API from a browser."""
    origins = d.get("origins")
    if not isinstance(origins, list) or len(origins) > 50 or not all(isinstance(o, str) for o in origins):
        raise InvalidRequest("origins is a list of up to 50 site addresses")
    out = []
    for o in (x.strip().rstrip("/").lower() for x in origins):
        if not re.fullmatch(r"https://[a-z0-9.-]+(:\d{1,5})?|http://localhost(:\d{1,5})?", o):
            raise InvalidRequest(f"{o or 'an empty line'} is not a site address such as https://app.example.com (without a path)")
        out.append(o)
    return {"origins": sorted(set(out))}
