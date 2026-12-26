"""Lexer for CPL 1.0 (architecture §14.1.4, lexical grammar and token disambiguation)."""
from __future__ import annotations

import re
from dataclasses import dataclass

from .values import is_duration_token

KEYWORDS = {
    "cpl", "policy", "policyset", "rule", "target", "when", "otherwise", "let", "in", "and", "or",
    "not", "implies", "any", "all", "none", "PERMIT", "DENY", "CHALLENGE", "DEFER", "OBLIGATE",
    "obligations", "advice", "explain", "layer", "kind", "combining", "priority", "mode",
    "jurisdictions", "inherit", "overridable", "override_constraints", "true", "false", "null",
    "default", "related", "contains", "subset_of", "intersects", "matches", "if", "scope", "salience",
}

ROOTS = {
    "subject", "actor", "principal_of_record", "resource", "action", "context", "env", "trust", "risk",
    "consent", "jurisdiction", "delegation", "agent", "device", "session",
}

_UID = re.compile(r"urn:ucp:[a-z_]+:[a-z0-9_-]+:[a-z0-9_-]+:[A-Za-z0-9_-]+")
_TS = re.compile(r"@\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z")
_IDENT_TAIL = re.compile(r"[A-Za-z0-9_]*")
_CODE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_CODE_SEG = re.compile(r"\.[A-Z0-9_]+")
_ACTION_SEG = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
OPS = ["==", "!=", "<=", ">=", "<", ">", "+", "-", "*", "/", "=", "(", ")", "[", "]", "{", "}", ",", ":", ".", "|"]


class LexError(Exception):
    def __init__(self, msg, line, col):
        super().__init__(f"{line}:{col}: {msg}")
        self.line, self.col = line, col


@dataclass
class Token:
    kind: str   # KW IDENT CODE ACTION STRING INT DEC DUR TS UID OP EOF
    text: str
    line: int
    col: int
    value: object = None

    def __repr__(self):
        return f"{self.kind}({self.text!r})@{self.line}:{self.col}"


def tokenize(src: str) -> list[Token]:
    toks: list[Token] = []
    i, n, line, col = 0, len(src), 1, 1

    def adv(k):
        nonlocal i, line, col
        for _ in range(k):
            if src[i] == "\n":
                line, col = line + 1, 1
            else:
                col += 1
            i += 1

    while i < n:
        c = src[i]
        if c in " \t\r\n":
            adv(1)
            continue
        if c == "#":
            while i < n and src[i] != "\n":
                adv(1)
            continue
        if src.startswith("/*", i):
            end = src.find("*/", i + 2)
            if end < 0:
                raise LexError("unterminated comment", line, col)
            adv(end + 2 - i)
            continue
        sl, sc = line, col
        if c == '"':
            j, out = i + 1, []
            while True:
                if j >= n or src[j] == "\n":
                    raise LexError("unterminated string", sl, sc)
                ch = src[j]
                if ch == '"':
                    break
                if ch == "\\":
                    nxt = src[j + 1] if j + 1 < n else ""
                    if nxt in '"\\':
                        out.append(nxt); j += 2
                    elif nxt == "n":
                        out.append("\n"); j += 2
                    elif nxt == "t":
                        out.append("\t"); j += 2
                    elif nxt == "u" and re.match(r"[0-9a-fA-F]{4}", src[j + 2:j + 6] or ""):
                        out.append(chr(int(src[j + 2:j + 6], 16))); j += 6
                    else:
                        raise LexError("invalid escape", sl, sc)
                else:
                    out.append(ch); j += 1
            text = src[i:j + 1]
            adv(j + 1 - i)
            toks.append(Token("STRING", text, sl, sc, "".join(out)))
            continue
        if c == "@":
            m = _TS.match(src, i)
            if not m:
                raise LexError("invalid timestamp literal", sl, sc)
            adv(m.end() - i)
            toks.append(Token("TS", m.group(0), sl, sc, m.group(0)[1:]))
            continue
        if c.isdigit():
            m = re.compile(r"\d+(\.\d+)?").match(src, i)
            text = m.group(0)
            adv(len(text))
            toks.append(Token("DEC" if "." in text else "INT", text, sl, sc))
            continue
        if c.isalpha() or c == "_":
            m = _UID.match(src, i)
            if src.startswith("urn:ucp:", i) and m:
                adv(m.end() - i)
                toks.append(Token("UID", m.group(0), sl, sc, m.group(0)))
                continue
            j = i + 1 + len(_IDENT_TAIL.match(src, i + 1).group(0))
            word = src[i:j]
            if word in KEYWORDS:
                adv(j - i)
                toks.append(Token("KW", word, sl, sc))
                continue
            # ActionCode: Identifier ":" Identifier ("." Identifier)*, colon followed directly by a letter
            if j + 1 < n and src[j] == ":" and (src[j + 1].isalpha() or src[j + 1] == "_"):
                k = j + 1
                seg = _ACTION_SEG.match(src, k)
                k = seg.end()
                while k + 1 < n and src[k] == "." and (src[k + 1].isalpha() or src[k + 1] == "_"):
                    k = _ACTION_SEG.match(src, k + 1).end()
                text = src[i:k]
                adv(k - i)
                toks.append(Token("ACTION", text, sl, sc, text))
                continue
            if is_duration_token(word):
                adv(j - i)
                toks.append(Token("DUR", word, sl, sc, word))
                continue
            if _CODE.match(word):
                k = j
                while True:
                    m = _CODE_SEG.match(src, k)
                    if not m:
                        break
                    k = m.end()
                text = src[i:k]
                adv(k - i)
                toks.append(Token("CODE", text, sl, sc, text))
                continue
            adv(j - i)
            toks.append(Token("IDENT", word, sl, sc))
            continue
        for op in OPS:
            if src.startswith(op, i):
                adv(len(op))
                toks.append(Token("OP", op, sl, sc))
                break
        else:
            raise LexError(f"unexpected character {c!r}", sl, sc)
    toks.append(Token("EOF", "", line, col))
    return toks
