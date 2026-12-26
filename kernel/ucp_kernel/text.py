"""Search-token normalization shared by every SearchIndex provider, so that each one matches the same way (CT-SRCH):
case folding, diacritics removed, Cyrillic and Greek transliterated to Latin, split on anything not a letter or digit.
"""
from __future__ import annotations

import re
import unicodedata

# Minimal transliteration for cross-script matching (Cyrillic and Greek to Latin). A production
# provider delegates to the Language Services transliteration adapter (CAP-LNG-01.4).
_TRANSLIT = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e", "ж": "zh", "з": "z", "и": "i", "й": "i",
    "к": "k", "л": "l", "м": "m", "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "у": "u", "ф": "f",
    "х": "kh", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "shch", "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya",
    "α": "a", "β": "v", "γ": "g", "δ": "d", "ε": "e", "ζ": "z", "η": "i", "θ": "th", "ι": "i", "κ": "k", "λ": "l",
    "μ": "m", "ν": "n", "ξ": "x", "ο": "o", "π": "p", "ρ": "r", "σ": "s", "ς": "s", "τ": "t", "υ": "y", "φ": "f",
    "χ": "ch", "ψ": "ps", "ω": "o", "ß": "ss",
}


_DIGRAPHS = [("ου", "ou"), ("μπ", "b"), ("ντ", "d"), ("γκ", "g")]


def normalize_tokens(text: str) -> list[str]:
    t = unicodedata.normalize("NFKD", text.casefold())
    t = "".join(ch for ch in t if not unicodedata.combining(ch))
    for digraph, latin in _DIGRAPHS:
        t = t.replace(digraph, latin)
    t = "".join(_TRANSLIT.get(ch, ch) for ch in t)
    return [w for w in re.split(r"[^0-9a-z]+", t) if w]
