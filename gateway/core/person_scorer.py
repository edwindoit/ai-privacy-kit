"""Compact 7-language zero-dependency stdlib PERSON context scorer.

Implements ``MultiLangPersonScorer`` — a fast, readable, 2-layer sparse
hand-weighted context scorer supporting 7 languages out of the box:
English (EN), Dutch (NL), German (DE), French (FR), Spanish (ES), Italian (IT),
and Portuguese (PT), plus common Nordic and Polish names.

Architecture:
- **Zero third-party dependencies** (Python 3.11+ stdlib only; no cycles with
  other ``gateway.core`` modules).
- **Clean provenance only:** Compact ``zlib``+base64 lexicons built strictly
  from original curated statistical knowledge of everyday public names and
  linguistic stopword/anti-lexicon lists (see ``DATA_LICENSES.md``).
- **Layer 1 (Linear O(N) Scanner & Token Features):** Single-pass character
  tokenizer (zero regex backtracking) with structural code/Markdown/heading
  masking, capitalization/initial/CamelCase/snake_case detection, lexicon
  priors, 7-language honorific/greeting/verb/sign-off/speaker cues, and strict
  code/tech/eponym/institutional anti-rules.
- **Layer 2 (Multi-Token Span Scoring & Resolution):** Evaluates 1-to-5 token
  candidate spans (including EN/NL/DE/FR/ES/IT/PT surname particles and
  initials), strips leading honorifics/greetings/verbs cleanly, supports a safe
  lowercase casual-chat rule and an O(N) ``extra_known_names`` hook, resolves
  overlaps deterministically, and performs one linear pass of same-document
  coordination and first-name coreference.
"""

from __future__ import annotations

import base64
import math
import zlib
from collections.abc import Collection
from dataclasses import dataclass

SUPPORTED_LANGUAGES: tuple[str, ...] = ("en", "nl", "de", "fr", "es", "it", "pt")


def _decode_wordset(blob: str) -> frozenset[str]:
    raw = zlib.decompress(base64.b64decode(blob)).decode("utf-8")
    return frozenset(line for line in raw.splitlines() if line)


# ---------------------------------------------------------------------------
# Compact zlib+base64 Clean 7-Language Lexicons (MIT/Public-Domain/CC0)
# ---------------------------------------------------------------------------

# _UNAMB_GIVEN_Z: 1286 words, 5256 b64 bytes
_UNAMB_GIVEN_Z = (
    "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"
    "7xve/wMrwGCw"
)

# _AMB_GIVEN_Z: 200 words, 768 b64 bytes
_AMB_GIVEN_Z = (
    "eNolk022pCAMhefZZVRKUSA2oNXWbnrYW+jp21h/oc7x3vATSLwJqovooqIxB6efv6JpYp4ylKdQ"
    "4VOrYR7RsoZB6cusliJ61shC7aLXejU3/cpFJm0yhZQUZha1zAxjSjIlPYJMxjfJVM0OPOtVTGYt"
    "ywNXdeqEn7kFhEFsbVpjH9bXtjhctxpbJ4DMSeshsyX2rLROzO/o8mxns9OvNFA1rvD1kUXxXji8"
    "YIJbS1ZDw+ZYVsOyVsNbgtYkIZH7+K1QiSChcaeWD/PW63fjDvLS2Df4kVfg4lcyosJfCp7Xi2Oz"
    "DXMMbrKG7FCoBFmjRYYJ+daqnIBLl/V6ZNMEiqNBNUMf6rIFJezGf8p2FRcwoo3E+5FdyWPnzE5S"
    "e2hXc/75h4lZdkqxGw787G7V9diNLcP3StFgMjo0gkcOUjo4dVyUPQ2VYSg4iAubpJgeScmeRVA/"
    "2cql6SoKfSRrANUxBpHyZ69e1kYOWX+DR3KIDjTP/F4OdUbOJhlhcky6VmtjUJx9w6qHKWEB9GWJ"
    "VKOJpUhRrHeTU5OhMF19IM+p3RFHRU79yDmqfIZSHjmjx8PQVnAGnK/XMrx/XZH2ryRZA+Eqd0AH"
    "SHRqRdBKINbMQZ7kqk7Byad4XdMjTXlXjYo2zaB0HWzSaIe2ubDtwM2SIyw82kZpE905BghIg4OM"
    "PtL18TbrpNRJuZujSPdw/Ul43IS6Sewehbvj3PG/I1d3DNHf3ipvrQv0EP3tr/YdRz+9Lb3k54+/"
    "//8LoXym"
)

# _UNAMB_SURNAMES_Z: 1441 words, 6812 b64 bytes
_UNAMB_SURNAMES_Z = (
    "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"
)

# _AMB_SURNAMES_Z: 882 words, 3376 b64 bytes
_AMB_SURNAMES_Z = (
    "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"
    "779Mr+/2C+D60f8TXD/sev8/Ph/J7A=="
)

# _COMMON_WORDS_Z: 1598 words, 6268 b64 bytes
_COMMON_WORDS_Z = (
    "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"
    "WVZHoX8mPf7E4Bh2g2MiX1JU8P8B1JQTbQ=="
)

# _TECH_PLACE_ORG_Z: 622 words, 3112 b64 bytes
_TECH_PLACE_ORG_Z = (
    "eNpNmMvO67gRhPd8mwTJvA8tURItidThxbb8NoMEyJwJZhEEmEUwO79YviL152ThrhLFm8hmddN/"
    "OmzOz5hGY4eDX/ExZGMdvyn5wTZYAZ+2OKzGrna33tjN7TYs9iK+k8/PoePfIrju1iZQNebgLhYY"
    "advdFhskFR9eb3f7jjTfeU95G7pj6GTtBXmKMRVoLm57OBc6TaPdYZ/vvWUYU/T0FObN+iysmyYT"
    "sr9tDBbKkuLhBzE/J/vw5RR/unR8oboOD0Y09rDDQqvDbSOjU36wBMehng7mkgb9FgxzSGFxQB48"
    "dbJWJnvXDO1ybrYkPr8s4rKMUDaLrbn40CDZTU0v5n6w63V7CbR5PWn6rqzljRUP2JvbsGlgmYOF"
    "ZffTXxqo+HTMilrO332YwW3uz6C74Hr8Vq+Cunf8/BNMc3ufNn+/sMPnt4YYP9MynZDtZiNQbnVY"
    "XRF72jSqfdzirMnFoIe4Oc0BR3S2viC54A23ZGcrm/12gbuwzZGNa8/v9tqNquv29sY9Mb74vIA1"
    "t0/vmEVeDm8U+3zvfX/+6HVqMIMdxxMbLB0ONs1RtvRlG9hDuRdvFltmtn9YcDnVWXxQaYq766Bl"
    "GzZbR543r9+wLrFmPca7NgysY7cTDkrBbldsHLt5Yf1+02htvVS6H1E9xDBt1YWh0Vw3QbEcJc7y"
    "EPHexWqfhogDD/nglyaMHh5mqPq080iOgtEGDmZaRTyEAzTa9GRXR1vsGGczupu+fXTuyM5R0W1T"
    "wfZ2Tm9C78GFKMOxAfJa4gHWkjkdF26SgNE9XCiq5GdfLNKi7R9ZwGt8nweJ0njn6NIjR2REftSA"
    "4uSGpYiVvaqzWAK+RXGWZ431Jo8c8bjxBjhtLJUnuC+52z6LWjSvz9+/vr87QavrxtlhfLjVNC/G"
    "+TAukUkbx0ktfsiuHXm3+ZdPxoVZjuWkN3Qs9PrmToQ8OTaVpYmncflW/Ua9fDRp7Bi3RnCiBssX"
    "XuWff9kLW4GUxFV8atTSuYqe2Q7uAhW/+hZPFsWZmLiUS7idZnJ8qDWTn3fZ0GY++eSm+GoY3s7g"
    "lXnFxtRcbVK7iADc6S7ZViRAjhpymi7yayfrVFHrxpJDrS7q72tjvdL783tuy6WHzz/sF3q9du6W"
    "R2Ggwoz4tWM4E61mt/vggeAeVjDJxM6LzOcX9GF2aVeLBt5e5DTz0mr59nNWdqk3wWaBTUfJsDbI"
    "wxxZnBmIMwI0R50eosakvQKP5Rt1UgzoKbsyp2Mwc/VmQY6JeeAuL/rCCAnMk+4Xe6T4OsG8okhm"
    "cXbMAzEUhqLS2eLY4E2iC932ZiIbBWYfVgZpvkefLsW1AuWtiS9+U+xCgfCftrULutR0cYl8yxLj"
    "NOIAh1nKzsClHM1ks9R55kMmy+YytvFMRO39jiehKYajwDJSZdN2N/xVSEA2PsIORANIrrdL/wf2"
    "QnopLcR1kCd0Fr4wdnJVdOELm6M0TjASntjPz+rrbh2bC3BqsA/bTB6SR6bv9mXuLkM8Xn/PhJf7"
    "s5jVTmQWK8qGsINVi766E3VHRFYt1fpDTVfOAbVjkcKsVdHOERjM+vl9CwYFJyBtZnOuXmFu0/Y1"
    "ON5+Bqs0ZPNEHyMPIykBJPcAgQ+1uEXbQfVY8UY2hNEQAbL7BrDtRPbWMRA7JNuB6Wzo/XZSTgqW"
    "W5ZQoAObstsxkRjJq7UpLdrsdlOY5VCgUcqloCQYiKdUcYzP0Eh8CLJrc2+MWZmdg7g75Jec7hYr"
    "6wHbByVMdO+KbWbDvvwQze7t7rFDijkSQ3bmwWYJLqs6SaYlPGbfXgaHn6OmQ4QjB8MLmKJinzIo"
    "QoB0ZT8zh5AUtH/L53sf7vOf/vbzR68dSO5YoGCPrUMkMAdLWAjIc/fU/zEV5nIXlAmhFy4/XuEE"
    "0wm+SjOqx8GhlufkBH/fnVwGUbhb7IvVbxsto7qRvcDG9Oz1YqqOqYMPR0bWyOeXWQ3S054NrprK"
    "0k04doPLMPjD60CGzx8pNKGIpIaLibes8mDIhAcTuwuRbb1MJLtyoYmwXJt8XtCSDpF5a3BFOFFO"
    "NmlVIaNrT3GqnZzEmpgRn8jZiTr/sZYtRvp9LIasWRFbasBRPFC1tEcwEfMbsAqCZj+/CTIyeJpj"
    "nMzBOptjOczh+a2s6LHZ80lbfPnQtx9xlK4fsU3siG3vAKeyniwJJfng59+dpBKbrTPO1YnDEzoj"
    "V3BfVNr2RX8VzWVO7gf5tjXaEocjWTvLdkPWrLDL6jMW38e6H8oKcZ6aRZXbHjXp/qM5n6OuIQOk"
    "SKCARRXOErUB3558UbI3cuf9G8STaKBCQ8GSJ2F3XFM9sdgAPgvQT4rciRIbXw9AlIm07DThAdS3"
    "LAGTuW5PKfO23k4MjTPRLXmA4KCE90ZSoMhkm3VySITYO7WEPJ3UqBH/BlFIbUceV4MfFS4PpZGC"
    "diAcyDiRSXOYJUcQ7WF2kTw2u6TQmN3DS2A60mqxf/7rT4Iwo80QLnCcv+y5RtCKKwEZMBhmTjWp"
    "NDkeF9Yc4pMkBpnLHHWGOlqwAYbTtLTLCpBz5VqKMw0VZDrpeKf9wYFR/MninEENzvYSIeQM/OyG"
    "xuynKBmFyWqbeVOUBhSVlKgbAGFc4pall7OoP/Suyl+AUmauGyZXp7wq1z5i9W89HFb3OMjnl7HB"
    "917p85sSp0z40TgP91bpg94f/v12xIZ8bdHTI7tYTiy2vC/Ry+cYOHpF7tUSEFKiPRudfDKcHcK9"
    "Axsy2fEWn9BEBhS58pI2yfdunoS9cOPTRxWctMT1pEnEg7onY4l1Aq5Wwrq12xBr4Sa/gtU1TSkk"
    "T6VS2ZQn+0pVSq84XrmilWqoIeGXZoGlHZxaJn79dlAfhnD6sEyeLO/BF7Us9cEFWXuqfw7kukTj"
    "tlSgVBtAzXA/rs4CXZ8fOEW3DVheGYZ7ELrS2HO+x8amPjj4j7qtqNJT6UJ/9bQKNeQD2T4bkFpU"
    "83S3ldQTkEyCQVW5UmZ7HOYpR+QGRvClKZnUXBnKPOM0mRfredpmuGufEf05681LON/yba5sEGQo"
    "4jBvRxw1bzQS8SWlhKIE76qcwLy7S7xxg3y5wfsZddjexBLV+Pzc/wUiQdd+K4P/L4cFyak="
)

# _MONTHS_DAYS_Z: 164 words, 656 b64 bytes
_MONTHS_DAYS_Z = (
    "eNpFU1uO2zAM/NctFZtRmNrSlpKcJrcpUGARYG/QT1+sM5S9BTScMV+SLTpeTJcQU6mthFh6g9n/"
    "wn4YwRithNgT0Ws7qNcQNybMMhGyXsQOYQLxIk4vhZUwK9aZoZOeSnJtMUGsMU83enKd6UBJWSXr"
    "FCk0JzryLDaiOYuNyv19tBW4SrjKhbhYVH+ww2k92sl6iifEJibqOXgpHPnKJcreV2aazhF5+3uE"
    "k+TM1knLJnirwfsXRE+5hHvMhLcEc9dBevCTvLHVXToa3DuOUEG6LNLIaNAX4lZo1Y1L1HZGs9B4"
    "OKubEpaeFqeMprByEs5GrmGNWDHzA4KtwYq9YBNeAqQEhRHTjXam01hrTcZD85Yu3P/ykv2T9CQg"
    "BJliU1m85lCsgjT3cQ0/mmhrj8INdX+fPnQpmeDnB/FCVh56/4ND57IRY8qGwAgcolAcI1amRhTm"
    "OQ9fd/7RiBFrR6wzVsJPXFWLIMXOoXJdIqaS1EgrXwPkU1hjI7rxsFUSLgEV8kE0N+Okh8I+VHrK"
    "Nk4N8d/1nfeL+yOImfetMAG1+1ep+28/U8OHjLT7J+jWCXNTh2Vy60JUN3Rskme/i41/zjfjljid"
    "HJjNsPTOgXnITORR+ihYMv7UV8Rq47/EKLx4Yekf9G2eog=="
)

UNAMBIGUOUS_GIVEN_NAMES: frozenset[str] = _decode_wordset(_UNAMB_GIVEN_Z)
AMBIGUOUS_GIVEN_NAMES: frozenset[str] = _decode_wordset(_AMB_GIVEN_Z)
UNAMBIGUOUS_SURNAMES: frozenset[str] = _decode_wordset(_UNAMB_SURNAMES_Z)
AMBIGUOUS_SURNAMES: frozenset[str] = _decode_wordset(_AMB_SURNAMES_Z)
_COMMON_WORDS: frozenset[str] = _decode_wordset(_COMMON_WORDS_Z)
_TECH_PLACE_ORG_ANTI: frozenset[str] = _decode_wordset(_TECH_PLACE_ORG_Z)
_MONTHS_AND_DAYS: frozenset[str] = _decode_wordset(_MONTHS_DAYS_Z)


# ---------------------------------------------------------------------------
# Multi-Language Name Particles, Cues, and Strict Anti-Rules
# ---------------------------------------------------------------------------

_PARTICLES_1: frozenset[str] = frozenset({
    "van", "de", "den", "der", "ter", "ten", "te", "'t", "\u2019t",
    "von", "zu", "zum", "zur",
    "du", "des", "le", "la",
    "del", "di", "da", "dei", "degli", "della", "dello", "delle", "dal", "dalla",
    "dos", "das", "do",
    "mac", "mc", "st", "ben", "ibn", "op", "in",
})

_PARTICLES_2: frozenset[tuple[str, str]] = frozenset({
    # NL
    ("van", "de"), ("van", "der"), ("van", "den"), ("van", "het"),
    ("van", "'t"), ("van", "\u2019t"),
    ("op", "de"), ("op", "den"), ("op", "het"), ("op", "'t"), ("op", "\u2019t"),
    ("in", "de"), ("in", "den"), ("in", "het"), ("in", "'t"), ("in", "\u2019t"),
    ("uit", "de"), ("uit", "den"), ("aan", "de"), ("aan", "den"),
    ("bij", "de"), ("voor", "de"), ("onder", "de"), ("over", "de"),
    # DE
    ("von", "der"), ("von", "dem"), ("von", "den"), ("zu", "der"),
    ("an", "der"), ("auf", "der"), ("aus", "dem"),
    # FR / ES / IT / PT
    ("de", "la"), ("de", "le"), ("de", "les"), ("de", "los"), ("de", "las"),
    ("de", "el"), ("di", "la"), ("de", "gli"),
})

# Strong surname particles that rarely appear as plain connectors between unrelated caps.
_STRONG_PARTICLES_1: frozenset[str] = frozenset({
    "van", "de", "den", "der", "ter", "ten", "von", "zu", "zum", "zur",
    "du", "des", "del", "di", "da", "dei", "degli", "della", "dello",
    "delle", "dal", "dalla", "dos", "das", "do",
})

# Single-word particles that may appear capitalized in Italian/Romance/Dutch surnames
# (`Chiara De Luca`, `Leonardo Da Vinci`, `Sanne Van Dijk`, `Jean La Fontaine`).
_CAP_PARTICLES_1: frozenset[str] = frozenset({
    "de", "di", "da", "van", "la", "le", "del", "della",
})

# Honorifics / titles across EN/NL/DE/FR/ES/IT/PT (lowercased without trailing dot).
# Leading honorifics are ALWAYS stripped from emitted person spans.
_HONORIFICS: frozenset[str] = frozenset({
    "mr", "mrs", "ms", "mx", "dr", "dra", "prof", "sir", "lady", "rev",
    "dhr", "mevr", "mw", "meneer", "mevrouw", "heer", "ir", "drs", "ing",
    "herr", "herrn", "frau",
    "mme", "mlle", "monsieur", "madame", "mademoiselle",
    "sr", "sra", "srta", "señor", "senor", "señora", "senora", "doña", "dona", "lic",
    "dott", "sig", "signor", "signora", "avv",
    "senhor", "senhora", "eng",
})

# Single-letter honorifics that require a trailing period (`M. Dupont`).
_DOTTED_HONORIFICS: frozenset[str] = frozenset({"m"})

# Greetings / salutations across EN/NL/DE/FR/ES/IT/PT (stripped from emitted spans).
_GREETINGS: frozenset[str] = frozenset({
    "hi", "hey", "hello", "dear",
    "hoi", "beste", "geachte", "hallo", "dag", "lieve",
    "goedemorgen", "goedemiddag", "goedenavond", "ha",
    "moin", "servus", "lieber", "liebe", "geehrter", "geehrte",
    "bonjour", "bonsoir", "salut", "coucou", "cher", "chère", "chere",
    "hola", "estimado", "estimada", "querido", "querida",
    "ciao", "salve", "caro", "cara", "gentile", "egregio", "egregia",
    "buongiorno", "buonasera",
    "olá", "ola", "oi", "prezado", "prezada",
})

# Strong preceding person-object verbs / cues across 7 languages.
_PRE_STRONG_CUES: frozenset[str] = frozenset({
    # EN
    "called", "call", "calls", "emailed", "email", "emails", "asked", "ask", "asks",
    "told", "tell", "tells", "pinged", "ping", "pings", "messaged", "message",
    "texted", "thanked", "thanks", "thank", "met", "meet", "invited", "invite",
    "reminded", "remind", "contacted", "contact", "notified", "informed",
    "hired", "assigned", "cc", "bcc", "attn", "regards", "cheers", "sincerely",
    # NL
    "bel", "belt", "belde", "bellen", "mail", "mailt", "mailde", "mailen",
    "app", "appt", "appte", "appen", "stuur", "stuurt", "stuurde", "sturen",
    "vraag", "vraagt", "vroeg", "vragen", "spreek", "spreekt", "sprak",
    "spreken", "bedankt", "bedank", "groet", "groeten", "groetjes", "mvg",
    "collega", "klant", "patient", "patiënt", "arts", "behandelaar",
    "contactpersoon", "eigenaar", "opdrachtgever", "adviseur", "manager",
    # DE
    "frag", "frage", "fragte", "fragen", "ruf", "rufe", "rief", "rufen",
    "schreib", "schreibe", "schrieb", "grüße", "gruesse", "kollege", "kollegin",
    "kunde", "kundin", "ansprechpartner", "patientin",
    # FR
    "demande", "demandé", "demander", "appelle", "appelé", "appeler",
    "écris", "ecris", "écrit", "ecrit", "merci", "cordialement",
    "collègue", "collegue", "client", "cliente", "responsable",
    # ES
    "pregunta", "preguntó", "pregunto", "preguntar", "llama", "llamó",
    "llamar", "escribe", "escribió", "escribir", "envía", "envia", "gracias",
    "saludos", "colega", "contacto",
    # IT
    "chiedi", "chiede", "chiama", "chiamato", "scrivi", "scritto",
    "grazie", "saluti", "collega", "contatto", "referente", "responsabile",
    # PT
    "pergunte", "pergunta", "ligue", "liga", "ligou", "escreva", "escreveu",
    "envie", "obrigado", "obrigada", "abraço", "abraco", "contato",
    "responsável", "responsavel",
})

# Medium preceding prepositions/conjunctions across 7 languages.
_PRE_MEDIUM_CUES: frozenset[str] = frozenset({
    "with", "from", "to", "by", "for", "and", "or",
    "met", "van", "voor", "aan", "door", "bij", "naar", "tussen", "en", "of",
    "mit", "von", "für", "fuer", "an", "bei", "durch", "und", "oder",
    "avec", "pour", "chez", "par", "de", "à", "a", "et", "ou",
    "con", "para", "por", "y", "o",
    "per", "da", "di", "e",
    "com",
})

# Explicit person field labels before `:` across 7 languages.
_PERSON_FIELD_LABELS: frozenset[str] = frozenset({
    "patient", "patiënt", "employee", "client", "klant", "founder",
    "contact", "contactpersoon", "author", "auteur", "sender", "afzender",
    "recipient", "ontvanger", "owner", "eigenaar", "assignee", "reviewer",
    "reviewers", "attendees", "deelnemers", "aanwezig", "from", "to", "cc",
    "bcc", "van", "aan", "door", "naam", "name", "voornaam", "achternaam",
    "behandelaar", "manager", "lead", "host", "organizer", "organiser",
    "signed", "prepared", "approved", "reviewed", "presenter", "speaker",
    # DE / FR / ES / IT / PT
    "von", "an", "autor", "kunde", "kundin", "kontakt", "teilnehmer",
    "verantwortlich", "bearbeiter", "absender", "empfänger", "empfaenger",
    "de", "à", "destinataire", "expéditeur", "expediteur", "participants",
    "para", "remitente", "destinatario", "asistentes", "responsable",
    "da", "mittente", "autore", "partecipanti", "referente",
    "nome", "remetente", "participantes", "responsável", "responsavel",
})

# Following subject verbs across all 7 languages (singular + plural).
_FOLLOWING_PERSON_VERBS: frozenset[str] = frozenset({
    # EN
    "said", "says", "asked", "asks", "told", "tells", "wrote", "writes",
    "replied", "replies", "called", "calls", "emailed", "emails", "joined",
    "joins", "arrived", "mentioned", "confirmed", "confirms", "noted",
    "explained", "added", "lives", "lived", "works", "worked", "agreed",
    "signed", "sent", "sends", "met", "left", "came", "went", "visited",
    "thanked", "wants", "wanted", "needs", "needed", "forgot", "knows",
    "thinks", "gave", "took", "paid", "ordered", "booked", "messaged",
    "pinged", "reported", "requested", "approved", "approves", "reviewed",
    "reviews", "fixed", "fixes", "merged", "pushed", "deployed", "shared",
    "posted", "resigned", "moved", "answered", "responded", "phoned", "owns",
    "checked", "updated", "finished", "created", "drafted", "scheduled",
    "flagged", "raised", "opened", "closed", "prefers", "suggested",
    "proposed", "recommended", "presented", "presents", "pioneered",
    "verified", "rotated",
    # NL
    "zei", "zegt", "zeggen", "vroeg", "vraagt", "vragen", "stuurde", "stuurt",
    "sturen", "belde", "belt", "bellen", "mailde", "mailt", "mailen", "appte",
    "appt", "komt", "komen", "kwam", "kwamen", "heeft", "hebben", "had",
    "hadden", "gaat", "gaan", "ging", "doet", "doen", "deed", "werkt",
    "werken", "werkte", "maakt", "maken", "maakte", "kijkt", "kijken", "keek",
    "regelt", "regelen", "regelde", "pakt", "pakken", "pakte", "bevestigde",
    "bevestigt", "bevestigen", "checkt", "checken", "checkte", "fixte",
    "fixt", "schreef", "schrijft", "schrijven", "antwoordde", "antwoordt",
    "sluit", "sloot", "neemt", "nam", "geeft", "gaf", "deelt", "deelde",
    "meldt", "meldde", "laat", "liet", "wil", "wilde", "kan", "kon", "moet",
    "moest", "zal", "zou", "zit", "zat", "staat", "stond", "leest", "las",
    "plant", "plande", "helpt", "hielp", "loopt", "liep", "weet", "wist",
    "denkt", "dacht", "vindt", "vond", "houdt", "hield", "begint", "begon",
    "stopt", "stopte", "levert", "leverde", "reviewt", "reviewde", "reviewen",
    "merget", "mergede", "test", "testte", "betaalde", "betaalt", "presenteerde",
    # DE
    "sagte", "sagt", "sagen", "fragte", "fragt", "fragen", "schrieb",
    "schreibt", "schreiben", "rief", "ruft", "schickte", "schickt", "sendete",
    "bestätigte", "bestaetigte", "bestätigt", "bestaetigt", "prüfte",
    "pruefte", "prüft", "prueft", "genehmigte", "genehmigt", "behob",
    "präsentierte", "praesentierte", "antwortete", "antwortet", "erwähnte",
    "erwaehnte", "arbeitete", "arbeitet", "arbeiten", "kommt", "kam",
    "übernahm", "uebernahm", "meldete", "teilte", "leitete", "stellte",
    # FR
    "dit", "écrit", "ecrit", "écrivit", "demande", "demandait", "appelle",
    "appelait", "envoie", "envoyait", "confirme", "confirmait", "répond",
    "repond", "approuve", "présente", "presente", "corrige", "mentionne",
    "travaille", "travaillait", "vient", "vint", "revient", "partage",
    "vérifie", "verifie",
    # ES
    "dijo", "dice", "dicen", "escribió", "escribio", "escribe", "preguntó",
    "pregunto", "pregunta", "llamó", "llamo", "llama", "envió", "envio",
    "envía", "envia", "confirmó", "confirmo", "confirma", "respondió",
    "respondio", "responde", "aprobó", "aprobo", "aprueba", "revisó",
    "reviso", "revisa", "presentó", "presento", "presenta", "corrigió",
    "corrigio", "mencionó", "menciono", "trabaja", "trabajó", "viene", "vino",
    "verificó", "verifico", "compartió", "compartio",
    # IT
    "disse", "dice", "dicono", "scrisse", "scrive", "chiese", "chiede",
    "chiamò", "chiamo", "chiama", "inviò", "invio", "invia", "confermò",
    "confermo", "conferma", "rispose", "risponde", "approvò", "approvo",
    "approva", "presentò", "presento", "presenta", "rivide", "corresse",
    "menzionò", "menziono", "lavora", "lavorò", "viene", "venne", "verifica",
    # PT
    "diz", "dizem", "escreveu", "escreve", "perguntou", "pergunta", "ligou",
    "liga", "enviou", "envia", "confirmou", "confirma", "respondeu",
    "responde", "aprovou", "aprova", "revisou", "revisa", "apresentou",
    "apresenta", "corrigiu", "mencionou", "trabalha", "trabalhou", "vem",
    "veio", "verificou", "compartilhou",
})

# Past participles after Romance auxiliaries (`a dit`, `a écrit`, `ha detto`, `ha dicho`).
_ROMANCE_AUX_VERBS: frozenset[str] = frozenset({"a", "ha", "est", "è", "ont", "hanno", "han"})
_ROMANCE_PARTICIPLES: frozenset[str] = frozenset({
    # FR
    "dit", "écrit", "ecrit", "envoyé", "envoye", "appelé", "appele",
    "demandé", "demande", "confirmé", "confirme", "approuvé", "approuve",
    "répondu", "repondu", "présenté", "presente", "corrigé", "corrige",
    "revu", "mentionné", "mentionne", "partagé", "partage", "vérifié",
    "verifie", "signé", "signe", "venu", "venue", "arrivé", "arrive",
    # IT
    "detto", "scritto", "chiesto", "inviato", "confermato", "risposto",
    "approvato", "chiamato", "presentato", "corretto", "rivisto",
    "menzionato", "condiviso", "verificato", "firmato", "mandato",
    # ES
    "dicho", "escrito", "enviado", "confirmado", "llamado", "preguntado",
    "respondido", "aprobado", "presentado", "corregido", "revisado",
    "mencionado", "compartido", "verificado", "firmado",
})

# Auxiliary / copula verbs across 7 languages.
_FOLLOWING_AUX_VERBS: frozenset[str] = frozenset({
    "is", "was", "will", "would", "can", "could", "should", "has", "had",
    "may", "might", "must", "does", "did",
    "ben", "bent", "zijn", "waren", "wordt", "werd", "werden", "blijft",
    "ist", "war", "hat", "hatte", "wird", "wurde", "kann", "muss", "soll",
    "est", "était", "etait", "avait", "va", "veut", "peut", "doit",
    "es", "era", "está", "esta", "tiene", "tenía", "puede", "quiere", "debe",
    "è", "era", "ha", "aveva", "può", "puo", "vuole", "deve",
    "é", "tem", "tinha", "vai", "quer", "pode", "deve",
})

# Coordinating conjunctions for `A B <conj> C D <verb>` propagation.
_COORD_CONJS: frozenset[str] = frozenset({"and", "en", "und", "et", "y", "e", "or", "of", "oder", "ou", "o"})

# Prepositions that link an institutional head (`Ministerie van`, `Banco de`, `Universität von`, `Cour de`).
_INSTITUTION_PREPS: frozenset[str] = frozenset({
    "van", "von", "de", "di", "da", "of", "für", "fuer", "voor",
    "del", "della", "dello", "degli", "dei", "do", "dos", "das", "des", "der", "zu",
})

# Safe lowercase casual-chat cue words (STRICT subset: never generic code keywords).
_LOWERCASE_CHAT_CUES: frozenset[str] = frozenset({
    "hey", "hi", "hoi", "hallo", "ask", "ping", "bel", "mail", "met",
    "vraag", "app", "frag", "salut", "hola", "ciao", "olá", "ola", "oi",
})

# Ambiguous names that are ALSO English/multi-lang modals or imperative verbs.
_MODAL_OR_VERB_NAMES: frozenset[str] = frozenset({
    "will", "may", "can", "mark", "bill", "grant", "chase", "grace", "hope",
    "pat", "sue", "rob", "drew", "wade", "ward", "park", "post", "page",
    "cook", "cross", "rush", "march", "spring", "fall", "don", "art",
    "case", "sage", "frank", "max",
})

_MODAL_OR_IMP_FOLLOWERS: frozenset[str] = frozenset({
    "you", "we", "i", "it", "they", "he", "she", "there", "this", "that",
    "these", "those", "be", "not", "also", "have", "need", "want", "please",
    "as", "all", "the", "a", "an", "my", "our", "your", "their", "his", "her",
    "done", "read", "unread", "complete", "resolved", "down", "up", "off",
    "out", "in", "on", "to", "for", "access", "permission", "permissions",
    "every", "any", "some", "no", "one", "anyone", "someone", "everyone",
    "of", "with", "from", "into", "over", "under", "by", "at",
})

_MONTH_PREPS: frozenset[str] = frozenset({
    "in", "on", "by", "from", "to", "until", "till", "since", "before",
    "after", "during", "through", "throughout", "next", "last", "this",
    "every", "early", "mid", "late", "of",
    "op", "vanaf", "tot", "voor", "na", "tijdens", "begin", "eind", "halverwege",
    "im", "am", "ab", "bis", "seit", "vor", "nach", "ende", "anfang", "mitte",
    "en", "au", "du", "le", "depuis", "avant", "après", "jusqu", "fin", "début",
    "del", "el", "desde", "hasta", "antes", "después", "finales", "principios",
    "nel", "dal", "al", "fino", "prima", "dopo", "fine", "inizio",
    "em", "no", "até", "ate", "durante",
})

# Eponym head nouns (`Conway's law`, `Moore's law`, `Murphy's law`, `Bayes' theorem`).
_EPONYM_NOUNS: frozenset[str] = frozenset({
    "law", "laws", "theorem", "principle", "paradox", "algorithm", "rule",
    "lemma", "constant", "conjecture", "effect", "equation", "formula",
    "method", "model", "test", "razor", "hypothesis", "criterion",
    "distribution", "transform", "filter", "blur", "kernel", "curve",
    "space", "matrix", "series", "number", "numbers",
    "wet", "regel", "stelling", "gesetz", "loi", "ley", "legge", "lei",
})

# Legal / institutional heads across 7 languages (`Kamer van Koophandel`, `Raad van Bestuur`,
# `Ministerie van`, `Hof van`, `Banco de`, `Cour de`, `Institut de`, `Universität von`).
_INSTITUTION_HEADS: frozenset[str] = frozenset({
    # NL
    "kamer", "raad", "ministerie", "hof", "gerechtshof", "rechtbank",
    "autoriteit", "belastingdienst", "tweede", "eerste", "hogeschool",
    "universiteit", "instituut", "stichting", "vereniging", "college",
    # DE
    "universität", "universitaet", "ministerium", "bundesministerium",
    "gerichtshof", "bundesgerichtshof", "institut", "akademie", "hochschule",
    "gesellschaft", "verband", "amt", "kammer", "rat", "bank", "sparkasse",
    # FR
    "cour", "ministère", "ministere", "conseil", "chambre", "banque",
    "université", "universite", "école", "ecole", "palais", "musée", "musee",
    "ordre", "caisse", "gare", "place", "rue", "avenue", "boulevard",
    # ES
    "banco", "ministerio", "corte", "tribunal", "instituto", "universidad",
    "consejo", "cámara", "camara", "palacio", "museo", "junta", "agencia",
    "plaza", "calle",
    # IT
    "banca", "ministero", "istituto", "università", "universita",
    "consiglio", "camera", "palazzo", "piazza", "via", "ordine",
    # PT
    "ministério", "universidade", "conselho", "câmara", "palácio",
    "praça", "praca", "rua", "ordem",
    # EN
    "ministry", "department", "university", "institute", "council",
    "chamber", "board", "office", "bureau", "school", "academy", "court",
    "house", "commission", "committee", "authority", "agency", "federation",
    "association", "society", "foundation", "hospital", "clinic", "center",
    "centre",
})

_INSTITUTION_TAILS: frozenset[str] = frozenset({
    "koophandel", "bestuur", "commissarissen", "state", "staten", "justitie",
    "financiën", "financien", "defensie", "onderwijs", "volksgezondheid",
    "economie", "persoonsgegevens", "commerce", "justice", "finance",
    "cassation", "comptes", "estado", "justicia", "hacienda", "stato",
    "giustizia", "finanze", "comércio", "comercio", "justiça", "justica",
    "finanças", "financas", "wirtschaft", "finanzen", "justiz", "innern",
    "bildung", "forschung",
})

# Two-word geographical places that could otherwise look like `First Last`.
_COMPOUND_PLACE_PAIRS: frozenset[tuple[str, str]] = frozenset({
    ("san", "francisco"), ("san", "diego"), ("san", "jose"), ("san", "josé"),
    ("san", "antonio"), ("san", "mateo"), ("san", "marino"), ("san", "sebastian"),
    ("san", "sebastián"), ("santa", "clara"), ("santa", "monica"), ("santa", "fe"),
    ("santa", "cruz"), ("santo", "domingo"), ("sao", "paulo"), ("são", "paulo"),
    ("new", "york"), ("new", "jersey"), ("new", "orleans"), ("new", "zealand"),
    ("new", "delhi"), ("los", "angeles"), ("las", "vegas"), ("el", "paso"),
    ("den", "haag"), ("den", "bosch"), ("la", "haya"), ("la", "paz"),
    ("buenos", "aires"), ("hong", "kong"), ("tel", "aviv"), ("kuala", "lumpur"),
    ("costa", "rica"), ("costa", "brava"), ("puerto", "rico"), ("sierra", "leone"),
    ("monte", "carlo"), ("rio", "de"), ("united", "states"), ("united", "kingdom"),
})

_ORG_OR_PRODUCT_TAILS: frozenset[str] = frozenset({
    "b.v.", "bv", "n.v.", "nv", "inc", "inc.", "ltd", "ltd.", "llc", "llp",
    "gmbh", "ag", "plc", "corp", "corp.", "co", "co.", "vof", "stichting",
    "s.a.", "s.l.", "s.r.l.", "sarl", "sas", "lda",
    "systems", "analytics", "robotics", "holdings", "partners", "ventures",
    "group", "technologies", "technology", "labs", "lab", "solutions",
    "industries", "dynamics", "advisory", "logistics", "consulting",
    "enterprises", "foundation", "institute", "university", "college",
    "hospital", "clinic", "medical", "center", "centre", "bank", "capital",
    "media", "press", "networks", "security", "software", "hardware",
    "actions", "compose", "silicon", "code", "cloud", "studio", "server",
    "client", "session", "settings", "engine", "kit", "sdk", "cli", "api",
    "project", "platform", "framework", "library", "protocol", "database",
    "street", "road", "avenue", "boulevard", "drive", "square",
    "law", "laws", "theorem", "algorithm",
})

_DERIVATIONAL_SUFFIXES: tuple[str, ...] = (
    "tion", "tions", "sion", "sions", "ment", "ments", "ness", "ity", "ities",
    "ship", "ships", "ology", "graphy", "ware", "able", "ible", "ance", "ence",
    "ical", "ized", "ised", "izing", "ising", "ating", "ated", "ures", "ency",
    "ancy", "metric", "logical",
    # NL / DE / FR / ES / IT / PT common abstract-noun suffixes
    "heid", "heden", "schap", "lijk", "lijke", "atie", "ties", "ering", "ingen",
    "keit", "heit", "schaft", "ung", "ungen", "ität", "itaet",
    "tude", "isme", "ique",
    "ción", "cion", "sión", "miento", "dad", "tad",
    "zione", "zioni", "mento", "menti", "tà",
    "ção", "cao", "ções", "coes", "dade",
)

_NON_SPEAKER_KEYS: frozenset[str] = (
    _COMMON_WORDS
    | _TECH_PLACE_ORG_ANTI
    | _MONTHS_AND_DAYS
    | _PERSON_FIELD_LABELS
    | _INSTITUTION_HEADS
    | frozenset({
        "warning", "caution", "tip", "important", "note", "http", "https",
        "ftp", "ssh", "file", "mailto", "tel", "urn", "data", "blob", "about",
        "chrome", "localhost", "example", "subject", "reply", "re", "fw",
        "fwd", "sent", "received", "date", "time", "location", "locatie",
        "room", "agenda", "topic", "onderwerp", "background", "context",
        "decision", "besluit", "problem", "solution", "issue", "pr", "mr",
        "commit", "branch", "build", "test", "lint", "typecheck", "coverage",
        "latency", "throughput", "memory", "size", "precision", "recall",
        "f1", "accuracy", "score", "total", "count", "bucket", "engine",
        "mode", "tier", "stage", "step", "phase", "wave", "p0", "p1", "p2",
        "todo", "fixme", "hack", "xxx", "tbd", "tba", "n/a",
    })
)

_FILE_EXTS: frozenset[str] = frozenset({
    "py", "js", "ts", "tsx", "jsx", "mjs", "cjs", "json", "yaml", "yml",
    "toml", "md", "txt", "sh", "zsh", "bash", "sql", "html", "css", "scss",
    "xml", "svg", "png", "jpg", "jpeg", "gif", "webp", "pdf", "csv", "log",
    "env", "ini", "cfg", "conf", "lock", "bin", "wasm", "rs", "go", "rb",
    "java", "kt", "swift", "c", "h", "cpp", "hpp", "cs", "php", "r", "db",
})

_CODE_DECL_KEYWORDS: frozenset[str] = frozenset({
    "class", "def", "import", "export", "const", "let", "var", "struct",
    "enum", "interface", "type", "trait", "fn", "func", "package",
    "namespace", "extends", "implements", "new", "typeof", "instanceof",
    "return", "yield", "await", "raise", "throw", "except", "catch",
})

_SIGNOFF_PHRASES: tuple[str, ...] = (
    # EN
    "best regards", "kind regards", "warm regards", "regards", "sincerely",
    "cheers", "thanks", "thank you", "best", "yours",
    # NL
    "met vriendelijke groet", "vriendelijke groet", "hartelijke groet",
    "hartelijke groeten", "groetjes", "groeten", "groet", "mvg", "gr",
    "alvast bedankt", "bedankt",
    # DE
    "mit freundlichen grüßen", "mit freundlichen gruessen", "freundliche grüße",
    "freundliche gruesse", "viele grüße", "viele gruesse", "liebe grüße",
    "liebe gruesse", "beste grüße", "beste gruesse", "mfg", "lg", "vg",
    "vielen dank", "danke",
    # FR
    "bien cordialement", "cordialement", "amicalement", "bien à vous",
    "bien a vous", "sincères salutations", "merci",
    # ES
    "saludos cordiales", "un saludo", "saludos", "atentamente",
    "muchas gracias", "gracias", "un abrazo",
    # IT
    "cordiali saluti", "distinti saluti", "un saluto", "saluti",
    "a presto", "grazie mille", "grazie",
    # PT
    "com os melhores cumprimentos", "cumprimentos", "atenciosamente",
    "um abraço", "um abraco", "abraços", "abracos", "abraço", "abraco",
    "obrigado", "obrigada", "att",
)


# ---------------------------------------------------------------------------
# Linear O(N) Tokenizer & Structural Masker
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _Token:
    idx: int
    start: int
    end: int
    text: str
    low: str
    kind: str  # "WORD", "NUM", "PUNCT", "NEWLINE", "SYM"
    space_before: bool
    space_after: bool
    in_code: bool
    in_heading: bool
    at_line_start: bool
    at_sent_start: bool
    is_cap: bool
    is_all_upper: bool
    is_camel: bool
    is_initial: bool
    has_code_adj: bool
    is_json_yaml_key: bool


def _is_prefixed_surname(word: str) -> bool:
    """True for `d'Angelo`, `D'Angelo`, `O'Brien`, `L'Écuyer`, `McDonald`, `MacLeod`."""
    if len(word) >= 4 and word[1] in ("'", "\u2019") and word[0] in "dDlLoO" and word[2].isupper():
        return any(c.islower() for c in word[3:]) and not any(c.isupper() for c in word[3:])
    if word.startswith("Mc") and len(word) >= 4 and word[2].isupper():
        return any(c.islower() for c in word[3:]) and not any(c.isupper() for c in word[3:])
    if word.startswith("Mac") and len(word) >= 5 and word[3].isupper():
        return any(c.islower() for c in word[4:]) and not any(c.isupper() for c in word[4:])
    return False


def _is_camel_case(word: str) -> bool:
    """Detect internal uppercase transitions (`AirlockSession`, `FastAPI`, `OpenType`)
    while exempting hyphenated names (`Anne-Marie`, `Ben-David`) and surname prefixes."""
    if len(word) < 3:
        return False
    if "-" in word:
        return any(_is_camel_case(part) for part in word.split("-") if part)
    if _is_prefixed_surname(word):
        return False
    has_lower = False
    for i, ch in enumerate(word):
        if ch.islower():
            has_lower = True
        elif ch.isupper() and i > 0 and has_lower:
            return True
    return False


def _is_title_cap(word: str) -> bool:
    """True for TitleCase words (including accented Latin letters, hyphenated & prefixed surnames)."""
    if not word or len(word) == 1:
        return False
    if _is_prefixed_surname(word):
        return True
    if not word[0].isupper():
        return False
    return any(c.islower() for c in word)


_URL_SCHEMES: tuple[str, ...] = ("https://", "http://", "ftp://", "file://", "mailto:")
_URL_SCHEME_FIRST: frozenset[str] = frozenset("hHfFmM")
_URL_STOP_CHARS: frozenset[str] = frozenset(" \t\r\n\u00a0]>\"'`")


def _compute_code_and_heading_masks(text: str) -> tuple[bytearray, bytearray]:
    """Single-pass O(N) scanner marking fenced code blocks, inline backticks, URLs, and `#` headings."""
    n = len(text)
    in_code = bytearray(n)
    in_heading = bytearray(n)

    i = 0
    in_fence = False
    in_inline = False
    line_start = True
    cur_heading = False

    while i < n:
        ch = text[i]
        if ch == "\n":
            in_inline = False
            line_start = True
            cur_heading = False
            i += 1
            continue

        if line_start:
            j = i
            while j < n and text[j] in (" ", "\t"):
                j += 1
            if j + 2 < n and text[j : j + 3] == "```":
                in_fence = not in_fence
                nl = text.find("\n", j + 3)
                end_line = n if nl == -1 else nl
                in_code[i:end_line] = b"\x01" * (end_line - i)
                i = end_line
                line_start = False
                continue
            if not in_fence and j < n and text[j] == "#":
                k = j
                while k < n and text[k] == "#":
                    k += 1
                if k < n and text[k] in (" ", "\t"):
                    cur_heading = True
            line_start = False

        if in_fence:
            in_code[i] = 1
            i += 1
            continue

        if ch == "`":
            in_code[i] = 1
            in_inline = not in_inline
            i += 1
            continue

        if not in_inline and ch in _URL_SCHEME_FIRST:
            if i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_"):
                prefix = text[i : i + 8].lower()
                scheme_len = 0
                for sch in _URL_SCHEMES:
                    if prefix.startswith(sch):
                        scheme_len = len(sch)
                        break
                if scheme_len:
                    u = i + scheme_len
                    paren_depth = 0
                    while u < n:
                        uc = text[u]
                        if uc in _URL_STOP_CHARS:
                            break
                        if uc == "(":
                            paren_depth += 1
                        elif uc == ")":
                            if paren_depth == 0:
                                break
                            paren_depth -= 1
                        u += 1
                    span_len = u - i
                    in_code[i:u] = b"\x01" * span_len
                    if cur_heading:
                        in_heading[i:u] = b"\x01" * span_len
                    i = u
                    continue

        if in_inline:
            in_code[i] = 1
        if cur_heading:
            in_heading[i] = 1
        i += 1

    return in_code, in_heading


def compute_code_mask(text: str) -> bytearray:
    """Return a per-character ``bytearray`` marking fenced code blocks, inline backticks, and URLs."""
    if not text:
        return bytearray()
    in_code, _ = _compute_code_and_heading_masks(text)
    return in_code


def _tokenize(text: str) -> list[_Token]:
    """Single-pass O(N) non-backtracking tokenizer with structural and boundary metadata."""
    n = len(text)
    if n == 0:
        return []

    in_code_mask, in_heading_mask = _compute_code_and_heading_masks(text)
    raw: list[tuple[int, int, str, str]] = []

    i = 0
    while i < n:
        ch = text[i]
        if ch == "\n":
            raw.append((i, i + 1, "\n", "NEWLINE"))
            i += 1
        elif ch in (" ", "\t", "\r", "\u00a0"):
            i += 1
        elif ch.isalpha() or ch == "_":
            s = i
            i += 1
            while i < n:
                c = text[i]
                if c.isalpha() or c == "_":
                    i += 1
                elif c in ("'", "\u2019") and i + 1 < n and text[i + 1].isalpha():
                    # Keep apostrophe surnames (`O'Brien`, `D'Angelo`) unless `'s` possessive
                    if text[i + 1] in ("s", "S") and (i + 2 >= n or not text[i + 2].isalpha()):
                        break
                    i += 1
                elif c == "-" and i + 1 < n and text[i + 1].isalpha():
                    i += 1
                elif c.isdigit():
                    i += 1
                else:
                    break
            raw.append((s, i, text[s:i], "WORD"))
        elif (
            ch in ("'", "\u2019")
            and i + 1 < n
            and text[i + 1] in ("t", "T")
            and (i + 2 >= n or not text[i + 2].isalpha())
        ):
            raw.append((i, i + 2, text[i : i + 2], "WORD"))
            i += 2
        elif ch.isdigit():
            s = i
            i += 1
            while i < n and text[i].isdigit():
                i += 1
            raw.append((s, i, text[s:i], "NUM"))
        elif ch in ".,;:!?()[]{}<>\"'`/\\@#$%^&*+-=|~":
            raw.append((i, i + 1, ch, "PUNCT"))
            i += 1
        else:
            raw.append((i, i + 1, ch, "SYM"))
            i += 1

    tokens: list[_Token] = []
    at_line_start = True
    at_sent_start = True

    for idx, (s, e, seg, kind) in enumerate(raw):
        space_before = s > 0 and text[s - 1] in (" ", "\t", "\u00a0")
        space_after = e < n and text[e] in (" ", "\t", "\u00a0")
        prev_ch = text[s - 1] if s > 0 else ""
        next_ch = text[e] if e < n else ""
        in_code = bool(in_code_mask[s])
        in_heading = bool(in_heading_mask[s])

        if kind == "NEWLINE":
            tokens.append(
                _Token(
                    idx=idx, start=s, end=e, text=seg, low=seg, kind="NEWLINE",
                    space_before=space_before, space_after=space_after,
                    in_code=in_code, in_heading=in_heading,
                    at_line_start=True, at_sent_start=True,
                    is_cap=False, is_all_upper=False, is_camel=False,
                    is_initial=False, has_code_adj=False, is_json_yaml_key=False,
                )
            )
            at_line_start = True
            at_sent_start = True
            continue

        low = seg.lower()
        is_all_upper = kind == "WORD" and len(seg) >= 2 and seg.isupper()
        is_camel = kind == "WORD" and _is_camel_case(seg)
        is_cap = (
            kind == "WORD"
            and _is_title_cap(seg)
            and not is_camel
            and "_" not in seg
            and not any(c.isdigit() for c in seg)
        )
        is_initial = (
            kind == "WORD"
            and len(seg) == 1
            and seg.isupper()
            and next_ch == "."
            and not (prev_ch.isalnum() or prev_ch == "_")
        )

        has_code_adj = False
        if kind == "WORD":
            if "_" in seg or any(c.isdigit() for c in seg):
                has_code_adj = True
            elif prev_ch in ("/", "\\", "$", "@", "~", "#", "=", "?", "&"):
                has_code_adj = True
            elif prev_ch == "." and s >= 2 and (text[s - 2].isalnum() or text[s - 2] in "_)]"):
                has_code_adj = True
            elif prev_ch == "-" and s >= 2 and text[s - 2] == "-":
                has_code_adj = True
            elif next_ch in ("(", "=", "/", "\\", "{", "[", "@", "&"):
                has_code_adj = True
            elif next_ch == ":" and e + 1 < n and text[e + 1] == ":":
                has_code_adj = True
            elif next_ch == "-" and e + 1 < n and text[e + 1] == ">":
                has_code_adj = True
            elif next_ch == "." and e + 1 < n:
                j = e + 1
                while j < n and text[j].isalnum():
                    j += 1
                ext = text[e + 1 : j].lower()
                if ext in _FILE_EXTS or (j > e + 1 and text[e + 1].islower() and j - (e + 1) >= 2):
                    # Exempt dotted Italian honorifics (`Dott.ssa`, `Sig.ra`)
                    if not (low in ("dott", "sig") and ext in ("ssa", "ra")):
                        has_code_adj = True
            if next_ch == ":" and e + 2 < n and text[e : e + 3] == "://":
                has_code_adj = True

        is_json_yaml_key = False
        if kind == "WORD":
            if prev_ch in ('"', "'") and next_ch == prev_ch:
                k = e + 1
                while k < n and text[k] in (" ", "\t"):
                    k += 1
                if k < n and text[k] == ":":
                    is_json_yaml_key = True

        tok = _Token(
            idx=idx, start=s, end=e, text=seg, low=low, kind=kind,
            space_before=space_before, space_after=space_after,
            in_code=in_code, in_heading=in_heading,
            at_line_start=at_line_start, at_sent_start=at_sent_start,
            is_cap=is_cap, is_all_upper=is_all_upper, is_camel=is_camel,
            is_initial=is_initial, has_code_adj=has_code_adj,
            is_json_yaml_key=is_json_yaml_key,
        )
        tokens.append(tok)

        if kind == "PUNCT":
            if seg in ("-", "*", "•", ">") and at_line_start:
                pass
            elif seg in ("!", "?"):
                at_line_start = False
                at_sent_start = True
            elif seg == ".":
                at_line_start = False
                prev_tok = tokens[-2] if len(tokens) >= 2 else None
                if prev_tok and prev_tok.kind == "WORD" and (
                    prev_tok.low in _HONORIFICS
                    or prev_tok.low in _DOTTED_HONORIFICS
                    or (len(prev_tok.text) == 1 and prev_tok.text.isupper())
                ):
                    at_sent_start = False
                else:
                    at_sent_start = True
            elif seg == ";":
                at_line_start = False
                at_sent_start = True
            elif seg in ("(", "[", '"', "'", "`"):
                at_line_start = False
            else:
                at_line_start = False
                at_sent_start = False
        elif kind == "NUM":
            at_line_start = False
            at_sent_start = False
        else:
            at_line_start = False
            at_sent_start = False

    return tokens


# ---------------------------------------------------------------------------
# Layer 1: Sparse Hand-Weighted Token & Context Feature Scorer
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _Layer1Signals:
    first_score: float = 0.0
    sur_score: float = 0.0
    solo_score: float = 0.0
    anti_penalty: float = 0.0
    pre_cue: float = 0.0
    post_cue: float = 0.0
    is_speaker_head: bool = False
    is_signoff_target: bool = False
    is_honorific_target: bool = False
    is_greeting_target: bool = False
    is_known_first: bool = False
    is_amb_first: bool = False
    is_known_sur: bool = False
    is_amb_sur: bool = False
    is_hard_blocked: bool = False
    is_plausible_name_tok: bool = False


def _prev_word_idx(tokens: list[_Token], idx: int, max_punct: int = 1) -> int | None:
    j = idx - 1
    p = 0
    while j >= 0:
        t = tokens[j]
        if t.kind == "NEWLINE":
            return None
        if t.kind == "WORD":
            return j
        if t.kind == "PUNCT":
            p += 1
            if p > max_punct:
                return None
            j -= 1
            continue
        return None
    return None


def _next_word_idx(tokens: list[_Token], idx: int, max_punct: int = 0) -> int | None:
    j = idx + 1
    p = 0
    n = len(tokens)
    while j < n:
        t = tokens[j]
        if t.kind == "NEWLINE":
            return None
        if t.kind == "WORD":
            return j
        if t.kind == "PUNCT":
            p += 1
            if p > max_punct:
                return None
            j += 1
            continue
        return None
    return None


def _is_preceded_by_honorific(tokens: list[_Token], idx: int) -> bool:
    """Detect `Dr.`, `Prof.`, `Herr`, `Frau`, `Mme`, `M.`, `Sr.`, `Dott.`, `Dott.ssa`, `Sig.ra`."""
    prev_idx = idx - 1
    if prev_idx < 0:
        return False
    # `Dott.ssa` / `Sig.ra`
    if (
        prev_idx >= 2
        and tokens[prev_idx].kind == "WORD"
        and tokens[prev_idx].low in ("ssa", "ra")
        and tokens[prev_idx - 1].kind == "PUNCT"
        and tokens[prev_idx - 1].text == "."
        and tokens[prev_idx - 2].kind == "WORD"
        and tokens[prev_idx - 2].low in ("dott", "sig")
    ):
        return True
    has_dot = False
    if tokens[prev_idx].kind == "PUNCT" and tokens[prev_idx].text == ".":
        has_dot = True
        prev_idx -= 1
    if prev_idx >= 0 and tokens[prev_idx].kind == "WORD":
        low = tokens[prev_idx].low
        if low in _HONORIFICS:
            return True
        if has_dot and low in _DOTTED_HONORIFICS and tokens[prev_idx].text.isupper():
            return True
        # Spanish `Don` / `Doña` only as capitalized honorific
        if low == "don" and tokens[prev_idx].is_cap:
            return True
    return False


def _line_before_is_signoff(text: str, tok_start: int) -> bool:
    nl = text.rfind("\n", 0, tok_start)
    if nl == -1:
        return False
    if text[nl + 1 : tok_start].strip():
        return False
    prev_end = nl
    while prev_end > 0 and text[prev_end - 1] in (" ", "\t", "\r"):
        prev_end -= 1
    if prev_end > 0 and text[prev_end - 1] == "\n":
        prev_end -= 1
    prev_nl = text.rfind("\n", 0, prev_end)
    prev_line = text[prev_nl + 1 : prev_end].strip().lower().rstrip(",.!:- ")
    if not prev_line:
        return False
    if prev_line == "--":
        return True
    return any(prev_line == p or prev_line.endswith(" " + p) for p in _SIGNOFF_PHRASES)


def _has_derivational_suffix(low: str) -> bool:
    if len(low) < 7:
        return False
    return any(low.endswith(suf) for suf in _DERIVATIONAL_SUFFIXES)


def _is_eponym_possessive(text: str, tokens: list[_Token], i: int) -> bool:
    """Detect `Conway's law`, `Moore's law`, `Murphy's law`, `Bayes' theorem`."""
    tok = tokens[i]
    n_text = len(text)
    if tok.end + 2 <= n_text and text[tok.end : tok.end + 2] in ("'s", "\u2019s"):
        after_pos = tok.end + 2
    elif tok.end + 1 <= n_text and text[tok.end] in ("'", "\u2019") and tok.low.endswith("s"):
        after_pos = tok.end + 1
    else:
        return False
    # Scan next word after possessive
    j = after_pos
    while j < n_text and text[j] in (" ", "\t"):
        j += 1
    k = j
    while k < n_text and text[k].isalpha():
        k += 1
    if k > j and text[j:k].lower() in _EPONYM_NOUNS:
        return True
    return False


def _compute_layer1(
    text: str,
    tokens: list[_Token],
    *,
    preserve_code_syntax: bool = False,
) -> list[_Layer1Signals]:
    n = len(tokens)
    sigs = [_Layer1Signals() for _ in range(n)]

    # Pre-mark compound geographical places (`San Francisco`, `New York`, `São Paulo`, `Den Haag`).
    place_blocked = [False] * n
    for i in range(n - 1):
        if tokens[i].kind == "WORD":
            nxt = _next_word_idx(tokens, i, max_punct=0)
            if nxt is not None and (tokens[i].low, tokens[nxt].low) in _COMPOUND_PLACE_PAIRS:
                place_blocked[i] = True
                place_blocked[nxt] = True

    for i, tok in enumerate(tokens):
        if tok.kind != "WORD":
            continue
        s = sigs[i]
        low = tok.low

        # --- Hard syntax/code anti-cues ---
        if tok.in_code or tok.is_camel or tok.has_code_adj or tok.is_json_yaml_key:
            s.anti_penalty -= 6.0
            s.is_hard_blocked = True
            continue
        if place_blocked[i]:
            s.anti_penalty -= 5.0
            s.is_hard_blocked = True
            continue
        if tok.is_all_upper and not tok.is_initial:
            s.anti_penalty -= 4.5
            s.is_hard_blocked = True
            continue
        if not tok.is_cap and not tok.is_initial:
            continue

        # Code declaration keyword guard when preserve_code_syntax=True
        if preserve_code_syntax:
            pw_code = _prev_word_idx(tokens, i, max_punct=0)
            if pw_code is not None and tokens[pw_code].low in _CODE_DECL_KEYWORDS:
                s.anti_penalty -= 5.0
                s.is_hard_blocked = True
                continue

        # Eponym possessive guard (`Conway's law`, `Moore's law`, `Murphy's law`)
        if _is_eponym_possessive(text, tokens, i):
            s.anti_penalty -= 6.0
            s.is_hard_blocked = True
            continue

        # Check hyphenated compound names (`Anne-Marie`, `Ben-David` vs `Follow-up`)
        if "-" in tok.text:
            parts = tok.text.split("-")
            if any(not p or not p[0].isupper() or len(p) <= 1 for p in parts):
                s.anti_penalty -= 4.5
                s.is_hard_blocked = True
                continue
            low_first = parts[0].lower()
            low_last = parts[-1].lower()
            is_unamb_first = low_first in UNAMBIGUOUS_GIVEN_NAMES or low_last in UNAMBIGUOUS_GIVEN_NAMES
            is_amb_first = low_first in AMBIGUOUS_GIVEN_NAMES
            is_unamb_sur = low_first in UNAMBIGUOUS_SURNAMES or low_last in UNAMBIGUOUS_SURNAMES
            is_amb_sur = low_last in AMBIGUOUS_SURNAMES
        else:
            is_unamb_first = low in UNAMBIGUOUS_GIVEN_NAMES and low not in AMBIGUOUS_GIVEN_NAMES
            is_amb_first = low in AMBIGUOUS_GIVEN_NAMES
            is_unamb_sur = low in UNAMBIGUOUS_SURNAMES and low not in AMBIGUOUS_SURNAMES
            is_amb_sur = low in AMBIGUOUS_SURNAMES

        is_tech_or_place = low in _TECH_PLACE_ORG_ANTI
        is_org_tail = low in _ORG_OR_PRODUCT_TAILS
        is_common = low in _COMMON_WORDS
        is_month_day = low in _MONTHS_AND_DAYS
        is_hon = low in _HONORIFICS or (
            low in _DOTTED_HONORIFICS and i + 1 < n and tokens[i + 1].kind == "PUNCT" and tokens[i + 1].text == "."
        )
        is_greet = low in _GREETINGS
        is_inst_head = low in _INSTITUTION_HEADS or low in _INSTITUTION_TAILS

        # Check whether this capitalized token immediately follows a lowercase surname particle
        # (e.g. `van der Meer`, `ter Haar`, `van 't Hof`, `de la Tour`, `de los Santos`),
        # and ensure the particle itself is NOT attached to an institution head (`Kamer van Koophandel`).
        p_w0 = _prev_word_idx(tokens, i, max_punct=0)
        p_w1 = _prev_word_idx(tokens, p_w0, max_punct=0) if p_w0 is not None else None
        p_w2 = _prev_word_idx(tokens, p_w1, max_punct=0) if p_w1 is not None else None
        inst_before_particle = (
            (p_w1 is not None and tokens[p_w1].low in _INSTITUTION_HEADS)
            or (
                p_w2 is not None
                and p_w1 is not None
                and not tokens[p_w1].is_cap
                and tokens[p_w2].low in _INSTITUTION_HEADS
            )
        )
        after_surname_particle = (
            p_w0 is not None
            and not tokens[p_w0].is_cap
            and tokens[p_w0].low in _PARTICLES_1
            and not inst_before_particle
            and low not in _INSTITUTION_TAILS
            and (
                _is_preceded_by_honorific(tokens, p_w0)
                or (p_w1 is not None and (tokens[p_w1].is_cap or tokens[p_w1].is_initial))
                or (
                    p_w1 is not None
                    and not tokens[p_w1].is_cap
                    and (tokens[p_w1].low, tokens[p_w0].low) in _PARTICLES_2
                    and (
                        _is_preceded_by_honorific(tokens, p_w1)
                        or (p_w2 is not None and (tokens[p_w2].is_cap or tokens[p_w2].is_initial))
                    )
                )
            )
        )

        # --- Anti-lexicon penalties ---
        if is_hon or is_greet:
            s.anti_penalty -= 5.0
            s.is_hard_blocked = True
            continue
        if is_inst_head and not after_surname_particle and not is_unamb_first and not is_unamb_sur:
            s.anti_penalty -= 5.0
            s.is_hard_blocked = True
            continue
        if is_tech_or_place or is_org_tail:
            if not is_unamb_first and not is_unamb_sur:
                s.anti_penalty -= 5.0
                s.is_hard_blocked = True
                continue
            s.anti_penalty -= 2.8

        # Date-context disambiguation for months/days across all 7 languages
        if is_month_day:
            next_tok = tokens[i + 1] if i + 1 < n else None
            prev_tok = tokens[i - 1] if i > 0 else None
            near_num = (
                (next_tok is not None and next_tok.kind == "NUM")
                or (prev_tok is not None and prev_tok.kind == "NUM")
                or (
                    next_tok is not None
                    and next_tok.kind == "PUNCT"
                    and next_tok.text in (",", ".")
                    and i + 2 < n
                    and tokens[i + 2].kind == "NUM"
                )
            )
            prev_w_idx = _prev_word_idx(tokens, i, max_punct=0)
            next_w_idx = _next_word_idx(tokens, i, max_punct=0)
            near_month_day = (
                (prev_w_idx is not None and tokens[prev_w_idx].low in _MONTHS_AND_DAYS)
                or (next_w_idx is not None and tokens[next_w_idx].low in _MONTHS_AND_DAYS)
            )
            after_month_prep = prev_w_idx is not None and tokens[prev_w_idx].low in _MONTH_PREPS
            if near_num or near_month_day or after_month_prep or low not in AMBIGUOUS_GIVEN_NAMES:
                s.anti_penalty -= 5.0
                s.is_hard_blocked = True
                continue

        # Markdown heading penalty (strong unless explicitly cued)
        if tok.in_heading:
            s.anti_penalty -= 2.6

        # Derivational common-noun suffix penalty
        if _has_derivational_suffix(low) and not is_unamb_first and not is_unamb_sur:
            s.anti_penalty -= 3.2

        # Immediate org/product follower (`Apple Silicon`, `Acme B.V.`, `Claude Code`, `GitHub Actions`)
        nxt_w = _next_word_idx(tokens, i, max_punct=0)
        if nxt_w is not None and tokens[nxt_w].low in _ORG_OR_PRODUCT_TAILS:
            s.anti_penalty -= 3.5

        # --- Lexical priors ---
        if tok.is_initial:
            s.first_score += 1.2
            s.is_plausible_name_tok = True
        elif is_unamb_first:
            s.first_score += 2.3
            s.solo_score += 1.5
            s.is_known_first = True
            s.is_plausible_name_tok = True
        elif is_amb_first:
            s.first_score += 0.8
            s.solo_score += 0.2
            s.is_amb_first = True
            s.is_plausible_name_tok = True

        if is_unamb_sur:
            s.sur_score += 2.1
            s.is_known_sur = True
            s.is_plausible_name_tok = True
        elif is_amb_sur:
            s.sur_score += 0.9
            s.is_amb_sur = True
            s.is_plausible_name_tok = True

        if is_common and not after_surname_particle and not is_unamb_first and not is_unamb_sur:
            s.anti_penalty -= 2.6
            if not is_amb_first and not is_amb_sur:
                s.is_hard_blocked = True
                continue
        elif (
            not is_unamb_first
            and not is_amb_first
            and not is_unamb_sur
            and not is_amb_sur
            and not tok.is_initial
        ):
            if len(tok.text) >= 3 and s.anti_penalty > -2.0:
                s.first_score += 0.35
                s.sur_score += 0.55
                s.is_plausible_name_tok = True

        # --- Sentence-start & modal/imperative disambiguation ---
        if tok.at_sent_start:
            if is_unamb_first:
                s.solo_score -= 0.25
            else:
                s.solo_score -= 1.2
                s.first_score -= 0.5

        if not after_surname_particle and (low in _MODAL_OR_VERB_NAMES or is_common):
            if nxt_w is not None and not tokens[nxt_w].is_cap and tokens[nxt_w].low in _MODAL_OR_IMP_FOLLOWERS:
                s.anti_penalty -= 3.8
                s.is_hard_blocked = True
                continue

        # --- Preceding context cues ---
        if _is_preceded_by_honorific(tokens, i):
            s.pre_cue += 3.0
            s.is_honorific_target = True

        if p_w0 is not None:
            pw = tokens[p_w0].low
            if pw in _GREETINGS:
                s.pre_cue += 2.8
                s.is_greeting_target = True
            elif pw in _PRE_STRONG_CUES:
                s.pre_cue += 2.2
            elif pw in _PRE_MEDIUM_CUES:
                # Guard against institutional `Ministerie van X` / `Banco de X` / `Universität von X`
                if pw in _INSTITUTION_PREPS and p_w1 is not None and tokens[p_w1].low in _INSTITUTION_HEADS:
                    s.anti_penalty -= 4.0
                    s.is_hard_blocked = True
                    continue
                s.pre_cue += 1.15
        else:
            if i >= 2 and tokens[i - 1].kind == "PUNCT" and tokens[i - 1].text == ":":
                lbl_tok = tokens[i - 2]
                if lbl_tok.kind == "WORD" and lbl_tok.low in _PERSON_FIELD_LABELS:
                    s.pre_cue += 3.0
            # Bulleted action-item assignee (`- Jonas to benchmark ...`)
            elif (
                is_unamb_first
                and len(low) >= 4
                and i >= 1
                and tokens[i - 1].kind == "PUNCT"
                and tokens[i - 1].text in ("-", "*", "•")
                and tok.at_line_start
                and nxt_w is not None
                and not tokens[nxt_w].is_cap
                and tokens[nxt_w].low in ("to", "will", "should", "can", "gaat", "pakt", "regelt")
            ):
                s.pre_cue += 1.5

        # Sign-off line above (`Groetjes,\nPieter`, `Mit freundlichen Grüßen,\nLukas`)
        if tok.at_line_start and _line_before_is_signoff(text, tok.start):
            s.pre_cue += 3.2
            s.is_signoff_target = True
            if tok.at_sent_start:
                s.solo_score += 0.25 if is_unamb_first else 1.2

        # --- Following context cues ---
        if nxt_w is not None and not tokens[nxt_w].is_cap:
            nw_low = tokens[nxt_w].low
            if nw_low in _FOLLOWING_PERSON_VERBS:
                s.post_cue += 2.0
            elif nw_low in _ROMANCE_AUX_VERBS:
                nxt_w2 = _next_word_idx(tokens, nxt_w, max_punct=0)
                if nxt_w2 is not None and not tokens[nxt_w2].is_cap and tokens[nxt_w2].low in _ROMANCE_PARTICIPLES:
                    s.post_cue += 2.0
                elif nw_low in _FOLLOWING_AUX_VERBS:
                    s.post_cue += 0.9
            elif nw_low in _FOLLOWING_AUX_VERBS:
                s.post_cue += 0.9

        # Possessive `'s` (`Koen's draft`, `Elena's laptop`) — eponyms already blocked above
        if tok.end + 2 <= len(text) and text[tok.end : tok.end + 2] in ("'s", "\u2019s"):
            if tok.end + 2 == len(text) or not text[tok.end + 2].isalpha():
                s.post_cue += 1.5

        # Vocative punctuation after greeting (`Hoi Thijs,`, `Beste Willem!`, `Hallo Lukas,`)
        if (
            s.is_greeting_target
            and i + 1 < n
            and tokens[i + 1].kind == "PUNCT"
            and tokens[i + 1].text in (",", "!", "\n")
        ):
            s.post_cue += 0.8

        # Speaker label at line start (`Koen:`, `Elena:`, `- Pieter:`, `[09:42] Thijs:`)
        if (
            i + 1 < n
            and tokens[i + 1].kind == "PUNCT"
            and tokens[i + 1].text == ":"
            and tokens[i + 1].space_after
        ):
            is_spk_pos = tok.at_line_start
            if not is_spk_pos and i >= 2 and tokens[i - 1].kind == "PUNCT" and tokens[i - 1].text in ("]", "-", ")"):
                is_spk_pos = True
            if is_spk_pos and low not in _NON_SPEAKER_KEYS and not is_common and not is_tech_or_place:
                after_colon = tokens[i + 2] if i + 2 < n else None
                if after_colon is not None and after_colon.kind == "WORD" and not after_colon.in_code:
                    if (
                        is_unamb_first
                        or is_amb_first
                        or is_unamb_sur
                        or (len(tok.text) >= 3 and not _has_derivational_suffix(low))
                    ):
                        s.post_cue += 2.4
                        s.is_speaker_head = True

    return sigs


# ---------------------------------------------------------------------------
# Layer 2: Multi-Token Span Scoring (1-5 Tokens) & Boundary Resolution
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _CandidateSpan:
    tok_start: int
    tok_end: int
    char_start: int
    char_end: int
    score: float
    text: str


def _collect_word_chain(tokens: list[_Token], start_idx: int, max_words: int = 5) -> list[int]:
    n = len(tokens)
    chain = [start_idx]
    cur = start_idx
    while len(chain) < max_words:
        nxt = cur + 1
        if nxt >= n:
            break
        if tokens[cur].is_initial and tokens[nxt].kind == "PUNCT" and tokens[nxt].text == ".":
            nxt += 1
            if nxt >= n:
                break
        if tokens[nxt].kind != "WORD":
            break
        if not tokens[nxt].space_before and not tokens[cur].is_initial:
            break
        chain.append(nxt)
        cur = nxt
    return chain


def _is_particle_word(tok: _Token) -> bool:
    return tok.kind == "WORD" and not tok.in_code and not tok.has_code_adj and tok.low in _PARTICLES_1


def _build_extra_name_index(
    extra_known_names: Collection[str],
) -> dict[str, tuple[int, tuple[tuple[str, ...], ...]]]:
    """Build O(1) first-token prefix index over caller-supplied known names."""
    if not extra_known_names:
        return {}
    buckets: dict[str, list[tuple[str, ...]]] = {}
    single_stopwords = _COMMON_WORDS | _COORD_CONJS | _PRE_MEDIUM_CUES | _FOLLOWING_AUX_VERBS
    for raw_name in extra_known_names:
        cleaned = (raw_name or "").strip()
        if len(cleaned) < 2:
            continue
        parts = tuple(t.low for t in _tokenize(cleaned) if t.kind == "WORD")
        if not parts or len(parts) > 8:
            continue
        if any(not any(ch.isalpha() for ch in p) for p in parts):
            continue
        if len(parts) == 1:
            p0 = parts[0]
            if len(p0) < 2 or p0 in _PARTICLES_1:
                continue
            if (
                p0 in single_stopwords
                and p0 not in AMBIGUOUS_GIVEN_NAMES
                and p0 not in AMBIGUOUS_SURNAMES
            ):
                continue
        buckets.setdefault(parts[0], []).append(parts)
    result: dict[str, tuple[int, tuple[tuple[str, ...], ...]]] = {}
    for k, v in buckets.items():
        ordered = tuple(sorted(set(v), key=len, reverse=True))
        result[k] = (len(ordered[0]), ordered)
    return result


def _score_candidates(
    text: str,
    tokens: list[_Token],
    sigs: list[_Layer1Signals],
    threshold: float,
    *,
    preserve_code_syntax: bool = False,
    extra_index: dict[str, tuple[int, tuple[tuple[str, ...], ...]]] | None = None,
) -> list[_CandidateSpan]:
    n = len(tokens)
    cands: list[_CandidateSpan] = []

    # --- Fast O(N) lookup for caller-provided `extra_known_names` ---
    if extra_index:
        for i, t0 in enumerate(tokens):
            if t0.kind != "WORD" or t0.in_code or t0.has_code_adj:
                continue
            entry = extra_index.get(t0.low)
            if not entry:
                continue
            max_plen, patterns = entry
            chain = _collect_word_chain(tokens, i, max_words=max_plen)
            chain_lows = [tokens[ci].low for ci in chain]
            for pat in patterns:
                plen = len(pat)
                if plen <= len(chain_lows) and tuple(chain_lows[:plen]) == pat:
                    if any(tokens[ci].in_code or tokens[ci].has_code_adj for ci in chain[:plen]):
                        continue
                    last_i = chain[plen - 1]
                    cands.append(
                        _CandidateSpan(
                            i,
                            last_i,
                            t0.start,
                            tokens[last_i].end,
                            threshold + 2.6 + 0.3 * plen,
                            text[t0.start : tokens[last_i].end],
                        )
                    )
                    break

    for i in range(n):
        t0 = tokens[i]
        if t0.kind != "WORD":
            continue
        s0 = sigs[i]

        # --- Safe lowercase casual-chat rule (`hey pieter can you ask sanne`) ---
        if (
            not preserve_code_syntax
            and not t0.in_code
            and not t0.has_code_adj
            and not t0.is_json_yaml_key
            and not t0.is_cap
            and not t0.is_all_upper
            and not t0.is_camel
            and len(t0.low) >= 4
            and t0.low in UNAMBIGUOUS_GIVEN_NAMES
            and t0.low not in AMBIGUOUS_GIVEN_NAMES
            and t0.low not in _COMMON_WORDS
            and t0.low not in _TECH_PLACE_ORG_ANTI
            and t0.low not in _MONTHS_AND_DAYS
        ):
            p_w0 = _prev_word_idx(tokens, i, max_punct=0)
            if p_w0 is not None and not tokens[p_w0].in_code and tokens[p_w0].low in _LOWERCASE_CHAT_CUES:
                cands.append(_CandidateSpan(i, i, t0.start, t0.end, threshold + 1.1, t0.text))
            continue

        # --- Honorific + lowercase particle + Surname (`Dhr. van den Broek`, `Mevr. ter Haar`) ---
        if not t0.is_cap and _is_particle_word(t0):
            if _is_preceded_by_honorific(tokens, i):
                chain = _collect_word_chain(tokens, i, max_words=3)
                if len(chain) >= 3 and (tokens[chain[0]].low, tokens[chain[1]].low) in _PARTICLES_2:
                    last_i = chain[2]
                    if tokens[last_i].is_cap and not sigs[last_i].is_hard_blocked:
                        sc = 3.5 + sigs[last_i].sur_score + sigs[last_i].post_cue + sigs[last_i].anti_penalty
                        if sc >= threshold:
                            cands.append(_CandidateSpan(i, last_i, t0.start, tokens[last_i].end, sc, text[t0.start : tokens[last_i].end]))
                if len(chain) >= 2 and tokens[chain[0]].low in _PARTICLES_1:
                    last_i = chain[1]
                    if tokens[last_i].is_cap and not sigs[last_i].is_hard_blocked:
                        sc = 3.2 + sigs[last_i].sur_score + sigs[last_i].post_cue + sigs[last_i].anti_penalty
                        if sc >= threshold:
                            cands.append(_CandidateSpan(i, last_i, t0.start, tokens[last_i].end, sc, text[t0.start : tokens[last_i].end]))
            continue

        if s0.is_hard_blocked or not (t0.is_cap or t0.is_initial):
            continue

        chain = _collect_word_chain(tokens, i, max_words=5)

        # ---- 1-token candidate ----
        if not t0.is_initial:
            has_lex = s0.is_known_first or s0.is_amb_first or s0.is_known_sur
            has_strong_slot = (
                s0.is_greeting_target
                or s0.is_honorific_target
                or s0.is_speaker_head
                or s0.is_signoff_target
            )
            if has_lex or has_strong_slot:
                coord_post1 = 0.0
                if s0.is_known_first and s0.post_cue < 1.5 and i + 2 < n:
                    sep = tokens[i + 1]
                    w_next_p1: int | None = None
                    if sep.kind == "PUNCT" and sep.text == "&" and sep.space_before and sep.space_after:
                        if tokens[i + 2].kind == "WORD":
                            w_next_p1 = i + 2
                    elif sep.kind == "WORD" and not sep.is_cap and sep.low in _COORD_CONJS:
                        w_next_p1 = _next_word_idx(tokens, i + 1, max_punct=0)
                    if (
                        w_next_p1 is not None
                        and tokens[w_next_p1].is_cap
                        and not sigs[w_next_p1].is_hard_blocked
                    ):
                        c2_1 = _collect_word_chain(tokens, w_next_p1, max_words=4)
                        if any(sigs[ci].post_cue >= 1.8 for ci in c2_1):
                            coord_post1 = 1.6

                sc1 = s0.solo_score + s0.pre_cue + max(s0.post_cue, coord_post1) + s0.anti_penalty
                if s0.is_known_first and not t0.at_sent_start and not t0.in_heading and not preserve_code_syntax:
                    sc1 += 1.2 if len(t0.low) >= 4 else 0.9
                if s0.is_known_sur and not s0.is_known_first and not s0.is_amb_first:
                    if not (s0.is_honorific_target or s0.is_speaker_head or s0.pre_cue >= 2.2):
                        sc1 -= 2.0
                if s0.is_amb_first and s0.pre_cue < 1.8 and s0.post_cue < 1.8:
                    sc1 -= 1.8
                eff_thr1 = threshold + (0.4 if preserve_code_syntax and not has_strong_slot else 0.0)
                if sc1 >= eff_thr1:
                    cands.append(_CandidateSpan(i, i, t0.start, t0.end, sc1, text[t0.start : t0.end]))

        # ---- 2-token candidate: [First/Initial] [Last] ----
        if len(chain) >= 2:
            i1 = chain[1]
            t1, s1 = tokens[i1], sigs[i1]
            if (
                t1.is_cap
                and not s1.is_hard_blocked
                and not t1.is_initial
                and t1.low not in _PARTICLES_1
            ):
                is_cap_particle = t0.low in ("de", "van", "den", "ter", "ten", "von", "di", "da", "du", "del", "della", "le", "la")
                if is_cap_particle:
                    if (s0.is_honorific_target or s0.pre_cue >= 1.1) and (s1.is_known_sur or s1.is_amb_sur):
                        sc2 = 2.8 + s0.pre_cue + s1.sur_score + s1.post_cue + s1.anti_penalty
                        if sc2 >= threshold:
                            cands.append(_CandidateSpan(i, i1, t0.start, t1.end, sc2, text[t0.start : t1.end]))
                else:
                    # Coordination lookahead (`Zoran Kovacevic and Yael Ben-David presented ...`)
                    coord_post = 0.0
                    if s1.post_cue < 1.5 and i1 + 2 < n:
                        w_next_p: int | None = None
                        sep2 = tokens[i1 + 1]
                        if sep2.kind == "PUNCT" and sep2.text == "&" and sep2.space_before and sep2.space_after:
                            if tokens[i1 + 2].kind == "WORD":
                                w_next_p = i1 + 2
                        else:
                            w_after = _next_word_idx(tokens, i1, max_punct=0)
                            if w_after is not None and not tokens[w_after].is_cap and tokens[w_after].low in _COORD_CONJS:
                                w_next_p = _next_word_idx(tokens, w_after, max_punct=0)
                        if w_next_p is not None and tokens[w_next_p].is_cap and not sigs[w_next_p].is_hard_blocked:
                            c2 = _collect_word_chain(tokens, w_next_p, max_words=4)
                            if len(c2) >= 2 and any(sigs[ci].post_cue >= 1.8 for ci in c2[1:]):
                                coord_post = 1.6

                    pair_synergy = 0.0
                    if t0.is_initial and (s1.is_known_sur or s1.is_amb_sur or (s1.is_plausible_name_tok and s0.pre_cue > 0)):
                        pair_synergy = 2.1
                    elif (s0.is_known_first or s0.is_amb_first) and (s1.is_known_sur or s1.is_amb_sur):
                        pair_synergy = 2.7
                    elif s0.is_known_first and s1.is_plausible_name_tok:
                        pair_synergy = 2.1
                    elif s0.is_amb_first and s1.is_plausible_name_tok and t1.low not in _COMMON_WORDS:
                        pair_synergy = 1.9
                    elif s0.is_plausible_name_tok and s1.is_known_sur and t0.low not in _COMMON_WORDS:
                        pair_synergy = 1.8
                    elif (
                        s0.is_plausible_name_tok
                        and s1.is_plausible_name_tok
                        and (s0.pre_cue >= 1.8 or s1.post_cue >= 1.8 or coord_post >= 1.5)
                    ):
                        pair_synergy = 1.6

                    if pair_synergy > 0.0:
                        spk2_bonus = 0.0
                        if (
                            i1 + 1 < n
                            and tokens[i1 + 1].kind == "PUNCT"
                            and tokens[i1 + 1].text == ":"
                            and tokens[i1 + 1].space_after
                            and t0.at_line_start
                        ):
                            spk2_bonus = 1.8
                        sc2 = (
                            s0.first_score
                            + s1.sur_score
                            + pair_synergy
                            + s0.pre_cue
                            + max(s1.post_cue, coord_post)
                            + spk2_bonus
                            + s0.anti_penalty
                            + s1.anti_penalty
                        )
                        if sc2 >= threshold:
                            cands.append(_CandidateSpan(i, i1, t0.start, t1.end, sc2, text[t0.start : t1.end]))

        # ---- 3-token candidate ----
        if len(chain) >= 3:
            i1, i2 = chain[1], chain[2]
            t1, t2 = tokens[i1], tokens[i2]
            s1, s2 = sigs[i1], sigs[i2]

            # Case 3a: 1-word particle (`Sanne de Vries`, `Joost ten Cate`, `Giulia di Marco`,
            # `João dos Santos`, or capitalized Romance/Dutch `Chiara De Luca`, `Leonardo Da Vinci`)
            if (
                _is_particle_word(t1)
                and (not t1.is_cap or t1.low in _CAP_PARTICLES_1)
                and t2.is_cap
                and not s2.is_hard_blocked
                and not t2.is_initial
                and t0.low not in _INSTITUTION_HEADS
                and t2.low not in _INSTITUTION_TAILS
            ):
                if (
                    s0.is_known_first
                    or s0.is_amb_first
                    or t0.is_initial
                    or s2.is_known_sur
                    or s2.is_amb_sur
                    or s0.pre_cue >= 1.0
                ):
                    part_bonus = 3.2 if t1.low in _STRONG_PARTICLES_1 else 2.2
                    sc3 = (
                        s0.first_score
                        + s2.sur_score
                        + part_bonus
                        + s0.pre_cue
                        + s2.post_cue
                        + s0.anti_penalty
                        + s2.anti_penalty
                    )
                    if sc3 >= threshold:
                        cands.append(_CandidateSpan(i, i2, t0.start, t2.end, sc3, text[t0.start : t2.end]))

            # Case 3b: Double initials + Surname (`J. P. Bakker`)
            elif t0.is_initial and t1.is_initial and t2.is_cap and not s2.is_hard_blocked:
                sc3 = 2.8 + s2.sur_score + s0.pre_cue + s2.post_cue + s2.anti_penalty
                if sc3 >= threshold:
                    cands.append(_CandidateSpan(i, i2, t0.start, t2.end, sc3, text[t0.start : t2.end]))

            # Case 3c: First + Middle Initial + Surname (`Elena M. Visser`)
            elif (s0.is_known_first or s0.is_amb_first) and t1.is_initial and t2.is_cap and not s2.is_hard_blocked:
                sc3 = (
                    s0.first_score
                    + s2.sur_score
                    + 2.8
                    + s0.pre_cue
                    + s2.post_cue
                    + s0.anti_penalty
                    + s2.anti_penalty
                )
                if sc3 >= threshold:
                    cands.append(_CandidateSpan(i, i2, t0.start, t2.end, sc3, text[t0.start : t2.end]))

            # Case 3d: Double Hispanic/Portuguese surname (`Carlos García López`, `João Silva Santos`)
            elif (
                (s0.is_known_first or s0.is_amb_first)
                and (s1.is_known_sur or s1.is_amb_sur)
                and not s1.is_hard_blocked
                and (s2.is_known_sur or s2.is_amb_sur)
                and not s2.is_known_first
                and not s2.is_hard_blocked
                and t1.is_cap
                and t2.is_cap
            ):
                sc3 = (
                    s0.first_score
                    + s1.sur_score
                    + s2.sur_score
                    + 2.4
                    + s0.pre_cue
                    + s2.post_cue
                    + s0.anti_penalty
                    + s1.anti_penalty
                    + s2.anti_penalty
                )
                if sc3 >= threshold:
                    cands.append(_CandidateSpan(i, i2, t0.start, t2.end, sc3, text[t0.start : t2.end]))

        # ---- 4-token candidate ----
        if len(chain) >= 4:
            i1, i2, i3 = chain[1], chain[2], chain[3]
            t1, t2, t3 = tokens[i1], tokens[i2], tokens[i3]
            s1, s3 = sigs[i1], sigs[i3]
            # Case 4a: [First/Init] [2-word particle] [Last]
            # (`Pieter van der Berg`, `Lukas von der Heyden`, `Camille de la Tour`, `Carlos de los Santos`)
            if (
                not t1.is_cap
                and not t2.is_cap
                and (t1.low, t2.low) in _PARTICLES_2
                and t3.is_cap
                and not s3.is_hard_blocked
                and not t3.is_initial
                and t0.low not in _INSTITUTION_HEADS
                and t3.low not in _INSTITUTION_TAILS
            ):
                sc4 = (
                    s0.first_score
                    + s3.sur_score
                    + 3.8
                    + s0.pre_cue
                    + s3.post_cue
                    + s0.anti_penalty
                    + s3.anti_penalty
                )
                if sc4 >= threshold:
                    cands.append(_CandidateSpan(i, i3, t0.start, t3.end, sc4, text[t0.start : t3.end]))

            # Case 4b: Double initial + 1-word particle + Surname (`J.P. van Dijk`)
            elif (
                t0.is_initial
                and t1.is_initial
                and _is_particle_word(t2)
                and not t2.is_cap
                and t3.is_cap
                and not s3.is_hard_blocked
            ):
                sc4 = 3.6 + s3.sur_score + s0.pre_cue + s3.post_cue + s3.anti_penalty
                if sc4 >= threshold:
                    cands.append(_CandidateSpan(i, i3, t0.start, t3.end, sc4, text[t0.start : t3.end]))

            # Case 4c: Spanish compound surname with `y` (`José García y López`)
            elif (
                (s0.is_known_first or s0.is_amb_first)
                and t1.is_cap
                and (s1.is_known_sur or s1.is_amb_sur)
                and not s1.is_hard_blocked
                and t2.low == "y"
                and not t2.is_cap
                and t3.is_cap
                and (s3.is_known_sur or s3.is_amb_sur)
                and not s3.is_known_first
                and not s3.is_hard_blocked
            ):
                sc4 = (
                    s0.first_score
                    + s1.sur_score
                    + s3.sur_score
                    + 3.0
                    + s0.pre_cue
                    + s3.post_cue
                    + s0.anti_penalty
                    + s1.anti_penalty
                    + s3.anti_penalty
                )
                if sc4 >= threshold:
                    cands.append(_CandidateSpan(i, i3, t0.start, t3.end, sc4, text[t0.start : t3.end]))

        # ---- 5-token candidate: Double initial + 2-word particle + Surname (`J.P. van der Linden`) ----
        if len(chain) >= 5:
            i1, i2, i3, i4 = chain[1], chain[2], chain[3], chain[4]
            t1, t2, t3, t4 = tokens[i1], tokens[i2], tokens[i3], tokens[i4]
            s4 = sigs[i4]
            if (
                t0.is_initial
                and t1.is_initial
                and not t2.is_cap
                and not t3.is_cap
                and (t2.low, t3.low) in _PARTICLES_2
                and t4.is_cap
                and not s4.is_hard_blocked
            ):
                sc5 = 4.0 + s4.sur_score + s0.pre_cue + s4.post_cue + s4.anti_penalty
                if sc5 >= threshold:
                    cands.append(_CandidateSpan(i, i4, t0.start, t4.end, sc5, text[t0.start : t4.end]))

    return cands


def _resolve_non_overlapping(
    cands: list[_CandidateSpan],
    num_tokens: int,
) -> tuple[list[_CandidateSpan], bytearray]:
    ordered = sorted(
        cands,
        key=lambda c: (
            round(c.score + 0.35 * (c.tok_end - c.tok_start), 4),
            c.char_end - c.char_start,
            -c.char_start,
        ),
        reverse=True,
    )
    occupied = bytearray(num_tokens)
    accepted: list[_CandidateSpan] = []
    for c in ordered:
        if any(occupied[c.tok_start : c.tok_end + 1]):
            continue
        occupied[c.tok_start : c.tok_end + 1] = b"\x01" * (c.tok_end - c.tok_start + 1)
        accepted.append(c)
    accepted.sort(key=lambda c: c.char_start)
    return accepted, occupied


def _calibrate(score: float, threshold: float) -> float:
    z = (score - threshold) * 0.75
    if z > 20.0:
        return 0.999
    if z < -20.0:
        return 0.001
    return round(1.0 / (1.0 + math.exp(-z)), 4)


class MultiLangPersonScorer:
    """Zero-dependency 7-language (EN/NL/DE/FR/ES/IT/PT) 2-layer PERSON context scorer."""

    def __init__(
        self,
        *,
        threshold: float = 2.6,
        enable_doc_propagation: bool = True,
        extra_known_names: Collection[str] = (),
    ) -> None:
        self.threshold = float(threshold)
        self.enable_doc_propagation = bool(enable_doc_propagation)
        self._base_extra_names: tuple[str, ...] = tuple(extra_known_names)
        self._base_extra_index = _build_extra_name_index(self._base_extra_names)

    def score_person_spans(
        self,
        text: str,
        *,
        preserve_code_syntax: bool = False,
        extra_known_names: Collection[str] = (),
    ) -> list[tuple[int, int, str, float]]:
        """Score and emit calibrated ``(start, end, span_text, confidence)`` tuples."""
        if not text:
            return []

        tokens = _tokenize(text)
        if not tokens:
            return []

        if extra_known_names:
            merged_extra = (*self._base_extra_names, *extra_known_names)
            extra_idx = _build_extra_name_index(merged_extra)
        else:
            extra_idx = self._base_extra_index

        sigs = _compute_layer1(text, tokens, preserve_code_syntax=preserve_code_syntax)
        cands = _score_candidates(
            text,
            tokens,
            sigs,
            self.threshold,
            preserve_code_syntax=preserve_code_syntax,
            extra_index=extra_idx,
        )
        accepted, occupied = _resolve_non_overlapping(cands, len(tokens))

        # Linear Pass-2: same-document coreference for unambiguous first names
        # already confirmed inside a multi-token full name (`Pieter van der Berg` -> `Pieter`).
        if self.enable_doc_propagation and accepted:
            known_first_lows: set[str] = set()
            for sp in accepted:
                first_tok = tokens[sp.tok_start]
                if (
                    sp.tok_end > sp.tok_start
                    and first_tok.is_cap
                    and not first_tok.is_initial
                    and len(first_tok.low) >= 3
                    and first_tok.low not in _COMMON_WORDS
                    and first_tok.low not in _MONTHS_AND_DAYS
                    and first_tok.low not in AMBIGUOUS_GIVEN_NAMES
                ):
                    known_first_lows.add(first_tok.low)

            if known_first_lows:
                extra: list[_CandidateSpan] = []
                for i, tok in enumerate(tokens):
                    if tok.kind != "WORD" or not tok.is_cap or sigs[i].is_hard_blocked:
                        continue
                    if tok.low in known_first_lows:
                        if occupied[i]:
                            continue
                        occupied[i] = 1
                        extra.append(
                            _CandidateSpan(
                                tok_start=i,
                                tok_end=i,
                                char_start=tok.start,
                                char_end=tok.end,
                                score=self.threshold + 1.2,
                                text=tok.text,
                            )
                        )
                if extra:
                    accepted.extend(extra)
                    accepted.sort(key=lambda c: c.char_start)

        return [
            (sp.char_start, sp.char_end, sp.text, _calibrate(sp.score, self.threshold))
            for sp in accepted
        ]


_DEFAULT_SCORER = MultiLangPersonScorer()


def score_person_spans(
    text: str,
    *,
    preserve_code_syntax: bool = False,
    extra_known_names: Collection[str] = (),
) -> list[tuple[int, int, str, float]]:
    """Convenience wrapper returning calibrated ``(start, end, text, confidence)`` tuples."""
    return _DEFAULT_SCORER.score_person_spans(
        text,
        preserve_code_syntax=preserve_code_syntax,
        extra_known_names=extra_known_names,
    )


__all__ = [
    "AMBIGUOUS_GIVEN_NAMES",
    "AMBIGUOUS_SURNAMES",
    "MultiLangPersonScorer",
    "SUPPORTED_LANGUAGES",
    "UNAMBIGUOUS_GIVEN_NAMES",
    "UNAMBIGUOUS_SURNAMES",
    "compute_code_mask",
    "score_person_spans",
]
