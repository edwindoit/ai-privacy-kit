"""Portable zero-dependency local entity seeder for Airlock & Person Scorer (stdlib only).

Deterministically seeds high-precision local person and organization names from
read-only local sources so rare, domain-specific, and lowercase/unanchored
contact names are caught reliably without external API calls or third-party
dependencies:

1. **Git repositories** (`seed_from_git_repo`): runs bounded read-only
   ``git log --no-mailmap`` with scrubbed minimal environment and bot/synthetic
   identity filtering.
2. **Markdown / Obsidian vaults** (`seed_from_markdown_vault`): bounded
   ``O_DIRECTORY | O_NOFOLLOW`` walk extracting YAML frontmatter fields,
   ``## People`` / ``### People`` bullet sections (with ``[[wikilink]]`` and
   role stripping), and configured ``People/`` & ``Clients/`` folder note stems.
3. **Read-only SQLite databases** (`seed_from_sqlite`): symlink-refusing,
   size-capped, ``?mode=ro&immutable=1`` + ``PRAGMA query_only = ON`` +
   read-only authorizer sampling of clearly PII-named columns with zero writes
   to the database file or WAL/SHM sidecars.
4. **Contact files** (`seed_from_contacts_file`): bounded ``O_NOFOLLOW`` parsing
   of vCard (``.vcf``/``.vcard``, including folded lines and ``FN:``/``N:``/``ORG:``)
   and ``.csv`` contact exports.

Security & precision invariants:
- **Zero third-party dependencies** (Python 3.11+ stdlib only; optional
  AES-256-GCM state encryption delegates to ``gateway.core.airlock`` AEAD
  helpers and separated ``MirrorKeyStore``).
- **Zero false-positive masking:** every candidate passes Unicode NFC
  normalization, morphology/code/URL/path rejection, and ``person_scorer.py``
  anti-lexicon + role/system stopword gates. Standalone single-word parts are
  derived only when ``>= 5`` chars, non-particle, and non-ambiguous.
- **Filesystem hygiene:** zero pathname ``os.chmod`` calls; all file I/O uses
  ``open_parent_dir_nofollow`` + ``O_NOFOLLOW | O_NONBLOCK`` + ``os.fstat`` +
  descriptor ``os.fchmod`` (``0700`` dirs, ``0600`` files) + atomic replace.
- **Privacy-safe provenance:** ``to_audit_dict()`` emits only counts, source
  kinds, and opaque SHA-256 source-path hashes — never raw seeded names or raw
  local filesystem paths.
"""

from __future__ import annotations

import csv
import errno
import hashlib
import io
import json
import math
import os
import quopri
import re
import secrets
import selectors
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import threading
import time
import unicodedata
import urllib.parse
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from .airlock import (
    AirlockSecurityError,
    OptionalDependencyError,
    decrypt_aead_payload,
    encrypt_aead_payload,
)
from .contracts import CoreGatewayError
from .keystore import KeyFileKeyStore, MirrorKeyStore, validate_project_id
from .person_scorer import (
    AMBIGUOUS_GIVEN_NAMES,
    AMBIGUOUS_SURNAMES,
    UNAMBIGUOUS_GIVEN_NAMES,
    UNAMBIGUOUS_SURNAMES,
    _CODE_DECL_KEYWORDS,
    _COMMON_WORDS,
    _COMPOUND_PLACE_PAIRS,
    _COORD_CONJS,
    _DOTTED_HONORIFICS,
    _EPONYM_NOUNS,
    _FILE_EXTS,
    _FOLLOWING_AUX_VERBS,
    _FOLLOWING_PERSON_VERBS,
    _GREETINGS,
    _HONORIFICS,
    _INSTITUTION_HEADS,
    _INSTITUTION_TAILS,
    _MODAL_OR_VERB_NAMES,
    _MONTHS_AND_DAYS,
    _NON_SPEAKER_KEYS,
    _ORG_OR_PRODUCT_TAILS,
    _PARTICLES_1,
    _PERSON_FIELD_LABELS,
    _PRE_MEDIUM_CUES,
    _PRE_STRONG_CUES,
    _TECH_PLACE_ORG_ANTI,
    _has_derivational_suffix,
    _is_camel_case,
    _is_prefixed_surname,
)
from .telemetry import (
    is_macos_system_root_symlink,
    open_parent_dir_nofollow,
    reject_symlinks,
    utc_now_iso,
)

# ---------------------------------------------------------------------------
# Constants & Defaults
# ---------------------------------------------------------------------------

SEED_STATE_SCHEMA_VERSION = "entity_seed_state.v1"
SEED_STATE_JSON_FILENAME = "seeded_entities.json"
SEED_STATE_ENC_FILENAME = "seeded_entities.enc"
_SEED_STATE_AAD_PREFIX = b"ai-privacy-kit.entity_seed_state.v1:"

DEFAULT_KEYSTORE_PROJECT_ID = "entity-seeder"
DEFAULT_MAX_TOTAL_ENTRIES = 5_000
DEFAULT_GIT_MAX_COMMITS = 500
DEFAULT_GIT_TIMEOUT_S = 10.0
DEFAULT_GIT_MAX_STDOUT_BYTES = 4 * 1024 * 1024
DEFAULT_VAULT_MAX_FILES = 2_000
DEFAULT_VAULT_MAX_FILE_BYTES = 262_144
DEFAULT_VAULT_MAX_DEPTH = 32
DEFAULT_SQLITE_MAX_BYTES = 100 * 1024 * 1024
DEFAULT_SQLITE_MAX_ROWS_PER_TABLE = 2_000
DEFAULT_SQLITE_MAX_TABLES = 64
DEFAULT_CONTACTS_MAX_BYTES = 25 * 1024 * 1024
DEFAULT_CONTACTS_MAX_ENTRIES = 5_000
DEFAULT_STATE_MAX_BYTES = 16 * 1024 * 1024
MAX_CANDIDATE_CHARS = 80
MAX_CANDIDATE_WORDS = 5
MIN_SINGLE_WORD_CHARS = 4
MIN_DERIVED_PART_CHARS = 5

SeedSourceKind = Literal["git", "markdown_vault", "sqlite", "contacts"]
VALID_SOURCE_KINDS: tuple[str, ...] = ("git", "markdown_vault", "sqlite", "contacts")

_SKIP_WALK_DIRS: frozenset[str] = frozenset({
    ".git",
    ".obsidian",
    ".trash",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
})

_YAML_PERSON_KEYS: frozenset[str] = frozenset({
    "people",
    "participants",
    "author",
    "authors",
    "contact",
    "contacts",
})

_YAML_ORG_KEYS: frozenset[str] = frozenset({
    "client",
    "clients",
    "organization",
    "organizations",
    "company",
    "companies",
})

_SQLITE_FIRST_NAME_COLS: frozenset[str] = frozenset({
    "first_name",
    "given_name",
    "voornaam",
})

_SQLITE_LAST_NAME_COLS: frozenset[str] = frozenset({
    "last_name",
    "family_name",
    "surname",
    "achternaam",
})

_SQLITE_FULL_PERSON_COLS: frozenset[str] = frozenset({
    "full_name",
    "person_name",
    "customer_name",
    "patient_name",
    "employee_name",
    "contact_name",
    "client_name",
    "user_full_name",
})

_SQLITE_ORG_COLS: frozenset[str] = frozenset({
    "company_name",
    "org_name",
    "organization_name",
    "employer_name",
})

_CSV_FIRST_NAME_HEADERS: frozenset[str] = frozenset({
    "first_name",
    "firstname",
    "given_name",
    "givenname",
    "first",
    "voornaam",
})

_CSV_MIDDLE_NAME_HEADERS: frozenset[str] = frozenset({
    "middle_name",
    "middlename",
    "additional_name",
    "tussenvoegsel",
})

_CSV_LAST_NAME_HEADERS: frozenset[str] = frozenset({
    "last_name",
    "lastname",
    "family_name",
    "familyname",
    "surname",
    "last",
    "achternaam",
})

_CSV_FULL_NAME_HEADERS: frozenset[str] = frozenset({
    "full_name",
    "fullname",
    "display_name",
    "displayname",
    "contact_name",
    "contactname",
    "person_name",
    "personname",
    "name",
    "naam",
    "client_name",
    "customer_name",
    "employee_name",
    "patient_name",
})

_CSV_ORG_HEADERS: frozenset[str] = frozenset({
    "company",
    "company_name",
    "companyname",
    "organization",
    "organisation",
    "organization_name",
    "organisation_name",
    "org",
    "org_name",
    "employer",
    "employer_name",
    "bedrijf",
    "organisatie",
})

# ---------------------------------------------------------------------------
# Anti-Lexicons & Guardrail Word Sets (Layered on `person_scorer.py`)
# ---------------------------------------------------------------------------

_ALL_PARTICLES: frozenset[str] = _PARTICLES_1 | frozenset({
    "het",
    "el",
    "al",
    "los",
    "las",
    "les",
    "dem",
    "uit",
    "aan",
    "bij",
    "voor",
    "onder",
    "over",
    "auf",
    "aus",
    "an",
})

_SEEDER_ROLE_AND_SYSTEM_WORDS: frozenset[str] = frozenset({
    "admin", "administrator", "support", "helpdesk", "test", "testing", "tester",
    "main", "master", "unknown", "unnamed", "anonymous", "anon", "none", "null",
    "nil", "nan", "undefined", "default", "system", "sysadmin", "root", "guest",
    "user", "users", "member", "members", "owner", "owners", "manager", "director",
    "lead", "staff", "team", "teams", "sales", "info", "information", "contact",
    "contacts", "billing", "invoice", "invoices", "accounts", "accounting",
    "finance", "privacy", "security", "legal", "compliance", "hr", "recruiting",
    "careers", "marketing", "ops", "devops", "infra", "engineering", "product",
    "design", "qa", "ci", "cd", "bot", "bots", "service", "services", "noreply",
    "no-reply", "donotreply", "do-not-reply", "postmaster", "webmaster",
    "hostmaster", "mailer", "daemon", "automation", "pipeline", "workflow",
    "runner", "mirror", "airlock", "gateway", "proxy", "sandbox", "localhost",
    "example", "sample", "demo", "placeholder", "dummy", "fake", "readme",
    "index", "changelog", "license", "contributing", "summary", "overview",
    "notes", "note", "draft", "archive", "inbox", "sent", "trash", "templates",
    "template", "people", "clients", "organizations", "companies", "projects",
    "meetings", "meeting", "daily", "weekly", "monthly", "quarterly", "annual",
    "general", "misc", "other", "various", "all", "everyone", "anyone", "someone",
    "nobody", "self", "myself", "client", "customer", "vendor", "partner",
    "supplier", "employee", "candidate", "patient", "doctor", "nurse", "lawyer",
    "advisor", "consultant", "contractor", "intern", "founder", "ceo", "cto",
    "cfo", "coo", "vp", "svp", "evp", "chair", "board", "committee", "department",
    "office", "desk", "center", "centre", "hub", "portal", "app", "web", "api",
    "cli", "sdk", "repo", "git", "github", "gitlab", "bitbucket", "dependabot",
    "renovate", "snyk", "codecov", "greenkeeper", "mergify", "vercel", "netlify",
    "cloudflare", "aws", "gcp", "azure", "openai", "anthropic", "google", "apple",
    "microsoft", "meta", "amazon", "docker", "kubernetes", "react", "python",
    "node", "rust", "golang", "typescript", "javascript", "postgres", "sqlite",
    "redis", "nginx", "linux", "macos", "windows", "ubuntu", "debian", "alpine",
    "branch", "commit", "merge", "pull", "request", "issue", "ticket", "sprint",
    "release", "build", "deploy", "production", "staging", "development", "local",
    "remote", "server", "database", "schema", "table", "query", "config", "setup",
    "status", "report", "audit", "alert", "monitor", "backup", "sync", "import",
    "export", "upload", "download", "public", "private", "internal", "external",
    "personal", "work", "home", "todo", "done", "open", "closed", "pending",
    # Engineering roles, tech surfaces, and workspace section titles
    "developer", "engineer", "architect", "maintainer", "contributor", "reviewer",
    "committer", "author", "editor", "analyst", "designer", "researcher",
    "scientist", "operator", "coordinator", "specialist", "executive", "president",
    "principal", "assistant", "moderator", "curator", "speaker", "mentor",
    "frontend", "backend", "fullstack", "mobile", "desktop", "laptop", "tablet",
    "browser", "cursor", "terminal", "console", "debugger", "compiler", "runtime",
    "kernel", "driver", "plugin", "extension", "module", "package", "library",
    "framework", "toolkit", "platform", "cluster", "container", "instance",
    "worker", "scheduler", "router", "firewall", "endpoint", "webhook", "socket",
    "queue", "cache", "broker", "ledger", "vault", "keystore", "milestone",
    "roadmap", "backlog", "feature", "bugfix", "hotfix", "upgrade", "migration",
    "refactor", "benchmark", "telemetry", "metrics", "logging", "tracing",
    "dashboard", "cockpit", "atlas", "welcome", "onboarding", "handbook",
    "playbook", "runbook", "guide", "manual", "tutorial", "reference", "spec",
    "proposal", "agenda", "minutes", "retro", "standup", "handoff", "brief",
    "checklist", "journal", "diary", "calendar", "schedule", "reminder",
    "notification", "digest", "channel", "thread", "message", "email", "folder",
    "workspace", "project", "task", "goal", "plan", "idea", "topic", "resource",
    "asset", "budget", "expense", "receipt", "payment", "payroll", "salary",
    "contract", "policy", "brand", "campaign", "revenue", "profit", "equity",
})

# Common everyday nouns/adjectives/colors/nature words that should NEVER be
# seeded as standalone single-word person masks (even if they can occur as
# surnames inside a full multi-word person name).
_COMMON_NOUN_COLLISIONS: frozenset[str] = frozenset({
    "park", "white", "green", "long", "short", "young", "king", "hill", "stone",
    "wood", "black", "brown", "day", "may", "march", "april", "june", "august",
    "river", "silver", "frost", "orange", "purple", "yellow", "violet", "indigo",
    "amber", "golden", "bright", "light", "heavy", "swift", "smart", "sharp",
    "small", "large", "great", "grand", "noble", "royal", "prime", "first",
    "second", "third", "final", "alpha", "delta", "omega", "sigma", "gamma",
    "cloud", "ocean", "mountain", "valley", "island", "garden", "meadow",
    "harbor", "harbour", "castle", "tower", "street", "avenue", "square",
    "corner", "station", "market", "studio", "agency", "bureau", "clinic",
    "school", "church", "chapel", "temple", "palace", "manor", "house", "villa",
    "water", "earth", "metal", "glass", "paper", "cherry", "olive", "lemon",
    "honey", "sugar", "spice", "pearl", "crystal", "diamond", "emerald",
    "copper", "bronze", "iron", "steel", "winter", "summer", "spring", "autumn",
    "north", "south", "east", "west", "lake", "field", "brook", "forest",
    "bridge", "hall", "bell", "wolf", "bear", "bird", "fish", "gold", "storm",
    "baker", "miller", "taylor", "hunter", "fisher", "walker", "turner",
    "cooper", "porter", "carter", "mason", "grant", "price", "cross", "grace",
    "chase", "faith", "angel", "sunny", "happy", "lucky", "major", "minor",
    "sterling", "frank", "penny", "robin", "raven", "miles",
    # Everyday nouns/verbs whose singular or plural forms collide with surnames/notes
    "power", "flower", "mark", "page", "line", "shield", "frame", "bond", "burn",
    "book", "music", "travel", "money", "tax", "kitchen", "grave", "moor",
    "seller", "spark", "spear", "watt", "tool", "role", "card", "hand", "wave",
    "gate", "wall", "mill", "well", "bank", "star", "moon", "wind", "rain",
    "snow", "fire", "tree", "leaf", "seed", "rock", "sand", "rose", "lily",
    "iris", "sage", "moss", "fern", "reed", "bush", "lane", "road", "path",
    "trail", "track", "shore", "coast", "beach", "dune", "cliff", "ridge",
    "peak", "crest", "slope", "dale", "glen", "vale", "grove", "pond", "pool",
    "creek", "stream", "tide", "port", "dock", "pier", "cape", "cove", "reef",
    "room", "door", "floor", "roof", "window", "chair", "lamp", "clock", "watch",
    "phone", "screen", "chart", "graph", "slide", "sheet", "block", "layer",
    "stage", "phase", "step", "level", "grade", "score", "point", "round",
    "match", "game", "sport", "coach", "judge", "guard", "scout", "pilot",
    "chief", "mayor", "clerk", "smith", "wright", "clark", "cook", "ward",
    "dean", "duke", "earl", "baron", "knight", "bishop", "priest", "monk",
    "saint", "crown", "sword", "blade", "arrow", "lance", "helm", "badge",
    "stamp", "seal", "coin", "cash", "bill", "gift", "prize", "award", "medal",
    "flag", "sign", "label", "tag", "code", "lock", "chain", "ring", "band",
    "wire", "cord", "rope", "pipe", "nail", "bolt", "hook", "clip", "grid",
    "mesh", "edge", "loop", "stack", "heap", "deck", "tile", "pane", "panel",
    "song", "tune", "chord", "beat", "pulse", "voice", "sound", "echo", "film",
    "show", "play", "crew", "food", "meal", "snack", "bread", "cake", "wine",
    "beer", "coffee", "plate", "bowl", "cup", "shirt", "coat", "shoe", "boot",
    "bag", "wallet", "flight", "hotel", "train", "bike", "boat", "ship", "trip",
    "hood", "ware", "kern", "jack", "nick", "hale", "huff", "peck", "jean",
})

_KNOWN_NAMES_ANY: frozenset[str] = (
    UNAMBIGUOUS_GIVEN_NAMES
    | UNAMBIGUOUS_SURNAMES
    | AMBIGUOUS_GIVEN_NAMES
    | AMBIGUOUS_SURNAMES
)
_KNOWN_UNAMB_NAMES: frozenset[str] = UNAMBIGUOUS_GIVEN_NAMES | UNAMBIGUOUS_SURNAMES

# Single-word person blocklist: strict intersection-free rejection of every
# common word, tech/org/place word, ambiguous name, role/system word, etc.
_SINGLE_WORD_PERSON_BLOCKLIST: frozenset[str] = (
    _COMMON_WORDS
    | _TECH_PLACE_ORG_ANTI
    | _MONTHS_AND_DAYS
    | _NON_SPEAKER_KEYS
    | _INSTITUTION_HEADS
    | _INSTITUTION_TAILS
    | _ORG_OR_PRODUCT_TAILS
    | _HONORIFICS
    | _DOTTED_HONORIFICS
    | _GREETINGS
    | _PRE_STRONG_CUES
    | _PRE_MEDIUM_CUES
    | _PERSON_FIELD_LABELS
    | _FOLLOWING_PERSON_VERBS
    | _FOLLOWING_AUX_VERBS
    | _COORD_CONJS
    | _MODAL_OR_VERB_NAMES
    | _EPONYM_NOUNS
    | _CODE_DECL_KEYWORDS
    | _FILE_EXTS
    | _ALL_PARTICLES
    | _SEEDER_ROLE_AND_SYSTEM_WORDS
    | _COMMON_NOUN_COLLISIONS
    | AMBIGUOUS_GIVEN_NAMES
    | AMBIGUOUS_SURNAMES
)

# Words that NEVER belong inside any multi-word seeded person name.
_HARD_BLOCKED_IN_MULTIWORD_PERSON: frozenset[str] = (
    (_TECH_PLACE_ORG_ANTI - _KNOWN_UNAMB_NAMES)
    | _ORG_OR_PRODUCT_TAILS
    | _INSTITUTION_HEADS
    | _INSTITUTION_TAILS
    | _SEEDER_ROLE_AND_SYSTEM_WORDS
    | _CODE_DECL_KEYWORDS
    | _GREETINGS
    | (_NON_SPEAKER_KEYS - _KNOWN_NAMES_ANY)
)

# Plain common / grammatical words that are NOT even ambiguous names — reject if
# they appear inside a multi-word person candidate.
_PLAIN_COMMON_NON_NAMES: frozenset[str] = (
    _COMMON_WORDS
    | _FOLLOWING_PERSON_VERBS
    | _FOLLOWING_AUX_VERBS
    | _PRE_STRONG_CUES
    | _PRE_MEDIUM_CUES
    | _COORD_CONJS
    | _EPONYM_NOUNS
) - _KNOWN_NAMES_ANY

_FORBIDDEN_MULTIWORD_PHRASES: frozenset[str] = frozenset({
    "airlock mirror",
    "github actions",
    "test user",
    "unknown user",
    "anonymous user",
    "default user",
    "admin user",
    "system user",
    "guest user",
    "root user",
    "service account",
    "ci bot",
    "build bot",
    "merge bot",
    "release bot",
    "no reply",
    "do not reply",
    "pull request",
    "code review",
    "meeting notes",
    "action items",
    "daily digest",
    "project overview",
    "privacy kit",
    "privacy gateway",
    "ai privacy kit",
})

# Legal entity suffixes and org descriptors permitted ONLY inside multi-word orgs
# alongside at least one clean distinctive brand word.
_ORG_LEGAL_SUFFIXES: frozenset[str] = frozenset({
    "b.v.", "bv", "n.v.", "nv", "v.o.f.", "vof", "c.v.", "cv",
    "inc.", "inc", "ltd.", "ltd", "llc", "llp", "lp", "gmbh", "ug", "ag", "se",
    "plc", "corp.", "corp", "co.", "co", "s.a.", "s.a.s.", "sas", "sarl",
    "s.l.", "s.r.l.", "srl", "spa", "s.p.a.", "lda", "ab", "as", "oy", "aps",
    "stichting", "vereniging",
})

_ORG_DESCRIPTIVE_WORDS: frozenset[str] = (
    _ORG_LEGAL_SUFFIXES
    | frozenset({
        "systems", "analytics", "robotics", "holdings", "partners", "ventures",
        "group", "technologies", "technology", "labs", "lab", "solutions",
        "industries", "dynamics", "advisory", "logistics", "consulting",
        "enterprises", "foundation", "institute", "hospital", "clinic",
        "medical", "health", "healthcare", "bio", "pharma", "capital",
        "media", "press", "networks", "security", "software", "hardware",
        "studio", "studios", "digital", "global", "international", "europe",
        "nordic", "cloud", "data", "energy", "mobility", "finance", "bank",
        "insurance", "legal", "law", "design", "architecture", "engineering",
        "manufacturing", "retail", "commerce", "communications", "research",
        "services", "works", "ventures", "collective", "associates", "zonen",
        "en", "and", "&",
    })
)

_SINGLE_WORD_ORG_BLOCKLIST: frozenset[str] = (
    _COMMON_WORDS
    | _TECH_PLACE_ORG_ANTI
    | _MONTHS_AND_DAYS
    | _NON_SPEAKER_KEYS
    | _INSTITUTION_HEADS
    | _INSTITUTION_TAILS
    | _ORG_OR_PRODUCT_TAILS
    | _ORG_LEGAL_SUFFIXES
    | _ORG_DESCRIPTIVE_WORDS
    | _HONORIFICS
    | _GREETINGS
    | _PRE_STRONG_CUES
    | _PRE_MEDIUM_CUES
    | _PERSON_FIELD_LABELS
    | _FOLLOWING_PERSON_VERBS
    | _FOLLOWING_AUX_VERBS
    | _COORD_CONJS
    | _MODAL_OR_VERB_NAMES
    | _EPONYM_NOUNS
    | _CODE_DECL_KEYWORDS
    | _FILE_EXTS
    | _ALL_PARTICLES
    | _SEEDER_ROLE_AND_SYSTEM_WORDS
    | _COMMON_NOUN_COLLISIONS
)

# Free email providers, code forges, and reserved/synthetic domains that must
# NEVER be turned into corporate organizations.
_FREE_OR_NON_ORG_EMAIL_DOMAINS: frozenset[str] = frozenset({
    "gmail.com", "googlemail.com", "icloud.com", "me.com", "mac.com",
    "proton.me", "protonmail.com", "protonmail.ch", "pm.me",
    "outlook.com", "hotmail.com", "hotmail.nl", "hotmail.co.uk", "live.com",
    "live.nl", "msn.com", "yahoo.com", "yahoo.co.uk", "ymail.com", "aol.com",
    "gmx.de", "gmx.net", "gmx.com", "web.de", "t-online.de", "freenet.de",
    "fastmail.com", "fastmail.fm", "hey.com", "zoho.com", "yandex.com",
    "yandex.ru", "mail.com", "mail.ru", "qq.com", "163.com", "126.com",
    "tutanota.com", "tuta.io", "tuta.com", "posteo.de", "mailbox.org",
    "duck.com", "simplelogin.co", "simplelogin.com", "anonaddy.me",
    "xs4all.nl", "ziggo.nl", "kpnmail.nl", "hetnet.nl", "planet.nl",
    "home.nl", "upcmail.nl", "chello.nl", "casema.nl", "quicknet.nl",
    "orange.fr", "free.fr", "wanadoo.fr", "sfr.fr", "laposte.net",
    "libero.it", "virgilio.it", "alice.it", "telefonica.net", "movistar.es",
    "comcast.net", "verizon.net", "att.net", "sbcglobal.net", "cox.net",
    "btinternet.com", "sky.com", "virginmedia.com",
    "users.noreply.github.com", "noreply.github.com", "github.com",
    "users.noreply.gitlab.com", "noreply.gitlab.com", "gitlab.com",
    "bitbucket.org", "users.noreply.codeberg.org", "codeberg.org",
    "example.com", "example.org", "example.net",
    "localhost", "localhost.localdomain", "localhost.invalid",
})

_NON_ORG_DOMAIN_TLDS: tuple[str, ...] = (
    ".invalid",
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".arpa",
    ".home",
    ".lan",
    ".test",
)

_MAIL_SUBDOMAIN_PREFIXES: frozenset[str] = frozenset({
    "mail", "smtp", "imap", "pop", "mx", "lists", "list", "news", "newsletter",
    "notifications", "notify", "bounce", "bounces", "noreply", "no-reply",
    "ci", "cd", "bot", "bots", "dev", "eng", "corp", "www", "app", "api",
    "eu", "us", "uk", "nl", "de", "fr",
})

_MULTI_LABEL_PUBLIC_SUFFIXES: frozenset[str] = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.nz", "co.jp", "ne.jp", "or.jp", "com.br", "com.mx", "com.sg",
    "co.za", "co.in", "com.tr", "com.cn", "com.tw", "com.hk",
})

_BOT_NAME_OR_EMAIL_SUBSTRINGS: tuple[str, ...] = (
    "[bot]",
    "dependabot",
    "renovate",
    "github-actions",
    "airlock mirror",
    "pre-commit-ci",
    "semantic-release",
    "release-please",
    "mergify",
    "greenkeeper",
    "snyk-bot",
    "codecov",
    "gitlab-ci",
    "bitbucket-pipelines",
    "buildbot",
    "jenkins",
    "circleci",
    "travis-ci",
)

_BOT_EMAIL_LOCAL_PREFIXES: frozenset[str] = frozenset({
    "noreply",
    "no-reply",
    "donotreply",
    "do-not-reply",
    "bot",
    "ci",
    "cd",
    "root",
    "admin",
    "administrator",
    "support",
    "system",
    "daemon",
    "mailer-daemon",
    "postmaster",
    "webmaster",
    "hostmaster",
    "github-actions",
    "dependabot",
    "renovate",
})

_SKIP_MARKDOWN_STEMS: frozenset[str] = frozenset({
    "index",
    "_index",
    "readme",
    "overview",
    "summary",
    "template",
    "templates",
    "notes",
    "moc",
    "home",
    "inbox",
    "archive",
    "people",
    "clients",
    "organizations",
    "companies",
    "contacts",
})

# Regexes (bounded linear patterns; zero nested quantifiers)
_FORBIDDEN_CHARS_PERSON_RE = re.compile(r"[/\\={}\(\)<>\*\$#%\|~\^\+\?!&:;`\"_]")
_FORBIDDEN_CHARS_ORG_RE = re.compile(r"[/\\={}\(\)<>\*\$#%\|~\^\+\?!:;`\"_]")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_URL_OR_EMAIL_RE = re.compile(r"(?:https?://|ftp://|file://|mailto:|www\.|@)", re.IGNORECASE)
_DATE_OR_NUM_ONLY_RE = re.compile(r"^[\d\s\-_./:TWQ]+$", re.IGNORECASE)
_ISO_DATE_STEM_RE = re.compile(r"^\d{4}[-_.]?\d{2}(?:[-_.]?\d{2})?(?:[-_.]?[WQ]\d{1,2})?$", re.IGNORECASE)
_INITIAL_TOKEN_RE = re.compile(r"^(?:[A-Z]\.){1,3}$")
_BOT_WORD_RE = re.compile(r"(?:^|[\s\-_])bot(?:$|[\s\-_])", re.IGNORECASE)
_PEOPLE_HEADING_RE = re.compile(r"^#{2,3}[ \t]+people[ \t]*#*[ \t]*$", re.IGNORECASE)
_ANY_HEADING_RE = re.compile(r"^#{1,6}[ \t]+\S")
_HRULE_RE = re.compile(r"^[ \t]*(?:---+|\*\*\*+|___+)[ \t]*$")
_BULLET_LINE_RE = re.compile(r"^[ \t]*[-*+][ \t]+(.+)$")
_CHECKBOX_PREFIX_RE = re.compile(r"^\[[ xX]\][ \t]+")
_WIKILINK_RE = re.compile(r"\[\[([^\[\]\r\n]+)\]\]")
_MD_LINK_RE = re.compile(r"\[([^\[\]\r\n]{1,120})\]\([^\(\)\r\n]{1,300}\)")
_ROLE_SPLIT_RE = re.compile(r"(?:[ \t]*[—–][ \t]*|[ \t]+-[ \t]+|[ \t]*:[ \t]+|[ \t]*\()")
_SQLITE_HEADER_MAGIC = b"SQLite format 3\x00"


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class EntitySeederError(CoreGatewayError):
    """Base error for local entity seeding failures."""


class EntitySeederSecurityError(EntitySeederError):
    """Raised fail-closed on symlink, file-type, permission, size-cap, or AEAD violations."""


class EntitySeederValidationError(EntitySeederError, ValueError):
    """Raised on invalid source specs, options, or schema arguments."""


# ---------------------------------------------------------------------------
# Privacy-Safe Hashing & Data Models
# ---------------------------------------------------------------------------


def hash_source_path(path: Path | str) -> str:
    """Return an opaque SHA-256 hex digest for a local source path (never logs raw path)."""
    raw = os.fsencode(str(Path(path)))
    return hashlib.sha256(raw).hexdigest()


def _opaque_source_id(kind: str, path: Path | str) -> str:
    return f"{kind}:{hash_source_path(path)[:24]}"


def _sanitize_error_reason(exc: Exception) -> str:
    """Return a path-free, PII-free error summary for audit/refresh reporting."""
    cls_name = type(exc).__name__
    if isinstance(exc, FileNotFoundError):
        return f"{cls_name}: source_not_found"
    if isinstance(exc, PermissionError):
        return f"{cls_name}: permission_denied"
    if isinstance(exc, subprocess.TimeoutExpired):
        return f"{cls_name}: command_timeout"
    if isinstance(exc, EntitySeederSecurityError):
        return f"{cls_name}: security_policy_refused"
    if isinstance(exc, EntitySeederValidationError):
        return f"{cls_name}: validation_failed"
    if isinstance(exc, sqlite3.Error):
        return f"{cls_name}: sqlite_read_error"
    return f"{cls_name}: extraction_failed"


def _validate_positive_int(value: Any, name: str, *, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise EntitySeederValidationError(f"{name} must be a positive integer.")
    if maximum is not None and value > maximum:
        raise EntitySeederValidationError(f"{name} must be <= {maximum}.")
    return value


def _validate_positive_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or float(value) <= 0.0:
        raise EntitySeederValidationError(f"{name} must be a positive number.")
    return float(value)


@dataclass(frozen=True)
class SeedSourceSpec:
    """Declarative specification for one read-only local entity seed source."""

    kind: SeedSourceKind
    path: Path
    source_id: str = ""
    enabled: bool = True
    options: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.kind, str) or self.kind not in VALID_SOURCE_KINDS:
            raise EntitySeederValidationError(
                f"Invalid seed source kind {self.kind!r}; expected one of {', '.join(VALID_SOURCE_KINDS)}."
            )
        if not isinstance(self.path, (Path, str)) or not str(self.path).strip():
            raise EntitySeederValidationError("SeedSourceSpec.path must be a non-empty Path or str.")
        norm_path = Path(self.path)
        object.__setattr__(self, "path", norm_path)
        if not isinstance(self.enabled, bool):
            raise EntitySeederValidationError("SeedSourceSpec.enabled must be a bool.")
        if not isinstance(self.options, Mapping):
            raise EntitySeederValidationError("SeedSourceSpec.options must be a mapping.")
        object.__setattr__(self, "options", dict(self.options))
        if not isinstance(self.source_id, str):
            raise EntitySeederValidationError("SeedSourceSpec.source_id must be a string.")
        sid = self.source_id.strip() or _opaque_source_id(self.kind, norm_path)
        object.__setattr__(self, "source_id", sid)

    @property
    def path_sha256(self) -> str:
        return hash_source_path(self.path)

    def to_audit_dict(self) -> dict[str, Any]:
        """Return strictly privacy-safe source metadata (opaque hash only, zero raw paths)."""
        return {
            "source_id": self.source_id,
            "kind": self.kind,
            "source_path_sha256": self.path_sha256,
            "enabled": self.enabled,
        }


@dataclass(frozen=True)
class SeedExtractionStats:
    """Counts-only extraction telemetry (never contains raw names or raw paths)."""

    source_kind: str
    source_path_sha256: str
    candidates_seen: int = 0
    names_accepted: int = 0
    orgs_accepted: int = 0
    candidates_rejected: int = 0
    derived_parts_added: int = 0
    items_scanned: int = 0
    symlinks_skipped: int = 0
    truncated: bool = False
    elapsed_ms: float = 0.0

    def to_audit_dict(self) -> dict[str, Any]:
        return {
            "source_kind": self.source_kind,
            "source_path_sha256": self.source_path_sha256,
            "candidates_seen": self.candidates_seen,
            "names_accepted": self.names_accepted,
            "orgs_accepted": self.orgs_accepted,
            "candidates_rejected": self.candidates_rejected,
            "derived_parts_added": self.derived_parts_added,
            "items_scanned": self.items_scanned,
            "symlinks_skipped": self.symlinks_skipped,
            "truncated": self.truncated,
            "elapsed_ms": round(self.elapsed_ms, 3),
        }


@dataclass(frozen=True)
class SeedExtractionResult:
    """Immutable output of a single deterministic local entity extractor."""

    names: tuple[str, ...]
    orgs: tuple[str, ...]
    source_fingerprints: dict[str, str]
    stats: SeedExtractionStats
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "names", tuple(self.names))
        object.__setattr__(self, "orgs", tuple(self.orgs))
        object.__setattr__(self, "source_fingerprints", dict(self.source_fingerprints))
        object.__setattr__(self, "warnings", tuple(self.warnings))

    def to_audit_dict(self) -> dict[str, Any]:
        """Return metadata-only audit dictionary (zero raw names, zero raw paths)."""
        return {
            "source_kind": self.stats.source_kind,
            "source_path_sha256": self.stats.source_path_sha256,
            "name_count": len(self.names),
            "org_count": len(self.orgs),
            "fingerprint_count": len(self.source_fingerprints),
            "warning_count": len(self.warnings),
            "stats": self.stats.to_audit_dict(),
        }


@dataclass(frozen=True)
class SeedSnapshot:
    """Immutable atomic snapshot swapped into `EntitySeedManager` for lock-free reads."""

    names: tuple[str, ...] = ()
    orgs: tuple[str, ...] = ()
    source_fingerprints: dict[str, str] = field(default_factory=dict)
    updated_at: str = ""
    source_stats: dict[str, dict[str, Any]] = field(default_factory=dict)
    schema_version: str = SEED_STATE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "names", tuple(self.names))
        object.__setattr__(self, "orgs", tuple(self.orgs))
        object.__setattr__(self, "source_fingerprints", dict(self.source_fingerprints))
        object.__setattr__(
            self,
            "source_stats",
            {str(k): dict(v) for k, v in self.source_stats.items()},
        )
        if not self.updated_at:
            object.__setattr__(self, "updated_at", utc_now_iso())

    def to_audit_dict(self) -> dict[str, Any]:
        """Return metadata-only audit summary (zero raw seeded names, zero raw paths)."""
        fp_digest = hashlib.sha256(
            json.dumps(self.source_fingerprints, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:24]
        return {
            "schema_version": self.schema_version,
            "updated_at": self.updated_at,
            "name_count": len(self.names),
            "org_count": len(self.orgs),
            "source_count": len(self.source_fingerprints),
            "fingerprints_sha256": fp_digest,
            "sources": {k: dict(v) for k, v in sorted(self.source_stats.items())},
        }


@dataclass(frozen=True)
class RefreshSummary:
    """Result summary returned by `EntitySeedManager.refresh()`."""

    refreshed: bool
    skipped_unchanged: bool
    sources_scanned: int
    sources_skipped: int
    sources_failed: int
    name_count: int
    org_count: int
    snapshot: SeedSnapshot
    errors: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "errors", dict(self.errors))

    def to_audit_dict(self) -> dict[str, Any]:
        return {
            "refreshed": self.refreshed,
            "skipped_unchanged": self.skipped_unchanged,
            "sources_scanned": self.sources_scanned,
            "sources_skipped": self.sources_skipped,
            "sources_failed": self.sources_failed,
            "name_count": self.name_count,
            "org_count": self.org_count,
            "errors": dict(self.errors),
            "snapshot": self.snapshot.to_audit_dict(),
        }


# ---------------------------------------------------------------------------
# Precision Guardrails: Person & Organization Name Validators
# ---------------------------------------------------------------------------

_STRIP_LEAD_PUNCT = " \t.,;:()[]{}<>\"'“”‘’—–-•"
_STRIP_TRAIL_PUNCT_PERSON = " \t.,;:()[]{}<>\"'“”‘’—–-•"
_STRIP_TRAIL_PUNCT_ORG = " \t,;:()[]{}<>\"'“”‘’—–-•"


def _normalize_candidate(raw: str, *, preserve_trailing_dot: bool = False) -> str:
    """Normalize Unicode NFC, collapse whitespace, and strip outer punctuation safely."""
    if not isinstance(raw, str):
        return ""
    if _CONTROL_CHAR_RE.search(raw):
        # Allow tabs inside single-line values; reject NUL / CR / LF / other controls.
        if any(ch != "\t" for ch in _CONTROL_CHAR_RE.findall(raw)):
            return ""
    text = unicodedata.normalize("NFC", raw)
    text = re.sub(r"[ \t\u00a0]+", " ", text).strip()
    if not text:
        return ""
    trail_chars = _STRIP_TRAIL_PUNCT_ORG if preserve_trailing_dot else _STRIP_TRAIL_PUNCT_PERSON
    text = text.lstrip(_STRIP_LEAD_PUNCT)
    if preserve_trailing_dot:
        text = text.rstrip(trail_chars)
        # Keep trailing dot ONLY for known dotted org suffixes (e.g. `B.V.`, `Inc.`).
        if text.endswith("."):
            last_tok = text.rsplit(" ", 1)[-1].lower()
            if last_tok not in _ORG_LEGAL_SUFFIXES:
                text = text.rstrip(".")
    else:
        text = text.rstrip(trail_chars)
    text = re.sub(r"[ \t\u00a0]+", " ", text).strip()
    return text


def _has_file_extension_token(words: Sequence[str]) -> bool:
    for w in words:
        if "." not in w:
            continue
        if _INITIAL_TOKEN_RE.fullmatch(w):
            continue
        if w.lower() in _ORG_LEGAL_SUFFIXES:
            continue
        parts = w.split(".")
        if len(parts) >= 2 and parts[-1].lower() in _FILE_EXTS:
            return True
    return False


def _is_valid_person_word_morphology(word: str, *, is_multiword: bool) -> bool:
    """Verify a single token inside a person candidate is not code/identifier noise."""
    if not word:
        return False
    # Allow single-letter / double-letter initials (`M.`, `J.P.`) inside multi-word names.
    if is_multiword and _INITIAL_TOKEN_RE.fullmatch(word):
        return True
    # Allow Dutch particle `'t` / `’t` inside multi-word names.
    if is_multiword and word.lower() in ("'t", "\u2019t"):
        return True
    if "." in word:
        return False
    if any(ch.isdigit() for ch in word):
        return False
    # Only Unicode letters, internal apostrophes, and internal hyphens.
    if not (word[0].isalpha() and word[-1].isalpha()):
        return False
    for ch in word:
        if not (ch.isalpha() or ch in ("'", "\u2019", "-")):
            return False
    # Reject consecutive punctuation (`--`, `''`).
    if "--" in word or "''" in word or "\u2019\u2019" in word:
        return False
    # Reject ALL_CAPS constants (`MAX`, `ADMIN`, `API`).
    if len(word) >= 2 and word.isupper():
        return False
    # Reject CamelCase / lowerCamelCase (`myVariable`, `UserService`, `AirlockConfig`).
    if _is_camel_case(word):
        return False
    if word[0].islower() and any(ch.isupper() for ch in word[1:]) and not _is_prefixed_surname(word):
        return False
    # Reject kebab-case tech slugs (`my-service`, `privacy-kit`, `user-agent`) while
    # allowing capitalized hyphenated names (`Anne-Marie`, `Ben-David`, `Jean-Luc`).
    if "-" in word:
        parts = word.split("-")
        if len(parts) > 3 or any(len(p) < 2 for p in parts):
            return False
        if all(p.islower() for p in parts):
            return False
        for part in parts:
            plow = part.lower()
            if plow in _HARD_BLOCKED_IN_MULTIWORD_PERSON or plow in _TECH_PLACE_ORG_ANTI:
                return False
    return True


def _strip_leading_honorific(words: list[str]) -> list[str]:
    if len(words) < 2:
        return words
    first = words[0]
    first_low = first.lower().rstrip(".")
    if first_low in _HONORIFICS:
        return words[1:]
    if first_low in _DOTTED_HONORIFICS and first.endswith(".") and first[0].isupper():
        return words[1:]
    return words


def _plural_base_stems(low: str) -> tuple[str, ...]:
    """Return candidate singular base stems for regular English `-s`/`-es`/`-ies` plurals."""
    if len(low) < 4 or not low.endswith("s") or low.endswith("ss"):
        return ()
    stems: list[str] = []
    if low.endswith("ies") and len(low) >= 5:
        stems.append(low[:-3] + "y")
    if low.endswith(("ses", "xes", "zes", "ches", "shes", "oes")) and len(low) >= 5:
        stems.append(low[:-2])
    stems.append(low[:-1])
    return tuple(stems)


def _is_single_word_person_blocked(low: str) -> bool:
    """Return True if `low` or its pluralized singular stem hits any anti-lexicon."""
    if low in _SINGLE_WORD_PERSON_BLOCKLIST:
        return True
    for stem in _plural_base_stems(low):
        if stem in _SINGLE_WORD_PERSON_BLOCKLIST:
            return True
    return False


def validate_seeded_person_name(
    raw: str,
    *,
    allow_single_word: bool = True,
) -> str | None:
    """Validate and normalize a candidate person name with strict zero-FP guardrails.

    Returns the clean NFC-normalized name string if accepted, or ``None`` if rejected.
    """
    if not isinstance(raw, str):
        return None
    if _URL_OR_EMAIL_RE.search(raw):
        return None

    cleaned = _normalize_candidate(raw, preserve_trailing_dot=False)
    if not cleaned or len(cleaned) > MAX_CANDIDATE_CHARS:
        return None
    if _URL_OR_EMAIL_RE.search(cleaned) or _FORBIDDEN_CHARS_PERSON_RE.search(cleaned):
        return None
    if _DATE_OR_NUM_ONLY_RE.fullmatch(cleaned) or _ISO_DATE_STEM_RE.fullmatch(cleaned):
        return None
    if any(ch.isdigit() for ch in cleaned):
        return None

    low_full = cleaned.lower()
    if low_full in _FORBIDDEN_MULTIWORD_PHRASES:
        return None
    if any(marker in low_full for marker in _BOT_NAME_OR_EMAIL_SUBSTRINGS):
        return None
    if _BOT_WORD_RE.search(low_full):
        return None

    words = cleaned.split(" ")
    words = _strip_leading_honorific(words)
    if not words or len(words) > MAX_CANDIDATE_WORDS:
        return None
    if _has_file_extension_token(words):
        return None

    is_multi = len(words) >= 2
    for w in words:
        if not _is_valid_person_word_morphology(w, is_multiword=is_multi):
            return None

    # ---- Single-word candidate ----
    # Tight standalone gate: single-word entries become unconditional lowercase masks
    # in `MultiLangPersonScorer`, so require TitleCase, >= 5 chars, membership in the
    # unambiguous name lexicon, and zero direct/plural-stem anti-lexicon collisions.
    if not is_multi:
        if not allow_single_word:
            return None
        w = words[0]
        low = w.lower()
        if len(low) < MIN_DERIVED_PART_CHARS:
            return None
        if not w[0].isupper():
            return None
        if _is_single_word_person_blocked(low):
            return None
        if low not in _KNOWN_UNAMB_NAMES:
            return None
        return w

    # ---- Multi-word candidate (2..5 tokens) ----
    # Never end a person name on a particle or initial (`Elena van`, `Soren M.`).
    if words[-1].lower() in _ALL_PARTICLES or _INITIAL_TOKEN_RE.fullmatch(words[-1]):
        return None
    # Never start with a particle alone (`van Dijk` requires a given name or initial).
    if words[0].lower() in _ALL_PARTICLES:
        return None

    # Check compound geographical places (`San Francisco`, `New York`, `Den Haag`).
    lows = [w.lower() for w in words]
    for idx in range(len(lows) - 1):
        if (lows[idx], lows[idx + 1]) in _COMPOUND_PLACE_PAIRS:
            return None

    content_words: list[str] = []
    for w in words:
        wlow = w.lower()
        if _INITIAL_TOKEN_RE.fullmatch(w):
            continue
        if wlow in _ALL_PARTICLES and not w[0].isupper():
            continue
        # Capitalized particle in middle position (`Chiara De Luca`, `Sanne Van Dijk`)
        if wlow in _ALL_PARTICLES and w is not words[-1] and w is not words[0]:
            continue
        content_words.append(w)

    if not content_words:
        return None
    # If there are no initials, require at least 2 content words (e.g. First + Last).
    has_initial = any(_INITIAL_TOKEN_RE.fullmatch(w) for w in words)
    if not has_initial and len(content_words) < 2:
        return None

    common_or_ambig_count = 0
    pure_common_count = 0
    for cw in content_words:
        clow = cw.lower()
        if len(clow) < 2:
            return None
        plural_stems = _plural_base_stems(clow)
        if clow in _HARD_BLOCKED_IN_MULTIWORD_PERSON:
            return None
        if clow not in _KNOWN_NAMES_ANY and any(s in _SEEDER_ROLE_AND_SYSTEM_WORDS for s in plural_stems):
            return None
        if clow in _PLAIN_COMMON_NON_NAMES:
            return None
        if clow in _MONTHS_AND_DAYS and clow not in (AMBIGUOUS_GIVEN_NAMES | AMBIGUOUS_SURNAMES):
            return None
        if _has_derivational_suffix(clow) and clow not in _KNOWN_UNAMB_NAMES:
            return None
        is_pure_common = (
            clow in _COMMON_WORDS
            or clow in _COMMON_NOUN_COLLISIONS
            or clow in _MONTHS_AND_DAYS
            or any(
                s in _COMMON_WORDS or s in _COMMON_NOUN_COLLISIONS or s in _SEEDER_ROLE_AND_SYSTEM_WORDS
                for s in plural_stems
            )
        )
        if is_pure_common:
            pure_common_count += 1
        if (
            is_pure_common
            or clow in AMBIGUOUS_GIVEN_NAMES
            or clow in AMBIGUOUS_SURNAMES
        ):
            common_or_ambig_count += 1

    # Reject phrases made purely of common/ambiguous words unless structured as a
    # real GivenName + AmbiguousSurname (e.g., `Grace Park`, `Mark White`) and NOT
    # two common/adjective/month words (`Green Park`, `Long Short`, `May March`).
    if common_or_ambig_count == len(content_words):
        first_low = content_words[0].lower()
        if pure_common_count == len(content_words):
            if not (
                len(content_words) == 2
                and first_low in (UNAMBIGUOUS_GIVEN_NAMES | AMBIGUOUS_GIVEN_NAMES)
                and first_low not in _MONTHS_AND_DAYS
                and first_low not in _COMMON_WORDS
                and content_words[1].lower() in (UNAMBIGUOUS_SURNAMES | AMBIGUOUS_SURNAMES)
                and content_words[1].lower() not in _MONTHS_AND_DAYS
            ):
                return None

    return " ".join(words)


def derive_distinctive_person_parts(validated_full_name: str) -> tuple[str, ...]:
    """Derive safe standalone single-word parts (`>= 5` chars, non-particle, non-ambiguous).

    Never turns particles (`van`, `de`, `von`, ...) or common/ambiguous words
    (`Park`, `White`, `Green`, `Long`, `Short`, `Young`, `King`, `Hill`, `Stone`,
    `Wood`, `Black`, `Brown`, `Day`, `May`, `March`, `April`, `June`, `August`)
    into standalone single-word masks.
    """
    if not isinstance(validated_full_name, str) or " " not in validated_full_name:
        return ()
    words = validated_full_name.split(" ")
    if len(words) < 2:
        return ()

    derived: list[str] = []
    seen_low: set[str] = set()
    for w in words:
        if "." in w:
            continue
        low = w.lower()
        if len(low) < MIN_DERIVED_PART_CHARS:
            continue
        if low in seen_low:
            continue
        if low in _ALL_PARTICLES:
            continue
        if _is_single_word_person_blocked(low):
            continue
        if _has_derivational_suffix(low) and low not in _KNOWN_UNAMB_NAMES:
            continue
        if not _is_valid_person_word_morphology(w, is_multiword=False):
            continue
        seen_low.add(low)
        derived.append(w)
    return tuple(derived)


def _is_valid_org_word_morphology(word: str, *, is_multiword: bool) -> bool:
    if not word:
        return False
    low = word.lower()
    if is_multiword and (low in _ORG_LEGAL_SUFFIXES or word == "&"):
        return True
    if any(ch.isdigit() for ch in word):
        return False
    if "." in word:
        return False
    if not (word[0].isalpha() and word[-1].isalpha()):
        return False
    for ch in word:
        if not (ch.isalpha() or ch in ("'", "\u2019", "-")):
            return False
    if "--" in word or "''" in word or "\u2019\u2019" in word:
        return False
    # Reject ALL_CAPS constants (`MAX`, `API`, `TODO`) while exempting legal suffixes above.
    if len(word) >= 2 and word.isupper():
        return False
    # Reject CamelCase code identifiers (`UserService`, `AirlockConfig`, `myVariable`).
    if _is_camel_case(word):
        return False
    if word[0].islower() and any(ch.isupper() for ch in word[1:]) and not _is_prefixed_surname(word):
        return False
    # Reject lowercase kebab-case tech slugs (`my-service`, `privacy-kit`).
    if "-" in word:
        parts = word.split("-")
        if len(parts) > 3 or any(len(p) < 2 for p in parts):
            return False
        if all(p.islower() for p in parts):
            return False
        for part in parts:
            plow = part.lower()
            if plow in _SEEDER_ROLE_AND_SYSTEM_WORDS or plow in _TECH_PLACE_ORG_ANTI:
                return False
    return True


def validate_seeded_org_name(raw: str) -> str | None:
    """Validate and normalize a candidate organization/client name fail-closed."""
    if not isinstance(raw, str):
        return None
    if _URL_OR_EMAIL_RE.search(raw):
        return None

    cleaned = _normalize_candidate(raw, preserve_trailing_dot=True)
    if not cleaned or len(cleaned) > MAX_CANDIDATE_CHARS:
        return None
    if _URL_OR_EMAIL_RE.search(cleaned) or _FORBIDDEN_CHARS_ORG_RE.search(cleaned):
        return None
    if _DATE_OR_NUM_ONLY_RE.fullmatch(cleaned) or _ISO_DATE_STEM_RE.fullmatch(cleaned):
        return None

    low_full = cleaned.lower()
    if low_full in _FORBIDDEN_MULTIWORD_PHRASES:
        return None
    if low_full in _FREE_OR_NON_ORG_EMAIL_DOMAINS:
        return None
    if any(marker in low_full for marker in _BOT_NAME_OR_EMAIL_SUBSTRINGS):
        return None
    if _BOT_WORD_RE.search(low_full):
        return None

    words = cleaned.split(" ")
    if not words or len(words) > MAX_CANDIDATE_WORDS:
        return None
    if _has_file_extension_token(words):
        return None

    is_multi = len(words) >= 2
    for w in words:
        if not _is_valid_org_word_morphology(w, is_multiword=is_multi):
            return None

    # ---- Single-word organization ----
    if not is_multi:
        w = words[0]
        low = w.lower()
        if len(low) < MIN_SINGLE_WORD_CHARS:
            return None
        if not w[0].isupper():
            return None
        if low in _SINGLE_WORD_ORG_BLOCKLIST:
            return None
        if _has_derivational_suffix(low):
            return None
        return w

    # ---- Multi-word organization ----
    if words[0] == "&" or words[-1] == "&":
        return None
    lows = [w.lower() for w in words]
    for idx in range(len(lows) - 1):
        if (lows[idx], lows[idx + 1]) in _COMPOUND_PLACE_PAIRS:
            return None

    # Require at least one clean distinctive brand word (not purely generic/role/tech/suffix).
    distinctive_count = 0
    for w in words:
        low = w.lower()
        if w == "&" or low in _ORG_LEGAL_SUFFIXES or low in _ALL_PARTICLES:
            continue
        if low in _CODE_DECL_KEYWORDS or low in _SEEDER_ROLE_AND_SYSTEM_WORDS:
            return None
        if low in _TECH_PLACE_ORG_ANTI and low not in _ORG_DESCRIPTIVE_WORDS:
            return None
        if low in _ORG_DESCRIPTIVE_WORDS:
            continue
        if low in _COMMON_WORDS or low in _MONTHS_AND_DAYS:
            continue
        if len(low) >= 3:
            distinctive_count += 1

    if distinctive_count == 0:
        return None

    return " ".join(words)


# ---------------------------------------------------------------------------
# Deduplication, Merging & Deterministic Capping
# ---------------------------------------------------------------------------


def _canonical_entity_key(text: str) -> str:
    return re.sub(r"[ \t\u00a0]+", " ", unicodedata.normalize("NFC", text).strip()).casefold()


def _prefer_cased_form(existing: str, candidate: str) -> str:
    """Prefer mixed/TitleCase representation over all-lowercase when deduplicating."""
    existing_has_upper = any(ch.isupper() for ch in existing)
    cand_has_upper = any(ch.isupper() for ch in candidate)
    if cand_has_upper and not existing_has_upper:
        return candidate
    if existing_has_upper and not cand_has_upper:
        return existing
    return existing if existing <= candidate else candidate


def _dedup_and_cap(
    entries: Iterable[str],
    *,
    max_entries: int = DEFAULT_MAX_TOTAL_ENTRIES,
) -> tuple[tuple[str, ...], bool]:
    cap = _validate_positive_int(max_entries, "max_entries")
    canonical: dict[str, str] = {}
    for raw in entries:
        if not isinstance(raw, str):
            continue
        cleaned = re.sub(r"[ \t\u00a0]+", " ", unicodedata.normalize("NFC", raw).strip())
        if not cleaned:
            continue
        key = cleaned.casefold()
        prev = canonical.get(key)
        canonical[key] = cleaned if prev is None else _prefer_cased_form(prev, cleaned)
    ordered = sorted(canonical.values(), key=lambda x: (x.casefold(), x))
    truncated = len(ordered) > cap
    return (tuple(ordered[:cap]), truncated)


def _dedup_names_and_orgs_budgeted(
    names: Iterable[str],
    orgs: Iterable[str],
    *,
    max_total_entries: int,
) -> tuple[tuple[str, ...], tuple[str, ...], bool]:
    """Deduplicate names and orgs under one shared total-entry budget."""
    cap = _validate_positive_int(max_total_entries, "max_total_entries")
    dedup_names, trunc_n = _dedup_and_cap(names, max_entries=cap)
    remaining_for_orgs = max(0, cap - len(dedup_names))
    if remaining_for_orgs == 0:
        has_org = any(isinstance(o, str) and o.strip() for o in orgs)
        dedup_orgs: tuple[str, ...] = ()
        trunc_o = has_org
    else:
        dedup_orgs, trunc_o = _dedup_and_cap(orgs, max_entries=remaining_for_orgs)
    return (dedup_names, dedup_orgs, trunc_n or trunc_o)


def merge_known_entities(
    seeded_names: Iterable[str],
    external_names: Iterable[str],
    *,
    max_entries: int = DEFAULT_MAX_TOTAL_ENTRIES,
) -> tuple[str, ...]:
    """Deduplicate (case-insensitively) and merge seeded names with external learned names.

    Preserves unique entries from both sets (e.g., deterministic seeded entities
    coexisting cleanly with runtime ``gliner_learner`` names) without overriding
    either source, returning a deterministically sorted tuple capped at
    ``max_entries``.
    """
    cap = _validate_positive_int(max_entries, "max_entries")
    canonical: dict[str, str] = {}
    for bucket in (seeded_names, external_names):
        for raw in bucket:
            if not isinstance(raw, str):
                continue
            cleaned = re.sub(r"[ \t\u00a0]+", " ", unicodedata.normalize("NFC", raw).strip())
            if not cleaned:
                continue
            key = cleaned.casefold()
            prev = canonical.get(key)
            canonical[key] = cleaned if prev is None else _prefer_cased_form(prev, cleaned)
    ordered = sorted(canonical.values(), key=lambda x: (x.casefold(), x))
    return tuple(ordered[:cap])


# ---------------------------------------------------------------------------
# Safe Descriptor-Anchored Filesystem Helpers (Zero Pathname `os.chmod`)
# ---------------------------------------------------------------------------


def _open_dir_nofollow(path: Path, *, label: str) -> int:
    """Open an existing directory safely via `O_DIRECTORY | O_NOFOLLOW`, refusing symlinks."""
    reject_symlinks(path, error_cls=EntitySeederSecurityError, label=label)
    abs_path = path if path.is_absolute() else (Path.cwd() / path)
    if not abs_path.parts:
        raise EntitySeederSecurityError(f"Invalid directory for {label}.")
    parent_fd, leaf_name = open_parent_dir_nofollow(
        abs_path,
        create_missing=False,
        error_cls=EntitySeederSecurityError,
        label=label,
    )
    try:
        dir_flags = os.O_RDONLY
        if hasattr(os, "O_DIRECTORY"):
            dir_flags |= os.O_DIRECTORY
        if hasattr(os, "O_NOFOLLOW"):
            dir_flags |= os.O_NOFOLLOW
        try:
            fd = os.open(leaf_name, dir_flags, dir_fd=parent_fd)
        except FileNotFoundError:
            raise
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise EntitySeederSecurityError(
                    f"Refusing symlink or non-directory for {label}."
                ) from exc
            raise EntitySeederSecurityError(f"Unable to open {label}: {exc}") from exc
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            os.close(fd)
            raise EntitySeederSecurityError(f"{label} is not a directory.")
        return fd
    finally:
        os.close(parent_fd)


def _read_fd_bounded(
    fd: int,
    *,
    max_bytes: int,
    label: str,
    fail_on_exceed: bool = True,
) -> tuple[bytes, bool]:
    """Read an already-opened regular file descriptor up to `max_bytes`."""
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise EntitySeederSecurityError(f"{label} is not a regular file.")
    if fail_on_exceed and st.st_size > max_bytes:
        raise EntitySeederSecurityError(f"{label} exceeds max_bytes ({max_bytes}).")
    chunks: list[bytes] = []
    total = 0
    truncated = False
    while True:
        remaining = max_bytes - total
        if remaining <= 0:
            if fail_on_exceed:
                probe = os.read(fd, 1)
                if probe:
                    raise EntitySeederSecurityError(f"{label} exceeded max_bytes ({max_bytes}) during read.")
            else:
                probe = os.read(fd, 1)
                if probe:
                    truncated = True
            break
        to_read = min(65_536, remaining + (1 if fail_on_exceed else 0))
        buf = os.read(fd, to_read)
        if not buf:
            break
        total += len(buf)
        if total > max_bytes:
            if fail_on_exceed:
                raise EntitySeederSecurityError(f"{label} exceeded max_bytes ({max_bytes}) during read.")
            chunks.append(buf[: max_bytes - (total - len(buf))])
            truncated = True
            break
        chunks.append(buf)
    return (b"".join(chunks), truncated)


def _read_regular_file_nofollow(
    path: Path,
    *,
    max_bytes: int,
    label: str,
    require_owner_only_mode: bool = False,
) -> tuple[bytes, os.stat_result]:
    """Read a regular file safely via `open_parent_dir_nofollow` + `O_NOFOLLOW | O_NONBLOCK`."""
    parent_fd, leaf_name = open_parent_dir_nofollow(
        path,
        create_missing=False,
        error_cls=EntitySeederSecurityError,
        label=label,
    )
    try:
        if require_owner_only_mode:
            parent_st = os.fstat(parent_fd)
            if not stat.S_ISDIR(parent_st.st_mode):
                raise EntitySeederSecurityError(f"Parent of {label} is not a directory.")
            if (stat.S_IMODE(parent_st.st_mode) & 0o077) != 0:
                raise EntitySeederSecurityError(
                    f"Refusing {label} inside parent directory with loose permissions "
                    "(group/other bits set); expected 0700."
                )
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK
        try:
            fd = os.open(leaf_name, flags, dir_fd=parent_fd)
        except FileNotFoundError:
            raise
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise EntitySeederSecurityError(f"Refusing symlink for {label}.") from exc
            raise EntitySeederSecurityError(f"Unable to open {label}: {exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise EntitySeederSecurityError(f"Refusing non-regular file for {label}.")
            if require_owner_only_mode and (stat.S_IMODE(st.st_mode) & 0o077 != 0):
                raise EntitySeederSecurityError(
                    f"Refusing {label} with loose permissions (group/other bits set); expected 0600."
                )
            data, _ = _read_fd_bounded(fd, max_bytes=max_bytes, label=label, fail_on_exceed=True)
            return (data, st)
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)


def _lstat_regular_file_nofollow(path: Path, *, label: str) -> os.stat_result:
    """`lstat` a regular file safely anchored on `open_parent_dir_nofollow` (refuses symlinks)."""
    parent_fd, leaf_name = open_parent_dir_nofollow(
        path,
        create_missing=False,
        error_cls=EntitySeederSecurityError,
        label=label,
    )
    try:
        st = os.lstat(leaf_name, dir_fd=parent_fd)
        if stat.S_ISLNK(st.st_mode):
            raise EntitySeederSecurityError(f"Refusing symlink for {label}.")
        if not stat.S_ISREG(st.st_mode):
            raise EntitySeederSecurityError(f"Refusing non-regular file for {label}.")
        return st
    finally:
        os.close(parent_fd)


def _lstat_file_exists_nofollow(path: Path, *, label: str) -> bool:
    """Return True if regular file exists; fail closed if symlink or non-regular."""
    try:
        parent_fd, leaf_name = open_parent_dir_nofollow(
            path,
            create_missing=False,
            error_cls=EntitySeederSecurityError,
            label=label,
        )
    except FileNotFoundError:
        return False
    try:
        try:
            st = os.lstat(leaf_name, dir_fd=parent_fd)
        except FileNotFoundError:
            return False
        if stat.S_ISLNK(st.st_mode):
            raise EntitySeederSecurityError(f"Refusing symlink for {label}.")
        if not stat.S_ISREG(st.st_mode):
            raise EntitySeederSecurityError(f"Refusing non-regular file for {label}.")
        return True
    finally:
        os.close(parent_fd)


def _atomic_write_nofollow(
    target: Path,
    data: bytes,
    *,
    file_mode: int = 0o600,
    dir_mode: int = 0o700,
    label: str = "seed state",
) -> None:
    """Atomically write `data` to `target` using `O_CREAT | O_EXCL | O_NOFOLLOW` + `os.fchmod` + `os.replace`."""
    parent_fd, leaf_name = open_parent_dir_nofollow(
        target,
        create_missing=True,
        error_cls=EntitySeederSecurityError,
        label=label,
    )
    try:
        os.fchmod(parent_fd, dir_mode)

        try:
            dst_st = os.lstat(leaf_name, dir_fd=parent_fd)
        except FileNotFoundError:
            dst_st = None
        if dst_st is not None:
            if stat.S_ISLNK(dst_st.st_mode):
                raise EntitySeederSecurityError(f"Refusing symlink target for {label}.")
            if not stat.S_ISREG(dst_st.st_mode):
                raise EntitySeederSecurityError(f"Refusing non-regular target for {label}.")

        tmp_name = f".tmp.{os.getpid()}.{secrets.token_hex(6)}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(tmp_name, flags, 0o600, dir_fd=parent_fd)
        try:
            os.fchmod(fd, file_mode)
            view = memoryview(data)
            written = 0
            while written < len(data):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise EntitySeederError(f"Short write while saving {label}.")
                written += n
            os.fsync(fd)
        except Exception:
            os.close(fd)
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
            raise
        else:
            os.close(fd)

        try:
            dst_st2 = os.lstat(leaf_name, dir_fd=parent_fd)
        except FileNotFoundError:
            dst_st2 = None
        if dst_st2 is not None and (stat.S_ISLNK(dst_st2.st_mode) or not stat.S_ISREG(dst_st2.st_mode)):
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
            raise EntitySeederSecurityError(f"Refusing symlink or non-regular target for {label}.")

        try:
            if os.replace in os.supports_dir_fd:
                os.replace(tmp_name, leaf_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            elif os.rename in os.supports_dir_fd and os.name == "posix":
                os.rename(tmp_name, leaf_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            else:
                reject_symlinks(target, error_cls=EntitySeederSecurityError, label=label)
                os.replace(target.parent / tmp_name, target)
        except Exception:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
            raise
    finally:
        os.close(parent_fd)


# ---------------------------------------------------------------------------
# Candidate Collector Helper
# ---------------------------------------------------------------------------


class _EntityCollector:
    """Accumulates validated person names, derived parts, and org names with stats."""

    def __init__(
        self,
        *,
        derive_name_parts: bool = True,
        allow_single_word_person: bool = True,
    ) -> None:
        self.derive_name_parts = bool(derive_name_parts)
        self.allow_single_word_person = bool(allow_single_word_person)
        self.names: list[str] = []
        self.orgs: list[str] = []
        self.candidates_seen: int = 0
        self.candidates_rejected: int = 0
        self.derived_parts_added: int = 0

    def add_person(self, raw: str, *, allow_single_word: bool | None = None) -> bool:
        if not isinstance(raw, str) or not raw.strip():
            return False
        self.candidates_seen += 1
        allow_single = self.allow_single_word_person if allow_single_word is None else allow_single_word
        valid = validate_seeded_person_name(raw, allow_single_word=allow_single)
        if valid is None:
            self.candidates_rejected += 1
            return False
        self.names.append(valid)
        if self.derive_name_parts and " " in valid:
            parts = derive_distinctive_person_parts(valid)
            for part in parts:
                self.names.append(part)
                self.derived_parts_added += 1
        return True

    def add_org(self, raw: str) -> bool:
        if not isinstance(raw, str) or not raw.strip():
            return False
        self.candidates_seen += 1
        valid = validate_seeded_org_name(raw)
        if valid is None:
            self.candidates_rejected += 1
            return False
        self.orgs.append(valid)
        return True

    def finalize(self, *, max_total_entries: int) -> tuple[tuple[str, ...], tuple[str, ...], bool]:
        return _dedup_names_and_orgs_budgeted(
            self.names,
            self.orgs,
            max_total_entries=max_total_entries,
        )


# ---------------------------------------------------------------------------
# Extractor 1: Git Repository Contributor Seeder
# ---------------------------------------------------------------------------

_SAFE_GIT_FLAGS: tuple[str, ...] = (
    "--no-pager",
    "-c", "log.showSignature=false",
    "-c", "core.fsmonitor=false",
    "-c", "core.pager=cat",
    "-c", "gpg.program=false",
    "-c", "gpg.openpgp.program=false",
    "-c", "gpg.ssh.program=false",
    "-c", "gpg.x509.program=false",
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.sshCommand=false",
    "-c", "protocol.allow=never",
    "-c", "credential.helper=",
)


def _build_scrubbed_git_env(repo: Path) -> dict[str, str]:
    path_val = os.environ.get("PATH") or "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"
    ceilings: list[str] = [str(repo.parent)]
    resolved_parent = str(repo.parent.resolve())
    if resolved_parent not in ceilings:
        ceilings.append(resolved_parent)
    return {
        "PATH": path_val,
        "HOME": "/nonexistent",
        "XDG_CONFIG_HOME": "/dev/null",
        "LC_ALL": "C.UTF-8",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_SSH_COMMAND": "false",
        "GIT_CEILING_DIRECTORIES": os.pathsep.join(ceilings),
    }


def _resolve_git_indirection_target(
    base_dir: Path,
    raw_target: str,
    *,
    label: str,
) -> Path:
    """Resolve a `.git` `gitdir:` or `commondir` target cleanly while refusing any symlink component."""
    if not raw_target or _CONTROL_CHAR_RE.search(raw_target):
        raise EntitySeederSecurityError(f"Refusing invalid {label} target.")
    target_path = Path(raw_target)
    if target_path.is_absolute():
        cur = Path(target_path.anchor)
        parts = target_path.parts[1:]
    else:
        cur = base_dir
        parts = target_path.parts

    for part in parts:
        if part in ("", "."):
            continue
        if part == "..":
            cur = cur.parent
            continue
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            continue
        except OSError:
            raise EntitySeederSecurityError(f"Unable to inspect {label} target component.") from None
        if stat.S_ISLNK(st.st_mode) and not is_macos_system_root_symlink(cur):
            raise EntitySeederSecurityError(f"Refusing symlink component in {label} target.")

    reject_symlinks(cur, error_cls=EntitySeederSecurityError, label=label)
    return cur


def _validate_git_dir_fd(
    git_fd: int,
    git_dir_path: Path,
    *,
    is_bare: bool = False,
    depth: int = 0,
) -> None:
    """Validate git metadata directory entries anchored on `git_fd`, refusing symlinks."""
    try:
        head_st = os.lstat("HEAD", dir_fd=git_fd)
    except FileNotFoundError:
        raise EntitySeederSecurityError(
            "Refusing git repo_path without a local .git or bare repository layout."
        ) from None
    except OSError:
        raise EntitySeederSecurityError("Unable to inspect git HEAD entry.") from None
    if stat.S_ISLNK(head_st.st_mode):
        raise EntitySeederSecurityError("Refusing symlink .git/HEAD entry.")
    if not stat.S_ISREG(head_st.st_mode):
        raise EntitySeederSecurityError("Refusing non-regular .git/HEAD entry.")

    try:
        cfg_st = os.lstat("config", dir_fd=git_fd)
    except FileNotFoundError:
        cfg_st = None
    except OSError:
        raise EntitySeederSecurityError("Unable to inspect git config entry.") from None
    if cfg_st is not None:
        if stat.S_ISLNK(cfg_st.st_mode):
            raise EntitySeederSecurityError("Refusing symlink .git/config entry.")
        if not stat.S_ISREG(cfg_st.st_mode):
            raise EntitySeederSecurityError("Refusing non-regular .git/config entry.")
    elif is_bare:
        raise EntitySeederSecurityError(
            "Refusing git repo_path without a valid bare repository config."
        )

    if is_bare:
        for req_dir in ("objects", "refs"):
            try:
                sub_st = os.lstat(req_dir, dir_fd=git_fd)
            except FileNotFoundError:
                raise EntitySeederSecurityError(
                    "Refusing git repo_path without a local .git or bare repository layout."
                ) from None
            except OSError:
                raise EntitySeederSecurityError("Unable to inspect bare git directory entry.") from None
            if stat.S_ISLNK(sub_st.st_mode) or not stat.S_ISDIR(sub_st.st_mode):
                raise EntitySeederSecurityError(
                    f"Refusing symlink or non-directory {req_dir} in bare git repo_path."
                )
    else:
        for opt_entry in ("objects", "refs", "packed-refs"):
            try:
                opt_st = os.lstat(opt_entry, dir_fd=git_fd)
            except FileNotFoundError:
                continue
            except OSError:
                raise EntitySeederSecurityError(f"Unable to inspect .git/{opt_entry} entry.") from None
            if stat.S_ISLNK(opt_st.st_mode):
                raise EntitySeederSecurityError(f"Refusing symlink .git/{opt_entry} entry.")

    # Validate optional worktree `commondir` indirection (refuse symlinked `commondir` or target).
    try:
        cd_st = os.lstat("commondir", dir_fd=git_fd)
    except FileNotFoundError:
        cd_st = None
    except OSError:
        raise EntitySeederSecurityError("Unable to inspect git commondir entry.") from None
    if cd_st is not None:
        if stat.S_ISLNK(cd_st.st_mode):
            raise EntitySeederSecurityError("Refusing symlink git commondir entry.")
        if not stat.S_ISREG(cd_st.st_mode):
            raise EntitySeederSecurityError("Refusing non-regular git commondir entry.")
        if depth >= 2:
            raise EntitySeederSecurityError("Refusing nested git commondir indirection.")
        rflags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            rflags |= os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            rflags |= os.O_NONBLOCK
        try:
            cd_fd = os.open("commondir", rflags, dir_fd=git_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise EntitySeederSecurityError("Refusing symlink git commondir entry.") from None
            raise EntitySeederSecurityError("Unable to open git commondir entry.") from None
        try:
            raw_cd, _ = _read_fd_bounded(cd_fd, max_bytes=4096, label="git commondir", fail_on_exceed=True)
        finally:
            os.close(cd_fd)
        cd_text = raw_cd.decode("utf-8", errors="strict").strip()
        common_path = _resolve_git_indirection_target(git_dir_path, cd_text, label="git commondir")
        common_fd = _open_dir_nofollow(common_path, label="git commondir target")
        try:
            _validate_git_dir_fd(common_fd, common_path, is_bare=False, depth=depth + 1)
        finally:
            os.close(common_fd)


def _validate_git_repo_dir(repo_path: Path | str) -> Path:
    if not isinstance(repo_path, (Path, str)) or not str(repo_path).strip():
        raise EntitySeederValidationError("repo_path must be a non-empty Path or str.")
    repo = Path(repo_path)
    abs_repo = repo if repo.is_absolute() else (Path.cwd() / repo)
    fd = _open_dir_nofollow(abs_repo, label="git repo_path")
    dir_flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        dir_flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        dir_flags |= os.O_NOFOLLOW
    file_flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        file_flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        file_flags |= os.O_NONBLOCK
    try:
        try:
            git_st = os.lstat(".git", dir_fd=fd)
        except FileNotFoundError:
            git_st = None
        if git_st is None:
            # Require a validated bare repo directly in `repo_path`; never walk up to parents.
            _validate_git_dir_fd(fd, abs_repo, is_bare=True)
        elif stat.S_ISLNK(git_st.st_mode):
            raise EntitySeederSecurityError("Refusing symlink .git entry inside git repo_path.")
        elif stat.S_ISDIR(git_st.st_mode):
            try:
                git_fd = os.open(".git", dir_flags, dir_fd=fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise EntitySeederSecurityError(
                        "Refusing symlink or non-directory .git inside git repo_path."
                    ) from None
                raise EntitySeederSecurityError("Unable to open .git directory.") from None
            try:
                _validate_git_dir_fd(git_fd, abs_repo / ".git", is_bare=False)
            finally:
                os.close(git_fd)
        elif stat.S_ISREG(git_st.st_mode):
            try:
                git_file_fd = os.open(".git", file_flags, dir_fd=fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise EntitySeederSecurityError("Refusing symlink .git entry inside git repo_path.") from None
                raise EntitySeederSecurityError("Unable to open .git file.") from None
            try:
                raw_gitfile, _ = _read_fd_bounded(
                    git_file_fd,
                    max_bytes=4096,
                    label=".git file",
                    fail_on_exceed=True,
                )
            finally:
                os.close(git_file_fd)
            try:
                first_line = raw_gitfile.decode("utf-8", errors="strict").splitlines()[0].strip()
            except (UnicodeDecodeError, IndexError):
                raise EntitySeederSecurityError("Refusing invalid .git gitdir file.") from None
            if not first_line.startswith("gitdir:"):
                raise EntitySeederSecurityError("Refusing invalid .git file without gitdir pointer.")
            raw_gitdir = first_line[len("gitdir:") :].strip()
            gitdir_path = _resolve_git_indirection_target(abs_repo, raw_gitdir, label=".git gitdir")
            gitdir_fd = _open_dir_nofollow(gitdir_path, label=".git gitdir target")
            try:
                _validate_git_dir_fd(gitdir_fd, gitdir_path, is_bare=False)
            finally:
                os.close(gitdir_fd)
        else:
            raise EntitySeederSecurityError("Refusing non-directory/non-regular .git entry inside git repo_path.")
    finally:
        os.close(fd)
    return abs_repo


def _run_git_bounded(
    repo: Path,
    args: Sequence[str],
    *,
    timeout_s: float,
    max_stdout_bytes: int,
) -> tuple[int, bytes, bytes, bool]:
    """Run git with `shell=False`, scrubbed env, hardened `-c` overrides, bounded timeout & stdout."""
    cmd = ["git", *_SAFE_GIT_FLAGS, "-C", str(repo), *args]
    env = _build_scrubbed_git_env(repo)
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            env=env,
        )
    except OSError as exc:
        raise EntitySeederError(f"Failed to invoke git: {type(exc).__name__}") from None

    assert proc.stdout is not None and proc.stderr is not None
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    total_out = 0
    total_err = 0
    truncated = False
    timed_out = False
    stop_reading = False
    deadline = time.monotonic() + timeout_s

    sel = selectors.DefaultSelector()
    try:
        sel.register(proc.stdout, selectors.EVENT_READ, data="out")
        sel.register(proc.stderr, selectors.EVENT_READ, data="err")

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                try:
                    proc.kill()
                except OSError:
                    pass
                break
            events = sel.select(timeout=min(remaining, 0.25))
            if not events:
                if proc.poll() is not None:
                    # Process exited; drain any final buffered bytes cleanly.
                    for key in list(sel.get_map().values()):
                        try:
                            chunk = os.read(key.fd, 65_536)
                        except OSError:
                            chunk = b""
                        if not chunk:
                            sel.unregister(key.fileobj)
                        elif key.data == "out":
                            if total_out + len(chunk) > max_stdout_bytes:
                                keep = max(0, max_stdout_bytes - total_out)
                                if keep > 0:
                                    stdout_chunks.append(chunk[:keep])
                                truncated = True
                                sel.unregister(key.fileobj)
                            else:
                                stdout_chunks.append(chunk)
                                total_out += len(chunk)
                        elif total_err < 32_768:
                            stderr_chunks.append(chunk[: 32_768 - total_err])
                            total_err += len(chunk)
                continue

            stop_reading = False
            for key, _ in events:
                try:
                    chunk = os.read(key.fd, 65_536)
                except OSError:
                    chunk = b""
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                if key.data == "out":
                    if total_out + len(chunk) > max_stdout_bytes:
                        keep = max(0, max_stdout_bytes - total_out)
                        if keep > 0:
                            stdout_chunks.append(chunk[:keep])
                        truncated = True
                        try:
                            proc.terminate()
                        except OSError:
                            pass
                        stop_reading = True
                        break
                    stdout_chunks.append(chunk)
                    total_out += len(chunk)
                else:
                    if total_err < 32_768:
                        stderr_chunks.append(chunk[: 32_768 - total_err])
                    total_err += len(chunk)
            if stop_reading:
                break

        if stop_reading or truncated:
            for key in list(sel.get_map().values()):
                try:
                    sel.unregister(key.fileobj)
                except (KeyError, ValueError):
                    pass
            try:
                proc.stdout.close()
            except OSError:
                pass
            try:
                proc.stderr.close()
            except OSError:
                pass

        if not timed_out:
            rem = max(0.05, deadline - time.monotonic())
            try:
                proc.wait(timeout=rem)
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    proc.kill()
                except OSError:
                    pass
                proc.wait(timeout=2.0)
        else:
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
    finally:
        sel.close()
        try:
            proc.stdout.close()
        except OSError:
            pass
        try:
            proc.stderr.close()
        except OSError:
            pass

    if timed_out:
        raise EntitySeederError("Git command timed out.")

    return (
        proc.returncode if proc.returncode is not None else -1,
        b"".join(stdout_chunks),
        b"".join(stderr_chunks),
        truncated,
    )


def fingerprint_git_repo(
    repo_path: Path | str,
    *,
    timeout_s: float = DEFAULT_GIT_TIMEOUT_S,
) -> str:
    """Cheap git HEAD fingerprint via `git -C <repo> rev-parse HEAD` (scrubbed env)."""
    t_s = _validate_positive_float(timeout_s, "timeout_s")
    repo = _validate_git_repo_dir(repo_path)
    rc, out, err, _ = _run_git_bounded(
        repo,
        ["rev-parse", "HEAD"],
        timeout_s=t_s,
        max_stdout_bytes=1_024,
    )
    if rc == 0:
        head_sha = out.decode("ascii", errors="ignore").strip()
        if head_sha:
            return f"git:{head_sha}"
    err_low = err.decode("utf-8", errors="ignore").lower()
    if "unknown revision" in err_low or "ambiguous argument 'head'" in err_low:
        return "git:empty"
    raise EntitySeederError("Path is not a valid git repository or HEAD could not be resolved.")


def _is_bot_or_synthetic_git_identity(name: str, email: str) -> bool:
    low_name = unicodedata.normalize("NFC", name or "").strip().lower()
    low_email = unicodedata.normalize("NFC", email or "").strip().lower()

    if any(marker in low_name for marker in _BOT_NAME_OR_EMAIL_SUBSTRINGS):
        return True
    if any(marker in low_email for marker in _BOT_NAME_OR_EMAIL_SUBSTRINGS):
        return True
    if _BOT_WORD_RE.search(low_name):
        return True
    if low_name in _BOT_EMAIL_LOCAL_PREFIXES or low_name in _FORBIDDEN_MULTIWORD_PHRASES:
        return True

    if "@" in low_email:
        local_part, domain = low_email.rsplit("@", 1)
        domain = domain.strip()
        local_part = local_part.strip()
        if local_part in _BOT_EMAIL_LOCAL_PREFIXES:
            return True
        if any(
            local_part.startswith(pref + "+") or local_part.endswith("+" + pref)
            for pref in ("noreply", "no-reply", "bot", "dependabot", "renovate")
        ):
            return True
        if "noreply" in local_part or "no-reply" in local_part or "donotreply" in local_part:
            return True
        if domain in {
            "users.noreply.github.com",
            "noreply.github.com",
            "users.noreply.gitlab.com",
            "noreply.gitlab.com",
            "users.noreply.codeberg.org",
            "localhost",
            "localhost.localdomain",
            "localhost.invalid",
        }:
            return True
        if domain.endswith((".noreply.github.com", ".noreply.gitlab.com", ".localhost", ".invalid")):
            return True
    return False


def _extract_org_from_corporate_email(email: str) -> str | None:
    """Conservatively derive a corporate org name from a non-free email domain."""
    if not isinstance(email, str) or "@" not in email:
        return None
    _, domain = email.strip().lower().rsplit("@", 1)
    domain = domain.strip(".")
    if not domain or "." not in domain:
        return None
    if domain in _FREE_OR_NON_ORG_EMAIL_DOMAINS:
        return None
    if any(domain.endswith("." + free) for free in _FREE_OR_NON_ORG_EMAIL_DOMAINS):
        return None
    if domain.endswith(_NON_ORG_DOMAIN_TLDS):
        return None

    labels = [lbl for lbl in domain.split(".") if lbl]
    if len(labels) < 2:
        return None
    # Strip multi-label public suffix (e.g., `co.uk`) or single TLD.
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_LABEL_PUBLIC_SUFFIXES:
        host_labels = labels[:-2]
    else:
        host_labels = labels[:-1]
    while len(host_labels) > 1 and host_labels[0] in _MAIL_SUBDOMAIN_PREFIXES:
        host_labels = host_labels[1:]
    if not host_labels:
        return None
    brand_label = host_labels[-1]
    if len(brand_label) < MIN_SINGLE_WORD_CHARS or any(ch.isdigit() for ch in brand_label):
        return None
    if brand_label in _MAIL_SUBDOMAIN_PREFIXES:
        return None
    # Convert hyphenated corporate domain slug into clean TitleCase candidate.
    parts = [p for p in brand_label.split("-") if p]
    if not parts or len(parts) > 3:
        return None
    candidate = " ".join(p.capitalize() for p in parts)
    return validate_seeded_org_name(candidate)


def seed_from_git_repo(
    repo_path: Path | str,
    *,
    max_commits: int = DEFAULT_GIT_MAX_COMMITS,
    timeout_s: float = DEFAULT_GIT_TIMEOUT_S,
    max_stdout_bytes: int = DEFAULT_GIT_MAX_STDOUT_BYTES,
    max_total_entries: int = DEFAULT_MAX_TOTAL_ENTRIES,
    derive_name_parts: bool = True,
    extract_orgs_from_email: bool = True,
) -> SeedExtractionResult:
    """Extract clean person (and conservative corporate org) names from a local git repo."""
    t0 = time.monotonic()
    mc = _validate_positive_int(max_commits, "max_commits", maximum=100_000)
    t_s = _validate_positive_float(timeout_s, "timeout_s")
    max_out = _validate_positive_int(max_stdout_bytes, "max_stdout_bytes", maximum=64 * 1024 * 1024)
    repo = _validate_git_repo_dir(repo_path)

    path_hash = hash_source_path(repo)
    sid = _opaque_source_id("git", repo)
    fp = fingerprint_git_repo(repo, timeout_s=t_s)

    if fp == "git:empty":
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        stats = SeedExtractionStats(
            source_kind="git",
            source_path_sha256=path_hash,
            elapsed_ms=elapsed_ms,
        )
        return SeedExtractionResult(
            names=(),
            orgs=(),
            source_fingerprints={sid: fp},
            stats=stats,
            warnings=("git_repo_has_no_commits",),
        )

    rc, out, err, stdout_truncated = _run_git_bounded(
        repo,
        [
            "log",
            "--no-patch",
            "--no-mailmap",
            "--no-show-signature",
            "--format=%an%x00%ae%x00%cn%x00%ce",
            "-n",
            str(mc),
        ],
        timeout_s=t_s,
        max_stdout_bytes=max_out,
    )
    if rc != 0 and not stdout_truncated:
        err_low = err.decode("utf-8", errors="ignore").lower()
        if "does not have any commits yet" in err_low:
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            return SeedExtractionResult(
                names=(),
                orgs=(),
                source_fingerprints={sid: "git:empty"},
                stats=SeedExtractionStats(
                    source_kind="git",
                    source_path_sha256=path_hash,
                    elapsed_ms=elapsed_ms,
                ),
                warnings=("git_repo_has_no_commits",),
            )
        raise EntitySeederError("git log failed while seeding entities.")

    if stdout_truncated and out and not out.endswith(b"\n"):
        last_nl = out.rfind(b"\n")
        out = out[: last_nl + 1] if last_nl != -1 else b""

    collector = _EntityCollector(derive_name_parts=derive_name_parts, allow_single_word_person=False)
    commits_scanned = 0
    seen_identities: set[tuple[str, str]] = set()

    text = out.decode("utf-8", errors="replace")
    for raw_line in text.splitlines():
        if not raw_line:
            continue
        fields = raw_line.split("\x00")
        if len(fields) < 4:
            continue
        commits_scanned += 1
        pairs = ((fields[0].strip(), fields[1].strip()), (fields[2].strip(), fields[3].strip()))
        for name_val, email_val in pairs:
            if not name_val and not email_val:
                continue
            ident_key = (name_val.casefold(), email_val.casefold())
            if ident_key in seen_identities:
                continue
            seen_identities.add(ident_key)
            if _is_bot_or_synthetic_git_identity(name_val, email_val):
                collector.candidates_seen += 1
                collector.candidates_rejected += 1
                continue
            if name_val:
                collector.add_person(name_val, allow_single_word=False)
            if extract_orgs_from_email and email_val:
                org = _extract_org_from_corporate_email(email_val)
                if org is not None:
                    collector.add_org(org)

    names, orgs, cap_truncated = collector.finalize(max_total_entries=max_total_entries)
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    stats = SeedExtractionStats(
        source_kind="git",
        source_path_sha256=path_hash,
        candidates_seen=collector.candidates_seen,
        names_accepted=len(names),
        orgs_accepted=len(orgs),
        candidates_rejected=collector.candidates_rejected,
        derived_parts_added=collector.derived_parts_added,
        items_scanned=commits_scanned,
        truncated=stdout_truncated or cap_truncated,
        elapsed_ms=elapsed_ms,
    )
    warnings: tuple[str, ...] = ("git_stdout_truncated",) if stdout_truncated else ()
    return SeedExtractionResult(
        names=names,
        orgs=orgs,
        source_fingerprints={sid: fp},
        stats=stats,
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# Extractor 2: Markdown / Obsidian Vault Seeder
# ---------------------------------------------------------------------------


def _split_yaml_inline_list(inner: str) -> list[str]:
    """Split a YAML `[a, b, "c, d"]` inline list respecting quotes and `[[...]]`."""
    items: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    bracket_depth = 0
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n and quote == '"':
                buf.append(inner[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            else:
                buf.append(ch)
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            i += 1
            continue
        if ch == "[" and i + 1 < n and inner[i + 1] == "[":
            bracket_depth += 1
            buf.append("[[")
            i += 2
            continue
        if ch == "]" and i + 1 < n and inner[i + 1] == "]" and bracket_depth > 0:
            bracket_depth -= 1
            buf.append("]]")
            i += 2
            continue
        if ch == "," and bracket_depth == 0:
            item = "".join(buf).strip()
            if item:
                items.append(item)
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _strip_yaml_quotes_and_comment(val: str) -> str:
    s = val.strip()
    if not s:
        return ""
    if len(s) >= 2 and s[0] in ('"', "'") and s[-1] == s[0]:
        return s[1:-1].strip()
    # Strip trailing unquoted YAML `# comment` preceded by whitespace.
    m = re.search(r"[ \t]+#.*$", s)
    if m:
        s = s[: m.start()].rstrip()
    if len(s) >= 2 and s[0] in ('"', "'") and s[-1] == s[0]:
        return s[1:-1].strip()
    return s


def _parse_yaml_frontmatter_entities(text: str) -> tuple[list[str], list[str]]:
    """Pure-stdlib YAML frontmatter extractor for person and org/client fields."""
    if not text:
        return ([], [])
    body = text[1:] if text.startswith("\ufeff") else text
    lines = body.splitlines()
    if not lines or lines[0].strip() != "---":
        return ([], [])

    fm_lines: list[str] = []
    closed = False
    for line in lines[1:501]:
        stripped = line.strip()
        if stripped in ("---", "..."):
            closed = True
            break
        fm_lines.append(line)
    if not closed or not fm_lines:
        return ([], [])

    person_raw: list[str] = []
    org_raw: list[str] = []
    active_target: list[str] | None = None

    for raw_line in fm_lines:
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        is_indented = raw_line[0] in (" ", "\t")
        if active_target is not None:
            m_item = re.match(r"^[ \t]*-[ \t]+(.+)$", raw_line)
            if m_item:
                val = _strip_yaml_quotes_and_comment(m_item.group(1))
                if val:
                    active_target.append(val)
                continue
        if is_indented:
            continue

        # Top-level key: value
        if ":" not in raw_line:
            active_target = None
            continue
        key_part, val_part = raw_line.split(":", 1)
        key = key_part.strip().lower()
        if key in _YAML_PERSON_KEYS:
            target = person_raw
        elif key in _YAML_ORG_KEYS:
            target = org_raw
        else:
            active_target = None
            continue

        val_str = val_part.strip()
        if not val_str or val_str.startswith("#"):
            active_target = target
            continue

        active_target = None
        if (
            val_str.startswith("[")
            and val_str.endswith("]")
            and not (val_str.startswith("[[") and val_str.endswith("]]") and not val_str.startswith("[[["))
        ):
            for elem in _split_yaml_inline_list(val_str[1:-1]):
                cleaned = _strip_yaml_quotes_and_comment(elem)
                if cleaned:
                    target.append(cleaned)
        else:
            cleaned = _strip_yaml_quotes_and_comment(val_str)
            if cleaned:
                target.append(cleaned)

    return (person_raw, org_raw)


def _strip_role_suffix_outside_wikilinks(item: str) -> str:
    """Strip trailing role/title notes (`— Role`, `- Role`, `: Role`, `(Role)`) outside links."""
    # Replace `[[...]]` and `[label](url)` with placeholders of equal length so split indices align.
    masked_chars = list(item)
    for pattern in (_WIKILINK_RE, _MD_LINK_RE):
        for m in pattern.finditer(item):
            for idx in range(m.start(), m.end()):
                masked_chars[idx] = "X"
    masked = "".join(masked_chars)
    split_m = _ROLE_SPLIT_RE.search(masked)
    if split_m and split_m.start() > 0:
        return item[: split_m.start()].strip()
    return item.strip()


def _extract_markdown_entity_candidates(raw_item: str, *, is_org: bool = False) -> list[str]:
    """Clean one Markdown bullet or frontmatter value into 1+ candidate entity strings."""
    if not isinstance(raw_item, str):
        return []
    text = raw_item.strip()
    if not text:
        return []
    text = _CHECKBOX_PREFIX_RE.sub("", text).strip()
    # Strip trailing role/title annotations (`— Product Lead`, `(CTO)`, `: Lead`, ` - Role`).
    text = _strip_role_suffix_outside_wikilinks(text)
    if not text:
        return []

    candidates: list[str] = []

    # 1. Obsidian wikilinks: `[[Elena Lindqvist]]` or `[[People/Elena Lindqvist|Elena]]`
    wikilinks = list(_WIKILINK_RE.finditer(text))
    if wikilinks:
        for wm in wikilinks:
            inner = wm.group(1).strip()
            if not inner:
                continue
            if "|" in inner:
                target_part, alias_part = inner.split("|", 1)
                target_clean = target_part.split("#", 1)[0].rsplit("/", 1)[-1].strip()
                alias_clean = alias_part.strip()
                # Prefer full multi-word target/alias cleanly; emit both so validator keeps valid form(s).
                if target_clean:
                    candidates.append(target_clean)
                if alias_clean and alias_clean.casefold() != target_clean.casefold():
                    candidates.append(alias_clean)
            else:
                target_clean = inner.split("#", 1)[0].rsplit("/", 1)[-1].strip()
                if target_clean:
                    candidates.append(target_clean)
        return candidates

    # 2. Standard Markdown links: `[Elena Lindqvist](people/elena.md)`
    md_links = list(_MD_LINK_RE.finditer(text))
    if md_links:
        for mm in md_links:
            label = mm.group(1).strip()
            if label:
                candidates.append(label)
        return candidates

    # 3. Plain text (strip emphasis markers `*`, `_`).
    plain = re.sub(r"(\*\*|__|\*|_)", "", text).strip()
    if not plain:
        return []
    # Split simple comma-separated person lists (`Soren Veldhuizen, Mireille Koster`)
    # while leaving org names with legal commas (`Northwind, Inc.`) intact.
    if not is_org and "," in plain:
        parts = [p.strip() for p in plain.split(",") if p.strip()]
        if len(parts) >= 2 and all(" " in p for p in parts):
            return parts
    return [plain]


def _extract_people_section_bullets(text: str) -> list[str]:
    """Extract bullet items under `## People` or `### People` sections outside code fences."""
    items: list[str] = []
    in_fence = False
    in_people_section = False

    body = text[1:] if text.startswith("\ufeff") else text
    lines = body.splitlines()
    start_idx = 0
    # Skip YAML frontmatter block if present.
    if lines and lines[0].strip() == "---":
        for idx in range(1, min(len(lines), 501)):
            if lines[idx].strip() in ("---", "..."):
                start_idx = idx + 1
                break

    for line in lines[start_idx:]:
        stripped = line.lstrip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if _PEOPLE_HEADING_RE.match(stripped):
            in_people_section = True
            continue
        if in_people_section:
            if _ANY_HEADING_RE.match(stripped) or _HRULE_RE.match(stripped):
                in_people_section = False
                continue
            m_bullet = _BULLET_LINE_RE.match(line)
            if m_bullet:
                raw_val = m_bullet.group(1).strip()
                if raw_val:
                    items.append(raw_val)
    return items


def _walk_markdown_vault_nofollow(
    vault_path: Path,
    *,
    max_files: int,
    max_depth: int = DEFAULT_VAULT_MAX_DEPTH,
    read_contents: bool,
    max_file_bytes: int = DEFAULT_VAULT_MAX_FILE_BYTES,
) -> tuple[list[tuple[tuple[str, ...], str, os.stat_result, str]], int, bool]:
    """Bounded symlink-refusing walk over `.md` files anchored on `O_DIRECTORY | O_NOFOLLOW`."""
    root_fd = _open_dir_nofollow(vault_path, label="markdown vault_path")
    dir_flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        dir_flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        dir_flags |= os.O_NOFOLLOW

    file_flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        file_flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        file_flags |= os.O_NONBLOCK

    records: list[tuple[tuple[str, ...], str, os.stat_result, str]] = []
    symlinks_skipped = 0
    truncated = False

    def _walk(cur_fd: int, rel_dirs: tuple[str, ...], depth: int) -> None:
        nonlocal symlinks_skipped, truncated
        if depth > max_depth or len(records) >= max_files:
            if len(records) >= max_files:
                truncated = True
            return
        try:
            entries = sorted(os.listdir(cur_fd))
        except OSError:
            return
        for name in entries:
            if name in (".", ".."):
                continue
            if len(records) >= max_files:
                truncated = True
                return
            try:
                st = os.lstat(name, dir_fd=cur_fd)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                symlinks_skipped += 1
                continue
            if stat.S_ISDIR(st.st_mode):
                if name in _SKIP_WALK_DIRS:
                    continue
                if depth >= max_depth:
                    continue
                try:
                    sub_fd = os.open(name, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        symlinks_skipped += 1
                    continue
                try:
                    sub_st = os.fstat(sub_fd)
                    if stat.S_ISDIR(sub_st.st_mode):
                        _walk(sub_fd, (*rel_dirs, name), depth + 1)
                finally:
                    os.close(sub_fd)
            elif stat.S_ISREG(st.st_mode) and name.lower().endswith(".md"):
                if not read_contents:
                    records.append((rel_dirs, name, st, ""))
                    continue
                try:
                    ffd = os.open(name, file_flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        symlinks_skipped += 1
                    continue
                try:
                    fst = os.fstat(ffd)
                    if not stat.S_ISREG(fst.st_mode):
                        continue
                    raw_bytes, _ = _read_fd_bounded(
                        ffd,
                        max_bytes=max_file_bytes,
                        label="markdown note",
                        fail_on_exceed=False,
                    )
                    content = raw_bytes.decode("utf-8", errors="replace")
                    records.append((rel_dirs, name, fst, content))
                finally:
                    os.close(ffd)

    try:
        _walk(root_fd, (), 0)
    finally:
        os.close(root_fd)

    return (records, symlinks_skipped, truncated)


def _compute_vault_fingerprint(
    records: Sequence[tuple[tuple[str, ...], str, os.stat_result, str]],
) -> str:
    """Hash `(rel_dirs, name, st_mtime_ns, st_size)` so edits, moves, and renames invalidate cache."""
    h = hashlib.sha256()
    ordered = sorted(records, key=lambda rec: (rec[0], rec[1]))
    for rel_dirs, name, st, _ in ordered:
        rel_path = "/".join((*rel_dirs, name))
        h.update(rel_path.encode("utf-8", errors="surrogateescape"))
        h.update(f"\x00{st.st_mtime_ns}:{st.st_size}\n".encode("ascii"))
    return f"md:{len(ordered)}:{h.hexdigest()[:24]}"


def fingerprint_markdown_vault(
    vault_path: Path | str,
    *,
    max_files: int = DEFAULT_VAULT_MAX_FILES,
) -> str:
    """Cheap metadata-only fingerprint over `.md` relative paths, mtimes, and sizes."""
    if not isinstance(vault_path, (Path, str)) or not str(vault_path).strip():
        raise EntitySeederValidationError("vault_path must be a non-empty Path or str.")
    mf = _validate_positive_int(max_files, "max_files", maximum=100_000)
    records, _, _ = _walk_markdown_vault_nofollow(
        Path(vault_path),
        max_files=mf,
        read_contents=False,
    )
    return _compute_vault_fingerprint(records)


def seed_from_markdown_vault(
    vault_path: Path | str,
    *,
    person_folders: Sequence[str] = ("People",),
    org_folders: Sequence[str] = ("Clients", "Organizations", "Companies"),
    max_files: int = DEFAULT_VAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_VAULT_MAX_FILE_BYTES,
    max_total_entries: int = DEFAULT_MAX_TOTAL_ENTRIES,
    derive_name_parts: bool = True,
) -> SeedExtractionResult:
    """Extract person and org names from a Markdown / Obsidian vault safely (symlink-free)."""
    t0 = time.monotonic()
    if not isinstance(vault_path, (Path, str)) or not str(vault_path).strip():
        raise EntitySeederValidationError("vault_path must be a non-empty Path or str.")
    mf = _validate_positive_int(max_files, "max_files", maximum=100_000)
    mfb = _validate_positive_int(max_file_bytes, "max_file_bytes", maximum=32 * 1024 * 1024)
    vault = Path(vault_path)
    path_hash = hash_source_path(vault)
    sid = _opaque_source_id("markdown_vault", vault)

    person_folder_set = {f.strip().casefold() for f in person_folders if isinstance(f, str) and f.strip()}
    org_folder_set = {f.strip().casefold() for f in org_folders if isinstance(f, str) and f.strip()}

    records, symlinks_skipped, walk_truncated = _walk_markdown_vault_nofollow(
        vault,
        max_files=mf,
        read_contents=True,
        max_file_bytes=mfb,
    )

    file_count = len(records)
    fp = _compute_vault_fingerprint(records)

    collector = _EntityCollector(derive_name_parts=derive_name_parts)

    for rel_dirs, filename, _, content in records:
        rel_dirs_cf = {d.casefold() for d in rel_dirs}
        stem = filename[:-3] if filename.lower().endswith(".md") else filename
        stem_clean = _strip_role_suffix_outside_wikilinks(stem)
        stem_low = stem_clean.lower()

        # 1. Folder note stems (`People/<Name>.md`, `Clients/<Org>.md`)
        if stem_clean and stem_low not in _SKIP_MARKDOWN_STEMS and not _ISO_DATE_STEM_RE.fullmatch(stem_clean):
            if rel_dirs_cf & person_folder_set:
                collector.add_person(stem_clean)
            elif rel_dirs_cf & org_folder_set:
                collector.add_org(stem_clean)

        # 2. YAML frontmatter person & org fields
        fm_people, fm_orgs = _parse_yaml_frontmatter_entities(content)
        for raw_p in fm_people:
            for cand in _extract_markdown_entity_candidates(raw_p, is_org=False):
                collector.add_person(cand)
        for raw_o in fm_orgs:
            for cand in _extract_markdown_entity_candidates(raw_o, is_org=True):
                collector.add_org(cand)

        # 3. `## People` / `### People` bullet sections (require multi-word full names)
        for bullet in _extract_people_section_bullets(content):
            for cand in _extract_markdown_entity_candidates(bullet, is_org=False):
                collector.add_person(cand, allow_single_word=False)

    names, orgs, cap_truncated = collector.finalize(max_total_entries=max_total_entries)
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    stats = SeedExtractionStats(
        source_kind="markdown_vault",
        source_path_sha256=path_hash,
        candidates_seen=collector.candidates_seen,
        names_accepted=len(names),
        orgs_accepted=len(orgs),
        candidates_rejected=collector.candidates_rejected,
        derived_parts_added=collector.derived_parts_added,
        items_scanned=file_count,
        symlinks_skipped=symlinks_skipped,
        truncated=walk_truncated or cap_truncated,
        elapsed_ms=elapsed_ms,
    )
    warnings: list[str] = []
    if walk_truncated:
        warnings.append("vault_file_limit_reached")
    if symlinks_skipped > 0:
        warnings.append("symlinks_skipped")
    return SeedExtractionResult(
        names=names,
        orgs=orgs,
        source_fingerprints={sid: fp},
        stats=stats,
        warnings=tuple(warnings),
    )


# ---------------------------------------------------------------------------
# Extractor 3: Read-Only SQLite Entity Seeder (Zero Writes)
# ---------------------------------------------------------------------------


def _quote_sqlite_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _sqlite_readonly_authorizer(
    action_code: int,
    arg1: str | None,
    arg2: str | None,
    db_name: str | None,
    trigger_name: str | None,
) -> int:
    """Strictly allow read-only SELECT/READ/FUNCTION and `PRAGMA table_info` only."""
    if action_code in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION):
        return sqlite3.SQLITE_OK
    if action_code == sqlite3.SQLITE_PRAGMA:
        if isinstance(arg1, str) and arg1.strip().lower() in {"table_info"}:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_DENY


def _normalize_column_name(name: str) -> str:
    return re.sub(r"[\s\-]+", "_", name.strip().lower())


def _open_optional_wal_nofollow(
    parent_fd: int,
    leaf_name: str,
) -> tuple[int | None, os.stat_result | None]:
    """Open an optional `<db>-wal` sidecar safely via `O_NOFOLLOW | O_NONBLOCK`; refuse symlinks."""
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        wal_fd = os.open(leaf_name + "-wal", flags, dir_fd=parent_fd)
    except FileNotFoundError:
        return (None, None)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise EntitySeederSecurityError("Refusing symlink SQLite sidecar -wal.") from None
        raise EntitySeederSecurityError(
            f"Unable to open SQLite sidecar -wal ({type(exc).__name__})."
        ) from None
    try:
        wal_st = os.fstat(wal_fd)
        if not stat.S_ISREG(wal_st.st_mode):
            raise EntitySeederSecurityError("Refusing non-regular SQLite sidecar -wal.")
        return (wal_fd, wal_st)
    except Exception:
        os.close(wal_fd)
        raise


def _format_sqlite_fingerprint(
    db_st: os.stat_result,
    wal_st: os.stat_result | None,
) -> str:
    if wal_st is None:
        return f"sqlite:{db_st.st_mtime_ns}:{db_st.st_size}"
    return f"sqlite:{db_st.st_mtime_ns}:{db_st.st_size}:wal:{wal_st.st_mtime_ns}:{wal_st.st_size}"


def _copy_fd_bounded_to_dir(
    src_fd: int,
    dst_dir_fd: int,
    dst_name: str,
    *,
    max_bytes: int,
    label: str,
) -> int:
    """Stream-copy a regular file descriptor into a `0600` file inside `dst_dir_fd` up to `max_bytes`."""
    if max_bytes < 0:
        raise EntitySeederSecurityError(f"{label} exceeds max_bytes.")
    wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        wflags |= os.O_NOFOLLOW
    out_fd = os.open(dst_name, wflags, 0o600, dir_fd=dst_dir_fd)
    total = 0
    try:
        os.fchmod(out_fd, 0o600)
        while True:
            remaining = max_bytes - total
            if remaining <= 0:
                probe = os.read(src_fd, 1)
                if probe:
                    raise EntitySeederSecurityError(f"{label} exceeded max_bytes during copy.")
                break
            to_read = min(65_536, remaining + 1)
            buf = os.read(src_fd, to_read)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise EntitySeederSecurityError(f"{label} exceeded max_bytes during copy.")
            view = memoryview(buf)
            written = 0
            while written < len(buf):
                n = os.write(out_fd, view[written:])
                if n <= 0:
                    raise EntitySeederError(f"Short write while copying {label}.")
                written += n
        return total
    finally:
        os.close(out_fd)


def _sample_sqlite_column(
    conn: sqlite3.Connection,
    quoted_table: str,
    col_name: str,
    *,
    max_rows: int,
    sink: Callable[[str], bool],
) -> bool:
    """Sample distinct non-null strings from a single SQLite column; returns True if truncated."""
    qc = _quote_sqlite_ident(col_name)
    try:
        rows = conn.execute(
            f"SELECT DISTINCT {qc} FROM {quoted_table} WHERE {qc} IS NOT NULL LIMIT ?",
            (max_rows + 1,),
        ).fetchall()
    except sqlite3.Error:
        return False
    truncated = len(rows) > max_rows
    if truncated:
        rows = rows[:max_rows]
    for (val,) in rows:
        if isinstance(val, str) and val.strip():
            sink(val)
    return truncated


def fingerprint_sqlite(db_path: Path | str) -> str:
    """Cheap symlink-refusing `(st_mtime_ns, st_size)` fingerprint for a SQLite DB + optional `-wal`."""
    if not isinstance(db_path, (Path, str)) or not str(db_path).strip():
        raise EntitySeederValidationError("db_path must be a non-empty Path or str.")
    try:
        parent_fd, leaf_name = open_parent_dir_nofollow(
            Path(db_path),
            create_missing=False,
            error_cls=EntitySeederSecurityError,
            label="sqlite db_path",
        )
    except FileNotFoundError:
        raise
    except EntitySeederSecurityError:
        raise EntitySeederSecurityError("Refusing unsafe sqlite db_path.") from None
    try:
        st = os.lstat(leaf_name, dir_fd=parent_fd)
        if stat.S_ISLNK(st.st_mode):
            raise EntitySeederSecurityError("Refusing symlink for sqlite db_path.")
        if not stat.S_ISREG(st.st_mode):
            raise EntitySeederSecurityError("Refusing non-regular file for sqlite db_path.")
        wal_fd, wal_st = _open_optional_wal_nofollow(parent_fd, leaf_name)
        if wal_fd is not None:
            os.close(wal_fd)
        return _format_sqlite_fingerprint(st, wal_st)
    finally:
        os.close(parent_fd)


def seed_from_sqlite(
    db_path: Path | str,
    *,
    max_bytes: int = DEFAULT_SQLITE_MAX_BYTES,
    max_rows_per_table: int = DEFAULT_SQLITE_MAX_ROWS_PER_TABLE,
    max_tables: int = DEFAULT_SQLITE_MAX_TABLES,
    max_total_entries: int = DEFAULT_MAX_TOTAL_ENTRIES,
    derive_name_parts: bool = True,
) -> SeedExtractionResult:
    """Inspect a local SQLite DB strictly read-only (zero writes on source DB or sidecars).

    When an active non-empty ``-wal`` sidecar exists, copies the DB and ``-wal`` via
    bounded ``O_NOFOLLOW`` descriptors into a private ``0700`` temporary directory
    (``0600`` files, cleaned up in ``finally:``) so uncheckpointed WAL rows are read
    without ever writing to the source directory.
    """
    t0 = time.monotonic()
    if not isinstance(db_path, (Path, str)) or not str(db_path).strip():
        raise EntitySeederValidationError("db_path must be a non-empty Path or str.")
    mb = _validate_positive_int(max_bytes, "max_bytes")
    mr = _validate_positive_int(max_rows_per_table, "max_rows_per_table", maximum=100_000)
    mt = _validate_positive_int(max_tables, "max_tables", maximum=1_024)

    db = Path(db_path)
    path_hash = hash_source_path(db)
    sid = _opaque_source_id("sqlite", db)

    tmp_dir: Path | None = None
    fd: int | None = None
    wal_fd: int | None = None

    # Validate non-symlink, regular file, size cap, SQLite header magic, and optional `-wal`.
    try:
        parent_fd, leaf_name = open_parent_dir_nofollow(
            db,
            create_missing=False,
            error_cls=EntitySeederSecurityError,
            label="sqlite db_path",
        )
    except FileNotFoundError:
        raise
    except EntitySeederSecurityError:
        raise EntitySeederSecurityError("Refusing unsafe sqlite db_path.") from None
    try:
        try:
            flags = os.O_RDONLY
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            if hasattr(os, "O_NONBLOCK"):
                flags |= os.O_NONBLOCK
            try:
                fd = os.open(leaf_name, flags, dir_fd=parent_fd)
            except FileNotFoundError:
                raise
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise EntitySeederSecurityError("Refusing symlink for sqlite db_path.") from None
                raise EntitySeederSecurityError(
                    f"Unable to open sqlite db_path ({type(exc).__name__})."
                ) from None

            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise EntitySeederSecurityError("Refusing non-regular file for sqlite db_path.")
            if st.st_size > mb:
                raise EntitySeederSecurityError(f"SQLite DB exceeds max_bytes ({mb}).")
            header = os.read(fd, len(_SQLITE_HEADER_MAGIC))
            if st.st_size > 0 and header != _SQLITE_HEADER_MAGIC:
                raise EntitySeederError("File does not have a valid SQLite 3 header.")

            # Refuse symlinked SHM/journal sidecars next to the DB.
            for suffix in ("-shm", "-journal"):
                try:
                    side_st = os.lstat(leaf_name + suffix, dir_fd=parent_fd)
                    if stat.S_ISLNK(side_st.st_mode):
                        raise EntitySeederSecurityError(f"Refusing symlink SQLite sidecar {suffix}.")
                except FileNotFoundError:
                    pass

            # Inspect optional `-wal` sidecar safely (`O_NOFOLLOW | O_NONBLOCK`, `S_ISREG`).
            wal_fd, wal_st = _open_optional_wal_nofollow(parent_fd, leaf_name)
            has_active_wal = wal_st is not None and wal_st.st_size > 0
            if has_active_wal and (st.st_size + wal_st.st_size > mb):
                raise EntitySeederSecurityError(f"SQLite DB + WAL exceeds max_bytes ({mb}).")

            fp = _format_sqlite_fingerprint(st, wal_st)
            if st.st_size == 0:
                return SeedExtractionResult(
                    names=(),
                    orgs=(),
                    source_fingerprints={sid: fp},
                    stats=SeedExtractionStats(
                        source_kind="sqlite",
                        source_path_sha256=path_hash,
                        elapsed_ms=(time.monotonic() - t0) * 1000.0,
                    ),
                    warnings=("sqlite_db_empty",),
                )

            if has_active_wal and wal_fd is not None:
                tmp_dir = Path(tempfile.mkdtemp(prefix="ai-privacy-kit-sqlite-"))
                tmp_dir_fd = _open_dir_nofollow(tmp_dir, label="sqlite temp dir")
                try:
                    os.fchmod(tmp_dir_fd, 0o700)
                    os.lseek(fd, 0, os.SEEK_SET)
                    db_copied = _copy_fd_bounded_to_dir(
                        fd,
                        tmp_dir_fd,
                        "copy.sqlite",
                        max_bytes=mb,
                        label="sqlite db copy",
                    )
                    _copy_fd_bounded_to_dir(
                        wal_fd,
                        tmp_dir_fd,
                        "copy.sqlite-wal",
                        max_bytes=mb - db_copied,
                        label="sqlite wal copy",
                    )
                finally:
                    os.close(tmp_dir_fd)
        finally:
            if wal_fd is not None:
                os.close(wal_fd)
            if fd is not None:
                os.close(fd)
            os.close(parent_fd)

        # RFC-3986 percent-encode path so `?`, `#`, `%`, `&` cannot inject URI params.
        # Use `?mode=ro` on the private temp copy when an active WAL exists; keep
        # `?mode=ro&immutable=1` directly on source when no non-empty WAL exists.
        if tmp_dir is not None:
            copy_posix = (tmp_dir / "copy.sqlite").resolve().as_posix()
            encoded_path = urllib.parse.quote(copy_posix, safe="/")
            uri = f"file:{encoded_path}?mode=ro"
        else:
            abs_posix = db.resolve().as_posix()
            encoded_path = urllib.parse.quote(abs_posix, safe="/")
            uri = f"file:{encoded_path}?mode=ro&immutable=1"

        collector = _EntityCollector(derive_name_parts=derive_name_parts)
        tables_scanned = 0
        truncated = False

        conn = sqlite3.connect(uri, uri=True, timeout=1.0)
        try:
            conn.execute("PRAGMA query_only = ON")
            conn.execute("PRAGMA trusted_schema = OFF")
            conn.execute("PRAGMA busy_timeout = 1000")
            conn.set_authorizer(_sqlite_readonly_authorizer)

            cur = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
                "ORDER BY name LIMIT ?",
                (mt + 1,),
            )
            table_names = [row[0] for row in cur.fetchall() if isinstance(row[0], str)]
            if len(table_names) > mt:
                truncated = True
                table_names = table_names[:mt]

            for tname in table_names:
                tables_scanned += 1
                qt = _quote_sqlite_ident(tname)
                try:
                    col_rows = conn.execute(f"PRAGMA table_info({qt})").fetchall()
                except sqlite3.Error:
                    continue

                first_cols: list[str] = []
                last_cols: list[str] = []
                full_cols: list[str] = []
                org_cols: list[str] = []

                for col_row in col_rows:
                    if len(col_row) < 2 or not isinstance(col_row[1], str):
                        continue
                    col_name = col_row[1]
                    norm_col = _normalize_column_name(col_name)
                    if norm_col in _SQLITE_FIRST_NAME_COLS:
                        first_cols.append(col_name)
                    elif norm_col in _SQLITE_LAST_NAME_COLS:
                        last_cols.append(col_name)
                    elif norm_col in _SQLITE_FULL_PERSON_COLS:
                        full_cols.append(col_name)
                    elif norm_col in _SQLITE_ORG_COLS:
                        org_cols.append(col_name)

                # Compose `first_name + " " + last_name` when both exist on the same table.
                if first_cols and last_cols:
                    qf = _quote_sqlite_ident(first_cols[0])
                    ql = _quote_sqlite_ident(last_cols[0])
                    try:
                        rows = conn.execute(
                            f"SELECT DISTINCT {qf}, {ql} FROM {qt} "
                            f"WHERE ({qf} IS NOT NULL OR {ql} IS NOT NULL) LIMIT ?",
                            (mr + 1,),
                        ).fetchall()
                    except sqlite3.Error:
                        rows = []
                    if len(rows) > mr:
                        truncated = True
                        rows = rows[:mr]
                    for f_val, l_val in rows:
                        f_str = f_val.strip() if isinstance(f_val, str) else ""
                        l_str = l_val.strip() if isinstance(l_val, str) else ""
                        composed = f"{f_str} {l_str}".strip()
                        if composed:
                            collector.add_person(composed)
                else:
                    for solo_col in (*first_cols, *last_cols):
                        if _sample_sqlite_column(
                            conn, qt, solo_col, max_rows=mr, sink=collector.add_person
                        ):
                            truncated = True

                for full_col in full_cols:
                    if _sample_sqlite_column(
                        conn, qt, full_col, max_rows=mr, sink=collector.add_person
                    ):
                        truncated = True

                for org_col in org_cols:
                    if _sample_sqlite_column(
                        conn, qt, org_col, max_rows=mr, sink=collector.add_org
                    ):
                        truncated = True
        finally:
            conn.close()
    finally:
        if tmp_dir is not None:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    names, orgs, cap_truncated = collector.finalize(max_total_entries=max_total_entries)
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    stats = SeedExtractionStats(
        source_kind="sqlite",
        source_path_sha256=path_hash,
        candidates_seen=collector.candidates_seen,
        names_accepted=len(names),
        orgs_accepted=len(orgs),
        candidates_rejected=collector.candidates_rejected,
        derived_parts_added=collector.derived_parts_added,
        items_scanned=tables_scanned,
        truncated=truncated or cap_truncated,
        elapsed_ms=elapsed_ms,
    )
    return SeedExtractionResult(
        names=names,
        orgs=orgs,
        source_fingerprints={sid: fp},
        stats=stats,
    )


# ---------------------------------------------------------------------------
# Extractor 4: Contacts File Seeder (.vcf / .csv)
# ---------------------------------------------------------------------------


def fingerprint_contacts_file(file_path: Path | str) -> str:
    """Cheap symlink-refusing `(st_mtime_ns, st_size)` fingerprint for a contacts file."""
    if not isinstance(file_path, (Path, str)) or not str(file_path).strip():
        raise EntitySeederValidationError("file_path must be a non-empty Path or str.")
    st = _lstat_regular_file_nofollow(Path(file_path), label="contacts file_path")
    return f"contacts:{st.st_mtime_ns}:{st.st_size}"


def _split_vcard_contentline(line: str) -> tuple[str, list[str], str] | None:
    """Split an RFC 6350 content line `PROP;PARAM="a:b":VALUE` respecting quoted parameters."""
    in_quote = False
    colon_idx = -1
    for idx, ch in enumerate(line):
        if ch == '"':
            in_quote = not in_quote
        elif ch == ":" and not in_quote:
            colon_idx = idx
            break
    if colon_idx <= 0:
        return None
    prop_spec = line[:colon_idx]
    raw_val = line[colon_idx + 1 :]

    spec_parts: list[str] = []
    buf: list[str] = []
    in_quote = False
    for ch in prop_spec:
        if ch == '"':
            in_quote = not in_quote
            buf.append(ch)
        elif ch == ";" and not in_quote:
            spec_parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    spec_parts.append("".join(buf))

    prop_name = spec_parts[0].strip().upper()
    if not prop_name:
        return None
    # Strip optional vCard item group prefix (`item1.FN` -> `FN`).
    if "." in prop_name:
        prop_name = prop_name.rsplit(".", 1)[-1]
    return (prop_name, spec_parts[1:], raw_val)


def _unfold_vcard_lines(text: str) -> list[str]:
    """Unfold RFC 2425 / RFC 6350 folded vCard lines and vCard 2.1 QP soft wraps."""
    norm = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    raw_lines = norm.split("\n")
    unfolded: list[str] = []
    qp_continuation = False
    for line in raw_lines:
        if qp_continuation and unfolded:
            unfolded[-1] = unfolded[-1][:-1] + line
            qp_continuation = line.endswith("=")
            continue
        if line and line[0] in (" ", "\t") and unfolded:
            unfolded[-1] += line[1:]
            continue
        unfolded.append(line)
        parsed = _split_vcard_contentline(line)
        qp_continuation = (
            parsed is not None
            and any("QUOTED-PRINTABLE" in p.upper() for p in parsed[1])
            and line.endswith("=")
        )
    return unfolded


def _split_vcard_unescaped(value: str, sep: str = ";") -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(value)
    while i < n:
        ch = value[i]
        if ch == "\\" and i + 1 < n:
            nxt = value[i + 1]
            if nxt in ("n", "N"):
                buf.append(" ")
            else:
                buf.append(nxt)
            i += 2
            continue
        if ch == sep:
            parts.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts


def _unescape_vcard_text(value: str) -> str:
    return "".join(_split_vcard_unescaped(value, sep="\x00"))


def _decode_vcard_value(params: Sequence[str], raw_val: str) -> str:
    is_qp = any("QUOTED-PRINTABLE" in p.upper() for p in params)
    if not is_qp:
        return raw_val
    charset = "utf-8"
    for p in params:
        if p.upper().startswith("CHARSET="):
            cs = p.split("=", 1)[1].strip().strip('"')
            if cs:
                charset = cs
    try:
        return quopri.decodestring(raw_val.encode("ascii", errors="ignore")).decode(charset, errors="replace")
    except (LookupError, ValueError):
        return raw_val


def _parse_vcard_contacts(
    text: str,
    collector: _EntityCollector,
    *,
    max_entries: int,
) -> tuple[int, bool]:
    lines = _unfold_vcard_lines(text)
    entries_scanned = 0
    truncated = False
    in_card = False

    for line in lines:
        if not line:
            continue
        upper = line.strip().upper()
        if upper == "BEGIN:VCARD":
            if entries_scanned >= max_entries:
                truncated = True
                break
            in_card = True
            entries_scanned += 1
            continue
        if upper == "END:VCARD":
            in_card = False
            continue
        if not in_card:
            continue

        parsed = _split_vcard_contentline(line)
        if parsed is None:
            continue
        prop_name, params, raw_val = parsed

        if prop_name == "FN":
            decoded = _decode_vcard_value(params, raw_val)
            fn_val = _unescape_vcard_text(decoded).strip()
            if fn_val:
                collector.add_person(fn_val)
        elif prop_name == "N":
            decoded = _decode_vcard_value(params, raw_val)
            # RFC 6350 N: Family;Given;Additional;Prefix;Suffix
            n_parts = [_unescape_vcard_text(p).strip() for p in _split_vcard_unescaped(decoded, ";")]
            family = n_parts[0] if len(n_parts) > 0 else ""
            given = n_parts[1] if len(n_parts) > 1 else ""
            additional = n_parts[2] if len(n_parts) > 2 else ""
            composed_parts = [p for p in (given, additional, family) if p]
            if composed_parts:
                collector.add_person(" ".join(composed_parts))
            if given and additional and family:
                collector.add_person(f"{given} {family}")
        elif prop_name == "ORG":
            decoded = _decode_vcard_value(params, raw_val)
            org_parts = [_unescape_vcard_text(p).strip() for p in _split_vcard_unescaped(decoded, ";")]
            primary_org = next((p for p in org_parts if p), "")
            if primary_org:
                collector.add_org(primary_org)

    return (entries_scanned, truncated)


def _parse_csv_contacts(
    text: str,
    collector: _EntityCollector,
    *,
    max_entries: int,
) -> tuple[int, bool]:
    clean_text = text.lstrip("\ufeff")
    reader = csv.DictReader(io.StringIO(clean_text, newline=""))
    if not reader.fieldnames:
        return (0, False)

    first_cols: list[str] = []
    middle_cols: list[str] = []
    last_cols: list[str] = []
    full_cols: list[str] = []
    org_cols: list[str] = []

    for header in reader.fieldnames:
        if not isinstance(header, str):
            continue
        norm = _normalize_column_name(header)
        if norm in _CSV_FIRST_NAME_HEADERS:
            first_cols.append(header)
        elif norm in _CSV_MIDDLE_NAME_HEADERS:
            middle_cols.append(header)
        elif norm in _CSV_LAST_NAME_HEADERS:
            last_cols.append(header)
        elif norm in _CSV_FULL_NAME_HEADERS:
            full_cols.append(header)
        elif norm in _CSV_ORG_HEADERS:
            org_cols.append(header)

    entries_scanned = 0
    truncated = False
    for row in reader:
        if entries_scanned >= max_entries:
            truncated = True
            break
        entries_scanned += 1
        if not isinstance(row, dict):
            continue

        if first_cols and last_cols:
            f_val = (row.get(first_cols[0]) or "").strip()
            m_val = (row.get(middle_cols[0]) or "").strip() if middle_cols else ""
            l_val = (row.get(last_cols[0]) or "").strip()
            composed = " ".join(p for p in (f_val, m_val, l_val) if p)
            if composed:
                collector.add_person(composed)
        else:
            for solo_col in (*first_cols, *last_cols):
                val = (row.get(solo_col) or "").strip()
                if val:
                    collector.add_person(val)

        for fc in full_cols:
            val = (row.get(fc) or "").strip()
            if val:
                collector.add_person(val)

        for oc in org_cols:
            val = (row.get(oc) or "").strip()
            if val:
                collector.add_org(val)

    return (entries_scanned, truncated)


def seed_from_contacts_file(
    file_path: Path | str,
    *,
    max_bytes: int = DEFAULT_CONTACTS_MAX_BYTES,
    max_entries: int = DEFAULT_CONTACTS_MAX_ENTRIES,
    max_total_entries: int = DEFAULT_MAX_TOTAL_ENTRIES,
    derive_name_parts: bool = True,
) -> SeedExtractionResult:
    """Extract clean person and org names from a `.vcf`/`.vcard` or `.csv` file (symlink-free)."""
    t0 = time.monotonic()
    if not isinstance(file_path, (Path, str)) or not str(file_path).strip():
        raise EntitySeederValidationError("file_path must be a non-empty Path or str.")
    mb = _validate_positive_int(max_bytes, "max_bytes")
    me = _validate_positive_int(max_entries, "max_entries", maximum=100_000)

    target = Path(file_path)
    ext = target.suffix.lower()
    if ext not in (".vcf", ".vcard", ".csv"):
        raise EntitySeederValidationError(
            f"Unsupported contacts file extension {ext!r}; expected .vcf, .vcard, or .csv."
        )

    path_hash = hash_source_path(target)
    sid = _opaque_source_id("contacts", target)

    raw_bytes, st = _read_regular_file_nofollow(target, max_bytes=mb, label="contacts file_path")
    fp = f"contacts:{st.st_mtime_ns}:{st.st_size}"
    text = raw_bytes.decode("utf-8", errors="replace")

    collector = _EntityCollector(derive_name_parts=derive_name_parts)
    if ext in (".vcf", ".vcard"):
        entries_scanned, parse_truncated = _parse_vcard_contacts(text, collector, max_entries=me)
    else:
        entries_scanned, parse_truncated = _parse_csv_contacts(text, collector, max_entries=me)

    names, orgs, cap_truncated = collector.finalize(max_total_entries=max_total_entries)
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    stats = SeedExtractionStats(
        source_kind="contacts",
        source_path_sha256=path_hash,
        candidates_seen=collector.candidates_seen,
        names_accepted=len(names),
        orgs_accepted=len(orgs),
        candidates_rejected=collector.candidates_rejected,
        derived_parts_added=collector.derived_parts_added,
        items_scanned=entries_scanned,
        truncated=parse_truncated or cap_truncated,
        elapsed_ms=elapsed_ms,
    )
    return SeedExtractionResult(
        names=names,
        orgs=orgs,
        source_fingerprints={sid: fp},
        stats=stats,
    )


# ---------------------------------------------------------------------------
# Incremental Thread-Safe Manager, Atomic Swap & Secure 0600 Persistence
# ---------------------------------------------------------------------------


_STATS_INT_KEYS: frozenset[str] = frozenset({
    "candidates_seen",
    "names_accepted",
    "orgs_accepted",
    "candidates_rejected",
    "derived_parts_added",
    "items_scanned",
    "symlinks_skipped",
})
_STATS_BOOL_KEYS: frozenset[str] = frozenset({"truncated"})
_STATS_FLOAT_KEYS: frozenset[str] = frozenset({"elapsed_ms"})
_HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _sanitize_persisted_stats_dict(raw: Any) -> dict[str, Any]:
    """Filter persisted stats strictly to known `SeedExtractionStats` keys and safe bounded scalars."""
    if not isinstance(raw, Mapping):
        return {}
    out: dict[str, Any] = {}
    sk = raw.get("source_kind")
    if isinstance(sk, str) and sk in VALID_SOURCE_KINDS:
        out["source_kind"] = sk
    sha = raw.get("source_path_sha256")
    if isinstance(sha, str) and _HEX_SHA256_RE.fullmatch(sha):
        out["source_path_sha256"] = sha
    for key in _STATS_INT_KEYS:
        val = raw.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            out[key] = val
    for key in _STATS_BOOL_KEYS:
        val = raw.get(key)
        if isinstance(val, bool):
            out[key] = val
    for key in _STATS_FLOAT_KEYS:
        val = raw.get(key)
        if (
            isinstance(val, (int, float))
            and not isinstance(val, bool)
            and math.isfinite(val)
            and val >= 0.0
        ):
            out[key] = round(float(val), 3)
    return out


def _revalidate_persisted_names(
    raw_names: Sequence[Any],
    *,
    max_entries: int,
) -> tuple[str, ...]:
    """Re-validate persisted names while preserving valid derived parts (including lowercase)."""
    validated_multi: list[str] = []
    single_candidates: list[str] = []
    for item in raw_names:
        if not isinstance(item, str):
            continue
        cleaned = _normalize_candidate(item, preserve_trailing_dot=False)
        if not cleaned:
            continue
        if " " in cleaned:
            v = validate_seeded_person_name(item, allow_single_word=False)
            if v is not None:
                validated_multi.append(v)
        else:
            single_candidates.append(item)

    allowed_derived: dict[str, str] = {}
    for full_name in validated_multi:
        for part in derive_distinctive_person_parts(full_name):
            key = part.casefold()
            prev = allowed_derived.get(key)
            allowed_derived[key] = part if prev is None else _prefer_cased_form(prev, part)

    validated_all: list[str] = list(validated_multi)
    for item in single_candidates:
        v = validate_seeded_person_name(item, allow_single_word=True)
        if v is not None:
            validated_all.append(v)
            continue
        cleaned = _normalize_candidate(item, preserve_trailing_dot=False)
        if cleaned and " " not in cleaned:
            key = cleaned.casefold()
            if key in allowed_derived:
                validated_all.append(allowed_derived[key])

    dedup_names, _ = _dedup_and_cap(validated_all, max_entries=max_entries)
    return dedup_names


@dataclass(frozen=True)
class _CachedSourceData:
    fingerprint: str
    names: tuple[str, ...]
    orgs: tuple[str, ...]
    stats_audit: dict[str, Any]


class EntitySeedManager:
    """Thread-safe incremental local entity seeder with atomic snapshot swap and 0600 storage.

    Live proxy readers call ``get_names()``, ``get_orgs()``, or ``get_snapshot()``
    with zero lock contention (single immutable reference load). Background or
    on-demand ``refresh()`` calls check cheap per-source fingerprints first, skip
    unchanged sources completely, build the merged immutable ``SeedSnapshot`` off
    the reader path, and swap the snapshot reference atomically.
    """

    def __init__(
        self,
        sources: Sequence[SeedSourceSpec] = (),
        *,
        max_total_entries: int = DEFAULT_MAX_TOTAL_ENTRIES,
        derive_name_parts: bool = True,
        state_dir: Path | str | None = None,
        encrypt_at_rest: bool = False,
        keystore: MirrorKeyStore | None = None,
        project_id: str = DEFAULT_KEYSTORE_PROJECT_ID,
        aead_cls: Any | None = None,
    ) -> None:
        self._max_total_entries = _validate_positive_int(max_total_entries, "max_total_entries")
        self._derive_name_parts = bool(derive_name_parts)
        self._state_dir = Path(state_dir) if state_dir is not None else None
        if self._state_dir is not None:
            reject_symlinks(self._state_dir, error_cls=EntitySeederSecurityError, label="seed state_dir")
        self._encrypt_at_rest = bool(encrypt_at_rest)
        self._keystore = keystore
        self._project_id = validate_project_id(project_id)
        self._aead_cls = aead_cls

        self._refresh_lock = threading.Lock()
        self._sources: list[SeedSourceSpec] = []
        self._source_cache: dict[str, _CachedSourceData] = {}
        self._snapshot: SeedSnapshot = SeedSnapshot(
            names=(),
            orgs=(),
            source_fingerprints={},
            updated_at=utc_now_iso(),
            source_stats={},
        )
        self.set_sources(sources)

    @property
    def max_total_entries(self) -> int:
        return self._max_total_entries

    @property
    def sources(self) -> tuple[SeedSourceSpec, ...]:
        with self._refresh_lock:
            return tuple(self._sources)

    def add_source(self, source: SeedSourceSpec) -> None:
        if not isinstance(source, SeedSourceSpec):
            raise EntitySeederValidationError("source must be a SeedSourceSpec instance.")
        with self._refresh_lock:
            self._sources = [s for s in self._sources if s.source_id != source.source_id]
            self._sources.append(source)

    def set_sources(self, sources: Sequence[SeedSourceSpec]) -> None:
        validated: list[SeedSourceSpec] = []
        seen_ids: set[str] = set()
        for src in sources:
            if not isinstance(src, SeedSourceSpec):
                raise EntitySeederValidationError("All sources must be SeedSourceSpec instances.")
            if src.source_id not in seen_ids:
                seen_ids.add(src.source_id)
                validated.append(src)
        with self._refresh_lock:
            self._sources = validated
            active_ids = {s.source_id for s in validated if s.enabled}
            self._source_cache = {k: v for k, v in self._source_cache.items() if k in active_ids}

    # --- Lock-free live readers (zero blocking during proxy requests) ---

    def get_snapshot(self) -> SeedSnapshot:
        """Return the current immutable `SeedSnapshot` without acquiring any lock."""
        return self._snapshot

    def get_names(self) -> tuple[str, ...]:
        """Return the current immutable seeded person-name tuple without blocking."""
        return self._snapshot.names

    def get_orgs(self) -> tuple[str, ...]:
        """Return the current immutable seeded organization-name tuple without blocking."""
        return self._snapshot.orgs

    def get_merged_names(
        self,
        external_names: Iterable[str] = (),
        *,
        max_entries: int | None = None,
    ) -> tuple[str, ...]:
        """Merge current seeded names with externally supplied names (e.g. `gliner_learner`)."""
        cap = self._max_total_entries if max_entries is None else max_entries
        return merge_known_entities(self._snapshot.names, external_names, max_entries=cap)

    def get_merged_orgs(
        self,
        external_orgs: Iterable[str] = (),
        *,
        max_entries: int | None = None,
    ) -> tuple[str, ...]:
        """Merge current seeded orgs with externally supplied org names."""
        cap = self._max_total_entries if max_entries is None else max_entries
        return merge_known_entities(self._snapshot.orgs, external_orgs, max_entries=cap)

    def to_audit_dict(self) -> dict[str, Any]:
        """Return strictly metadata-only audit dictionary (zero raw names, zero raw paths)."""
        snap = self._snapshot
        return {
            "schema_version": snap.schema_version,
            "encrypt_at_rest": self._encrypt_at_rest,
            "max_total_entries": self._max_total_entries,
            "snapshot": snap.to_audit_dict(),
        }

    # --- Incremental fingerprinting & refresh ---

    def compute_source_fingerprint(self, source: SeedSourceSpec) -> str:
        """Compute cheap source fingerprint prior to full extraction."""
        if not isinstance(source, SeedSourceSpec):
            raise EntitySeederValidationError("source must be a SeedSourceSpec instance.")
        opts = source.options
        if source.kind == "git":
            return fingerprint_git_repo(
                source.path,
                timeout_s=float(opts.get("timeout_s", DEFAULT_GIT_TIMEOUT_S)),
            )
        if source.kind == "markdown_vault":
            return fingerprint_markdown_vault(
                source.path,
                max_files=int(opts.get("max_files", DEFAULT_VAULT_MAX_FILES)),
            )
        if source.kind == "sqlite":
            return fingerprint_sqlite(source.path)
        if source.kind == "contacts":
            return fingerprint_contacts_file(source.path)
        raise EntitySeederValidationError(f"Unsupported source kind: {source.kind!r}.")

    def _extract_source(self, source: SeedSourceSpec) -> SeedExtractionResult:
        opts = source.options
        derive = bool(opts.get("derive_name_parts", self._derive_name_parts))
        if source.kind == "git":
            return seed_from_git_repo(
                source.path,
                max_commits=int(opts.get("max_commits", DEFAULT_GIT_MAX_COMMITS)),
                timeout_s=float(opts.get("timeout_s", DEFAULT_GIT_TIMEOUT_S)),
                max_stdout_bytes=int(opts.get("max_stdout_bytes", DEFAULT_GIT_MAX_STDOUT_BYTES)),
                max_total_entries=self._max_total_entries,
                derive_name_parts=derive,
                extract_orgs_from_email=bool(opts.get("extract_orgs_from_email", True)),
            )
        if source.kind == "markdown_vault":
            return seed_from_markdown_vault(
                source.path,
                person_folders=tuple(opts.get("person_folders", ("People",))),
                org_folders=tuple(opts.get("org_folders", ("Clients", "Organizations", "Companies"))),
                max_files=int(opts.get("max_files", DEFAULT_VAULT_MAX_FILES)),
                max_file_bytes=int(opts.get("max_file_bytes", DEFAULT_VAULT_MAX_FILE_BYTES)),
                max_total_entries=self._max_total_entries,
                derive_name_parts=derive,
            )
        if source.kind == "sqlite":
            return seed_from_sqlite(
                source.path,
                max_bytes=int(opts.get("max_bytes", DEFAULT_SQLITE_MAX_BYTES)),
                max_rows_per_table=int(opts.get("max_rows_per_table", DEFAULT_SQLITE_MAX_ROWS_PER_TABLE)),
                max_tables=int(opts.get("max_tables", DEFAULT_SQLITE_MAX_TABLES)),
                max_total_entries=self._max_total_entries,
                derive_name_parts=derive,
            )
        if source.kind == "contacts":
            return seed_from_contacts_file(
                source.path,
                max_bytes=int(opts.get("max_bytes", DEFAULT_CONTACTS_MAX_BYTES)),
                max_entries=int(opts.get("max_entries", DEFAULT_CONTACTS_MAX_ENTRIES)),
                max_total_entries=self._max_total_entries,
                derive_name_parts=derive,
            )
        raise EntitySeederValidationError(f"Unsupported source kind: {source.kind!r}.")

    def _build_snapshot_from_cache(
        self,
        active_ids: Sequence[str],
        cache: Mapping[str, _CachedSourceData],
    ) -> SeedSnapshot:
        all_names: list[str] = []
        all_orgs: list[str] = []
        fingerprints: dict[str, str] = {}
        stats_map: dict[str, dict[str, Any]] = {}

        for sid in active_ids:
            entry = cache.get(sid)
            if entry is None:
                continue
            all_names.extend(entry.names)
            all_orgs.extend(entry.orgs)
            fingerprints[sid] = entry.fingerprint
            stats_map[sid] = dict(entry.stats_audit)

        dedup_names, dedup_orgs, _ = _dedup_names_and_orgs_budgeted(
            all_names,
            all_orgs,
            max_total_entries=self._max_total_entries,
        )

        return SeedSnapshot(
            names=dedup_names,
            orgs=dedup_orgs,
            source_fingerprints=fingerprints,
            updated_at=utc_now_iso(),
            source_stats=stats_map,
        )

    def refresh(
        self,
        *,
        force: bool = False,
        strict: bool = False,
        save: bool = False,
    ) -> RefreshSummary:
        """Incrementally re-seed changed sources and atomically swap the immutable snapshot."""
        with self._refresh_lock:
            enabled_sources = [s for s in self._sources if s.enabled]
            active_ids = [s.source_id for s in enabled_sources]
            prev_fps = dict(self._snapshot.source_fingerprints)

            new_cache: dict[str, _CachedSourceData] = {}
            sources_scanned = 0
            sources_skipped = 0
            sources_failed = 0
            errors: dict[str, str] = {}

            for src in enabled_sources:
                sid = src.source_id
                try:
                    fp = self.compute_source_fingerprint(src)
                    cached = self._source_cache.get(sid)
                    if not force and cached is not None and cached.fingerprint == fp:
                        new_cache[sid] = cached
                        sources_skipped += 1
                        continue
                    result = self._extract_source(src)
                    eff_fp = next(iter(result.source_fingerprints.values()), fp)
                    new_cache[sid] = _CachedSourceData(
                        fingerprint=eff_fp,
                        names=result.names,
                        orgs=result.orgs,
                        stats_audit=result.stats.to_audit_dict(),
                    )
                    sources_scanned += 1
                except Exception as exc:
                    if strict:
                        raise
                    sources_failed += 1
                    errors[sid] = _sanitize_error_reason(exc)
                    # Keep prior cached data for this source if available? Fail safe: drop failed
                    # source only if never cached, else retain last known good cache entry.
                    prev_entry = self._source_cache.get(sid)
                    if prev_entry is not None:
                        new_cache[sid] = prev_entry

            new_fps = {sid: new_cache[sid].fingerprint for sid in active_ids if sid in new_cache}
            sources_changed = set(prev_fps.keys()) != set(new_fps.keys())

            if (
                not force
                and sources_scanned == 0
                and not sources_changed
                and sources_failed == 0
                and len(enabled_sources) == sources_skipped
            ):
                snap = self._snapshot
                return RefreshSummary(
                    refreshed=False,
                    skipped_unchanged=True,
                    sources_scanned=0,
                    sources_skipped=sources_skipped,
                    sources_failed=0,
                    name_count=len(snap.names),
                    org_count=len(snap.orgs),
                    snapshot=snap,
                    errors={},
                )

            # Build complete immutable snapshot off the live reference and swap atomically.
            new_snapshot = self._build_snapshot_from_cache(active_ids, new_cache)
            self._source_cache = new_cache
            self._snapshot = new_snapshot

        if save and self._state_dir is not None:
            self.save_state()

        return RefreshSummary(
            refreshed=True,
            skipped_unchanged=False,
            sources_scanned=sources_scanned,
            sources_skipped=sources_skipped,
            sources_failed=sources_failed,
            name_count=len(new_snapshot.names),
            org_count=len(new_snapshot.orgs),
            snapshot=new_snapshot,
            errors=errors,
        )

    # --- Optional Secure 0600 Persistence (Plain JSON or AES-256-GCM Encrypted) ---

    @staticmethod
    def _build_aad(project_id: str) -> bytes:
        pid = validate_project_id(project_id)
        return _SEED_STATE_AAD_PREFIX + pid.encode("utf-8")

    def save_state(
        self,
        state_dir: Path | str | None = None,
        *,
        encrypt_at_rest: bool | None = None,
        keystore: MirrorKeyStore | None = None,
        project_id: str | None = None,
        aead_cls: Any | None = None,
    ) -> Path:
        """Persist current seeded snapshot atomically (`0700` dir, `0600` file, `O_NOFOLLOW`)."""
        eff_dir = Path(state_dir) if state_dir is not None else self._state_dir
        if eff_dir is None:
            raise EntitySeederValidationError("state_dir is required to save entity seeder state.")
        reject_symlinks(eff_dir, error_cls=EntitySeederSecurityError, label="seed state_dir")

        eff_enc = self._encrypt_at_rest if encrypt_at_rest is None else bool(encrypt_at_rest)
        eff_ks = keystore if keystore is not None else self._keystore
        eff_pid = validate_project_id(project_id if project_id is not None else self._project_id)
        eff_aead = aead_cls if aead_cls is not None else self._aead_cls

        json_path = eff_dir / SEED_STATE_JSON_FILENAME
        enc_path = eff_dir / SEED_STATE_ENC_FILENAME

        with self._refresh_lock:
            snap = self._snapshot
            per_source_payload: dict[str, dict[str, Any]] = {}
            for sid, cached in sorted(self._source_cache.items()):
                per_source_payload[sid] = {
                    "fingerprint": cached.fingerprint,
                    "names": list(cached.names),
                    "orgs": list(cached.orgs),
                    "stats": dict(cached.stats_audit),
                }
            payload = {
                "schema_version": SEED_STATE_SCHEMA_VERSION,
                "updated_at": snap.updated_at,
                "names": list(snap.names),
                "orgs": list(snap.orgs),
                "source_fingerprints": dict(snap.source_fingerprints),
                "source_stats": {k: dict(v) for k, v in sorted(snap.source_stats.items())},
                "per_source": per_source_payload,
            }

        if eff_enc:
            if eff_ks is None:
                raise EntitySeederSecurityError(
                    "Encrypted entity seed persistence requires a MirrorKeyStore."
                )
            if isinstance(eff_ks, KeyFileKeyStore):
                eff_ks.validate_separated_from(eff_dir)
            if _lstat_file_exists_nofollow(json_path, label=SEED_STATE_JSON_FILENAME):
                raise EntitySeederSecurityError(
                    "Refusing encrypted save while plaintext seeded_entities.json exists."
                )
            key = eff_ks.get_or_create_key(eff_pid)
            raw_plain = json.dumps(
                payload,
                ensure_ascii=False,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
            aad = self._build_aad(eff_pid)
            try:
                blob = encrypt_aead_payload(raw_plain, key=key, aad=aad, aead_cls=eff_aead)
            except OptionalDependencyError:
                raise
            except Exception as exc:
                raise EntitySeederSecurityError(
                    f"Failed to encrypt {SEED_STATE_ENC_FILENAME}: {type(exc).__name__}"
                ) from exc
            _atomic_write_nofollow(
                enc_path,
                blob,
                file_mode=0o600,
                dir_mode=0o700,
                label=SEED_STATE_ENC_FILENAME,
            )
            return enc_path

        if _lstat_file_exists_nofollow(enc_path, label=SEED_STATE_ENC_FILENAME):
            raise EntitySeederSecurityError(
                "Refusing plaintext save while encrypted seeded_entities.enc exists."
            )
        raw_json = (
            json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8")
        _atomic_write_nofollow(
            json_path,
            raw_json,
            file_mode=0o600,
            dir_mode=0o700,
            label=SEED_STATE_JSON_FILENAME,
        )
        return json_path

    def load_state(
        self,
        state_dir: Path | str | None = None,
        *,
        encrypt_at_rest: bool | None = None,
        keystore: MirrorKeyStore | None = None,
        project_id: str | None = None,
        aead_cls: Any | None = None,
    ) -> SeedSnapshot | None:
        """Load persisted `0600` seed state (plain or encrypted) and atomically swap snapshot."""
        eff_dir = Path(state_dir) if state_dir is not None else self._state_dir
        if eff_dir is None:
            raise EntitySeederValidationError("state_dir is required to load entity seeder state.")
        reject_symlinks(eff_dir, error_cls=EntitySeederSecurityError, label="seed state_dir")

        eff_enc = self._encrypt_at_rest if encrypt_at_rest is None else bool(encrypt_at_rest)
        eff_ks = keystore if keystore is not None else self._keystore
        eff_pid = validate_project_id(project_id if project_id is not None else self._project_id)
        eff_aead = aead_cls if aead_cls is not None else self._aead_cls

        json_path = eff_dir / SEED_STATE_JSON_FILENAME
        enc_path = eff_dir / SEED_STATE_ENC_FILENAME

        json_exists = _lstat_file_exists_nofollow(json_path, label=SEED_STATE_JSON_FILENAME)
        enc_exists = _lstat_file_exists_nofollow(enc_path, label=SEED_STATE_ENC_FILENAME)

        if json_exists and enc_exists:
            raise EntitySeederSecurityError(
                "Ambiguous entity seed state: both seeded_entities.enc and seeded_entities.json exist."
            )
        if not json_exists and not enc_exists:
            return None

        if enc_exists:
            if eff_ks is None:
                raise EntitySeederSecurityError(
                    "Encrypted seeded_entities.enc requires a MirrorKeyStore to decrypt."
                )
            if isinstance(eff_ks, KeyFileKeyStore):
                eff_ks.validate_separated_from(eff_dir)
            key = eff_ks.get_key(eff_pid)
            if key is None:
                raise EntitySeederSecurityError(
                    f"Missing decryption key in keystore ({eff_ks.backend_name}) for project {eff_pid!r}."
                )
            raw_enc, _ = _read_regular_file_nofollow(
                enc_path,
                max_bytes=DEFAULT_STATE_MAX_BYTES,
                label=SEED_STATE_ENC_FILENAME,
                require_owner_only_mode=True,
            )
            aad = self._build_aad(eff_pid)
            try:
                raw_plain = decrypt_aead_payload(raw_enc, key=key, aad=aad, aead_cls=eff_aead)
            except OptionalDependencyError:
                raise
            except AirlockSecurityError as exc:
                raise EntitySeederSecurityError(
                    f"Failed to decrypt {SEED_STATE_ENC_FILENAME}: {exc}"
                ) from exc
        else:
            if eff_enc:
                raise EntitySeederSecurityError(
                    "Refusing to load plaintext seeded_entities.json when encrypt_at_rest=True."
                )
            raw_plain, _ = _read_regular_file_nofollow(
                json_path,
                max_bytes=DEFAULT_STATE_MAX_BYTES,
                label=SEED_STATE_JSON_FILENAME,
                require_owner_only_mode=True,
            )

        try:
            data = json.loads(raw_plain.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise EntitySeederError("Persisted entity seed state is corrupted JSON.") from exc
        if not isinstance(data, dict):
            raise EntitySeederError("Persisted entity seed state must be a JSON object.")
        if data.get("schema_version") != SEED_STATE_SCHEMA_VERSION:
            raise EntitySeederError(
                f"Unsupported entity seed state schema_version: {data.get('schema_version')!r}."
            )

        raw_names = data.get("names")
        raw_orgs = data.get("orgs")
        raw_fps = data.get("source_fingerprints")
        raw_stats = data.get("source_stats")
        raw_per_source = data.get("per_source")
        updated_at = data.get("updated_at")

        if not isinstance(raw_names, list) or not isinstance(raw_orgs, list):
            raise EntitySeederError("Persisted entity seed state has invalid names/orgs fields.")
        if not isinstance(raw_fps, dict):
            raise EntitySeederError("Persisted entity seed state has invalid source_fingerprints.")

        # Defense in depth: re-validate every loaded entity against precision guardrails
        # while preserving valid derived parts (including lowercase) consistently.
        valid_names = _revalidate_persisted_names(raw_names, max_entries=self._max_total_entries)
        valid_orgs = [
            v for item in raw_orgs if isinstance(item, str) and (v := validate_seeded_org_name(item)) is not None
        ]
        dedup_names, dedup_orgs, _ = _dedup_names_and_orgs_budgeted(
            valid_names,
            valid_orgs,
            max_total_entries=self._max_total_entries,
        )

        clean_fps = {
            str(k): str(v) for k, v in raw_fps.items() if isinstance(k, str) and isinstance(v, str)
        }
        clean_stats: dict[str, dict[str, Any]] = {}
        if isinstance(raw_stats, dict):
            for k, v in raw_stats.items():
                if isinstance(k, str) and len(k) <= 128 and not _CONTROL_CHAR_RE.search(k):
                    clean_stats[k] = _sanitize_persisted_stats_dict(v)

        loaded_cache: dict[str, _CachedSourceData] = {}
        if isinstance(raw_per_source, dict):
            for sid, item in raw_per_source.items():
                if not isinstance(sid, str) or not isinstance(item, dict):
                    continue
                fp_val = item.get("fingerprint")
                s_names = item.get("names")
                s_orgs = item.get("orgs")
                s_stats = item.get("stats")
                if not isinstance(fp_val, str) or not isinstance(s_names, list) or not isinstance(s_orgs, list):
                    continue
                vn = _revalidate_persisted_names(s_names, max_entries=self._max_total_entries)
                vo = _dedup_and_cap(
                    (v for x in s_orgs if isinstance(x, str) and (v := validate_seeded_org_name(x)) is not None),
                    max_entries=self._max_total_entries,
                )[0]
                loaded_cache[sid] = _CachedSourceData(
                    fingerprint=fp_val,
                    names=vn,
                    orgs=vo,
                    stats_audit=_sanitize_persisted_stats_dict(s_stats),
                )

        snap = SeedSnapshot(
            names=dedup_names,
            orgs=dedup_orgs,
            source_fingerprints=clean_fps,
            updated_at=updated_at if isinstance(updated_at, str) and updated_at.strip() else utc_now_iso(),
            source_stats=clean_stats,
        )
        with self._refresh_lock:
            self._source_cache = loaded_cache
            self._snapshot = snap
        return snap


__all__ = [
    "DEFAULT_CONTACTS_MAX_BYTES",
    "DEFAULT_CONTACTS_MAX_ENTRIES",
    "DEFAULT_GIT_MAX_COMMITS",
    "DEFAULT_GIT_MAX_STDOUT_BYTES",
    "DEFAULT_GIT_TIMEOUT_S",
    "DEFAULT_KEYSTORE_PROJECT_ID",
    "DEFAULT_MAX_TOTAL_ENTRIES",
    "DEFAULT_SQLITE_MAX_BYTES",
    "DEFAULT_SQLITE_MAX_ROWS_PER_TABLE",
    "DEFAULT_SQLITE_MAX_TABLES",
    "DEFAULT_VAULT_MAX_FILE_BYTES",
    "DEFAULT_VAULT_MAX_FILES",
    "EntitySeedManager",
    "EntitySeederError",
    "EntitySeederSecurityError",
    "EntitySeederValidationError",
    "RefreshSummary",
    "SEED_STATE_ENC_FILENAME",
    "SEED_STATE_JSON_FILENAME",
    "SEED_STATE_SCHEMA_VERSION",
    "SeedExtractionResult",
    "SeedExtractionStats",
    "SeedSnapshot",
    "SeedSourceKind",
    "SeedSourceSpec",
    "VALID_SOURCE_KINDS",
    "derive_distinctive_person_parts",
    "fingerprint_contacts_file",
    "fingerprint_git_repo",
    "fingerprint_markdown_vault",
    "fingerprint_sqlite",
    "hash_source_path",
    "merge_known_entities",
    "seed_from_contacts_file",
    "seed_from_git_repo",
    "seed_from_markdown_vault",
    "seed_from_sqlite",
    "validate_seeded_org_name",
    "validate_seeded_person_name",
]
