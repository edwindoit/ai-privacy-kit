# Data & Lexicon Provenance (`DATA_LICENSES.md`)

All runtime data embedded in `ai-privacy-kit` is 100% MIT / Public-Domain / CC0 compatible with zero copyleft (GPL/GFDL) or non-commercial (`CC-BY-NC`) datasets.

## `gateway/core/person_scorer.py`

- **Contents:** Compact `zlib`+base64-encoded lowercase word sets used by `MultiLangPersonScorer`:
  - Curated common given names (unambiguous and homograph/ambiguous sets) across 7 languages (`EN`, `NL`, `DE`, `FR`, `ES`, `IT`, `PT`) plus common Nordic/Polish everyday names.
  - Curated common surnames (unambiguous and homograph/ambiguous sets) across the same languages.
  - Common prose function/content stopwords, days/months, institutional heads/tails, and public software/technology/city anti-lexicon entries.
- **Provenance & License:** Authored cleanly from standard public-domain / CC0 general statistical knowledge of common everyday names and linguistic word lists, distributed under the repository's **MIT License** (see [LICENSE](LICENSE)).
- **Excluded Sources:** Contains **zero** data copied or derived from GFDL dictionaries (such as `nam_dict.txt`), non-commercial PII corpora (such as `ai4privacy` / `CC-BY-NC`), or any personal, private, or client-specific name lists.
