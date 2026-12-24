"""Comprehensive tests for the 7-language stdlib PERSON scorer and Airlock integration."""

from __future__ import annotations

import gzip
import sys
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core.airlock import (  # noqa: E402
    AirlockConfig,
    AirlockSecurityError,
    AirlockSession,
    CompositeEntityDetector,
    EntitySpan,
    HeuristicEntityDetector,
    StreamRehydrator,
)
from gateway.core.person_scorer import (  # noqa: E402
    AMBIGUOUS_GIVEN_NAMES,
    AMBIGUOUS_SURNAMES,
    MultiLangPersonScorer,
    SUPPORTED_LANGUAGES,
    UNAMBIGUOUS_GIVEN_NAMES,
    UNAMBIGUOUS_SURNAMES,
    compute_code_mask,
    score_person_spans,
)


def _texts(text: str, **kwargs: object) -> list[str]:
    return [span_text for _, _, span_text, _ in score_person_spans(text, **kwargs)]


class MultiLangPersonScorerTests(unittest.TestCase):
    def test_lexicon_hygiene_and_compact_footprint(self) -> None:
        self.assertEqual(SUPPORTED_LANGUAGES, ("en", "nl", "de", "fr", "es", "it", "pt"))
        self.assertGreaterEqual(len(UNAMBIGUOUS_GIVEN_NAMES), 800)
        self.assertGreaterEqual(len(UNAMBIGUOUS_SURNAMES), 600)

        required_ambiguous = {
            "may", "mark", "will", "grace", "jan", "max", "art", "bill", "bob",
            "pat", "sue", "ray", "rob", "don", "gene", "dean", "drew", "chase",
            "grant", "lance", "wade", "reed", "cole", "lane", "case", "sage",
            "rose", "violet", "ruby", "iris", "amber", "jade", "pearl", "june",
            "april", "august", "roman", "christian", "victor", "frank", "leo",
            "ben", "dan", "sam", "tom", "tim", "guy", "van", "de",
        }
        self.assertTrue(required_ambiguous <= AMBIGUOUS_GIVEN_NAMES)
        self.assertEqual(UNAMBIGUOUS_GIVEN_NAMES & AMBIGUOUS_GIVEN_NAMES, frozenset())
        self.assertEqual(UNAMBIGUOUS_SURNAMES & AMBIGUOUS_SURNAMES, frozenset())

        mod_path = REPO_ROOT / "gateway" / "core" / "person_scorer.py"
        raw = mod_path.read_bytes()
        gz = gzip.compress(raw, 9)
        self.assertLess(len(raw), 180 * 1024)
        self.assertLess(len(gz), 60 * 1024)

    def test_seven_languages_and_particles(self) -> None:
        cases = [
            # EN
            ("Dr. Clara Lindstrom met Prof. Owen Brooks in London.", ["Clara Lindstrom", "Owen Brooks"]),
            ("Patrick O'Brien and Fiona MacLeod reviewed the RFC.", ["Patrick O'Brien", "Fiona MacLeod"]),
            # NL
            ("Bel Pieter van der Berg morgen over de factuur.", ["Pieter van der Berg"]),
            ("Bram van de Ven heeft de offerte naar Anouk Vermeer gestuurd.", ["Bram van de Ven", "Anouk Vermeer"]),
            ("René van 't Hof en Zoë de Bruin pakken dit morgen op.", ["René van 't Hof", "Zoë de Bruin"]),
            ("Sanne de Vries en Joost ten Cate komen om 10:00.", ["Sanne de Vries", "Joost ten Cate"]),
            ("Dhr. van den Broek en Mevr. ter Haar zijn akkoord.", ["van den Broek", "ter Haar"]),
            ("Spreek dinsdag met J.P. van der Linden over het contract.", ["J.P. van der Linden"]),
            # DE
            ("Hallo Lukas, kannst du den Vertrag an Frau Anna Müller senden?", ["Lukas", "Anna Müller"]),
            ("Lukas von der Heyden bestätigte den Termin am Freitag im März 2026 in München.", ["Lukas von der Heyden"]),
            ("Der Bericht über Datenschutz und Sicherheit wurde am Montag in Berlin geprüft.", []),
            ("Mit freundlichen Grüßen,\nMaximilian Richter", ["Maximilian Richter"]),
            # FR
            ("Bonjour Camille, peux-tu envoyer le contrat à Jean Dupont demain?", ["Camille", "Jean Dupont"]),
            ("Camille de la Tour a dit que M. Laurent Moreau confirme la réunion.", ["Camille de la Tour", "Laurent Moreau"]),
            ("Bien cordialement,\nAmélie Bernard", ["Amélie Bernard"]),
            # ES
            ("Carlos de los Santos envió el informe a Sra. Sofía Martínez ayer.", ["Carlos de los Santos", "Sofía Martínez"]),
            ("José García y López confirmó la reunión con Lucía Fernández.", ["José García y López", "Lucía Fernández"]),
            ("En julio de 2026 revisamos el proyecto, pero Julio Morales llamó hoy.", ["Julio Morales"]),
            # IT
            ("Giulia di Marco ha detto che Dott. Marco Rossi arriva domani.", ["Giulia di Marco", "Marco Rossi"]),
            ("Ciao Lorenzo, chiedi a Marco D'Angelo se la fattura è pronta.", ["Lorenzo", "Marco D'Angelo"]),
            ("Cordiali saluti,\nFrancesca Conti", ["Francesca Conti"]),
            # PT
            ("João dos Santos escreveu para Mariana Silva ontem.", ["João dos Santos", "Mariana Silva"]),
            ("Olá Beatriz, pergunte para Tiago Almeida sobre o contrato de março.", ["Beatriz", "Tiago Almeida"]),
            ("Atenciosamente,\nDiogo Ferreira", ["Diogo Ferreira"]),
        ]
        for text, expected in cases:
            with self.subTest(text=text):
                spans = score_person_spans(text)
                self.assertEqual([t for _, _, t, _ in spans], expected)
                for s, e, txt, conf in spans:
                    self.assertEqual(text[s:e], txt)
                    self.assertGreater(conf, 0.5)
                    self.assertLessEqual(conf, 1.0)

    def test_sentence_start_homographs(self) -> None:
        self.assertEqual(_texts("Will Smith called about the contract yesterday."), ["Will Smith"])
        self.assertEqual(_texts("Will you call about the contract tomorrow?"), [])

        self.assertEqual(_texts("May Chen reviewed the architecture document."), ["May Chen"])
        self.assertEqual(_texts("May we review this proposal in May 2026?"), [])

        self.assertEqual(_texts("Mark Vance fixed the serialization bug before noon."), ["Mark Vance"])
        self.assertEqual(_texts("Mark as done once the integration tests pass."), [])

        self.assertEqual(_texts("Januari 2026 staat los van wat Jan Bakker zei."), ["Jan Bakker"])
        self.assertEqual(_texts("Januari 2026 en Maart 2026 zijn volgeboekt."), [])

        self.assertEqual(_texts("Grace Hopper pioneered compiler design."), ["Grace Hopper"])
        self.assertEqual(_texts("Handle retry timeouts with grace and backoff."), [])

        self.assertEqual(_texts("Bill Mercer signed the vendor agreement."), ["Bill Mercer"])
        self.assertEqual(_texts("Bill the customer monthly in arrears."), [])

        self.assertEqual(_texts("Grant Okafor joined the security review."), ["Grant Okafor"])
        self.assertEqual(_texts("Grant read-only permissions to the auditor role."), [])

        self.assertEqual(_texts("Rose Gallagher sent the updated slide deck."), ["Rose Gallagher"])
        self.assertEqual(_texts("Operating margin rose sharply between April and June."), [])

    def test_lowercase_casual_chat_and_safety(self) -> None:
        self.assertEqual(
            _texts("hey pieter can you ask sanne to send the invoice?"),
            ["pieter", "sanne"],
        )
        self.assertEqual(
            _texts("hoi daan vraag lotte even om het verslag"),
            ["daan", "lotte"],
        )
        self.assertEqual(
            _texts("hallo lukas frag anna bitte"),
            ["lukas", "anna"],
        )
        # Ambiguous names, stopwords, and tech words MUST NOT fire in lowercase casual chat.
        self.assertEqual(_texts("hey may can you ask mark to ping max or jan?"), [])
        self.assertEqual(_texts("ping localhost and ask someone to mail support"), [])
        # When preserve_code_syntax=True, lowercase casual chat is disabled for strict code safety.
        self.assertEqual(
            _texts("hey pieter can you ask sanne to send the invoice?", preserve_code_syntax=True),
            [],
        )

    def test_speaker_labels_and_honorific_stripping(self) -> None:
        chat = (
            "Koen: Ik heb de PR gemerged.\n"
            "Elena: Thanks, I will deploy after lunch.\n"
            "- Pieter: I will verify the metrics."
        )
        self.assertEqual(_texts(chat), ["Koen", "Elena", "Pieter"])
        self.assertEqual(_texts("Hoi Thijs, kun je dit naar Lotte van Dijk sturen?"), ["Thijs", "Lotte van Dijk"])
        self.assertEqual(_texts("Beste Willem, bedankt voor je snelle reactie."), ["Willem"])
        self.assertEqual(_texts("Status: Done\nOwner: TBD\nNext: Run full regression suite"), [])

    def test_institutions_zero_false_positives(self) -> None:
        inst_texts = [
            "De Kamer van Koophandel en de Raad van Bestuur zitten in Rotterdam.",
            "Het Ministerie van Financiën en het Hof van Justitie publiceerden het rapport.",
            "Die Universität von Heidelberg und das Bundesministerium für Wirtschaft sitzen in Deutschland.",
            "La Cour de Cassation, l'Institut de France et le Ministère de Justice sont à Paris.",
            "El Banco de España y el Ministerio de Hacienda están en Madrid.",
            "La Banca di Italia e il Ministero della Giustizia sono a Roma.",
            "O Banco de Portugal e o Ministério da Economia ficam em Lisboa.",
        ]
        for text in inst_texts:
            with self.subTest(text=text):
                self.assertEqual(_texts(text), [])

    def test_code_and_tech_zero_false_positives(self) -> None:
        code_samples = [
            "Stack: React, FastAPI, PostgreSQL, Tailscale, Claude Code, GitHub Actions, Docker Compose, Apple Silicon, OpenType.",
            "Benchmarks on Linux, macOS, Darwin, Ubuntu, and Windows using Deno, Bun, Rust, Python, and TypeScript.",
            "Tools: Slack, Notion, Miro, Figma, Jira, Linear, Redis, SQLite, Nginx, Kubernetes.",
            "Providers: OpenAI, Anthropic, Google, Microsoft, Meta, Apple, Amazon, Cloudflare.",
            "Conway's law, Moore's law, and Murphy's law explain distributed systems failure modes.",
            "Run `AirlockSession` and `ControlCenterSettings` inside `gateway/core/airlock.py`.",
            "```python\nclass AirlockSession:\n    def mask(self, pieter_name: str) -> str:\n        return 'Pieter van der Berg'\n```",
            "## Control Center Overview\n### Shadow Mirror Sync\nCheck `https://api.example.invalid/health`.",
            '{"provider": "Anthropic", "model": "Claude", "region": "Utrecht", "status": "Active"}',
            "Northbridge Holdings B.V. and Cedarline Logistics Inc. signed an SLA for Kubernetes support.",
        ]
        for sample in code_samples:
            with self.subTest(sample=sample[:50]):
                self.assertEqual(_texts(sample), [])
                self.assertEqual(_texts(sample, preserve_code_syntax=True), [])

    def test_extra_known_names_hook_fast_lookup(self) -> None:
        extra = [f"SynthFirst{i} SynthLast{i}" for i in range(400)] + ["Qyron Vaelor", "Zephira"]
        scorer = MultiLangPersonScorer(extra_known_names=extra)
        text = "Please send the draft to Qyron Vaelor and loop in Zephira before noon."

        t0 = time.perf_counter()
        spans = scorer.score_person_spans(text)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertEqual([t for _, _, t, _ in spans], ["Qyron Vaelor", "Zephira"])
        self.assertLess(elapsed_ms, 25.0)

        # Per-call extra_known_names also works cleanly and respects inline code.
        code_text = "Call `Qyron Vaelor` in code, but email Qyron Vaelor directly."
        spans2 = score_person_spans(code_text, extra_known_names=("Qyron Vaelor",))
        self.assertEqual(len(spans2), 1)
        self.assertGreater(spans2[0][0], code_text.index("email"))

        # Malformed, 1-char punctuation-wrapped, stopword, and overlong entries are ignored.
        junk_text = "A simple test with a letter (a) and the word in plain prose."
        self.assertEqual(
            _texts(
                junk_text,
                extra_known_names=[".*(+", "a.", "(a)", "the", "__", "one two three four five six seven eight nine"],
            ),
            [],
        )

        # Multi-word extra names spanning inline backticks or intermediate code-adjacent tokens are skipped.
        self.assertEqual(
            _texts(
                "See Qyron `van` Vaelor, `Qyron van Vaelor`, and Qyron van_der Vaelor.",
                extra_known_names=("Qyron van Vaelor", "Qyron van_der Vaelor"),
            ),
            [],
        )
        self.assertEqual(
            _texts("Please email Qyron van Vaelor today.", extra_known_names=("Qyron van Vaelor",)),
            ["Qyron van Vaelor"],
        )

    def test_url_query_fragment_protection_and_ampersand_prose(self) -> None:
        self.assertEqual(
            _texts("Visit https://example.com/users?name=Pieter&reviewer=Anna for details."),
            [],
        )
        self.assertEqual(
            _texts("[Click here](https://example.com?user=Pieter&team=Anna)"),
            [],
        )
        self.assertEqual(
            _texts("Links: http://example.invalid/Pieter ftp://host.invalid/Anna file:///tmp/Pieter mailto:Anna@example.invalid"),
            [],
        )
        self.assertEqual(
            _texts("Query params ?name=Pieter&reviewer=Anna should not be masked."),
            [],
        )
        # Real prose with spaced `&` MUST still detect both names.
        self.assertEqual(_texts("Anna & Pieter met today."), ["Anna", "Pieter"])

        # Public compute_code_mask marks both inline backticks and full URLs.
        sample = "See `Pieter` and https://example.com?user=Anna today."
        mask = compute_code_mask(sample)
        self.assertEqual(len(mask), len(sample))
        self.assertTrue(all(mask[sample.index("Pieter") : sample.index("Pieter") + len("Pieter")]))
        self.assertTrue(all(mask[sample.index("Anna") : sample.index("Anna") + len("Anna")]))
        self.assertFalse(any(mask[sample.index("today") : sample.index("today") + len("today")]))

    def test_consecutive_month_lists_and_capitalized_particles(self) -> None:
        self.assertEqual(_texts("January February March April May June"), [])
        self.assertEqual(_texts("Januari Februari Maart April Mei Juni"), [])
        # Genuine month-homograph names still work when not adjacent to another month/day.
        self.assertEqual(_texts("May Chen and April Bakker joined the call."), ["May Chen", "April Bakker"])

        # Capitalized Romance/Dutch particles in 3-token spans and rejection of trailing bare particles.
        self.assertEqual(_texts("Sig.ra Chiara De Luca hanno chiamato."), ["Chiara De Luca"])
        self.assertEqual(_texts("Chiara De Luca called today."), ["Chiara De Luca"])
        self.assertEqual(_texts("Contact Pieter De about the report."), ["Pieter"])
        self.assertEqual(_texts("Sig.ra Chiara De about the report."), ["Chiara"])

    def test_linear_scaling_100kb_stress(self) -> None:
        big_text = "Pieter Bakker " * 7200
        t0 = time.perf_counter()
        spans = score_person_spans(big_text)
        elapsed = time.perf_counter() - t0
        self.assertEqual(len(spans), 7200)
        self.assertLess(elapsed, 0.5, f"100KB stress test took {elapsed:.3f}s (expected < 0.5s)")

        # Pass-2 coreference must also scale linearly (no O(N*K) scan over accepted).
        coref_text = "Pieter Bakker called. " + "Pieter. " * 7200
        t1 = time.perf_counter()
        coref_spans = score_person_spans(coref_text)
        elapsed_coref = time.perf_counter() - t1
        self.assertEqual(len(coref_spans), 7201)
        self.assertLess(elapsed_coref, 0.5, f"Pass-2 coref stress test took {elapsed_coref:.3f}s")


class AirlockPersonScorerIntegrationTests(unittest.TestCase):
    def test_name_particles_fix_in_regex_detector(self) -> None:
        # Even with person_scorer disabled, _NAME_PARTICLES handles `van de` and `van 't`.
        det = HeuristicEntityDetector(enable_person_scorer=False)
        for text, expected in [
            ("Contact: Bram van de Ven", "Bram van de Ven"),
            ("Contact: Rene van 't Hof", "Rene van 't Hof"),
        ]:
            spans = [sp for sp in det.detect(text) if sp.label == "PERSON"]
            self.assertEqual([sp.text for sp in spans], [expected])

    def test_loc_stop_words_fix_never_masks_tech_tools(self) -> None:
        det = HeuristicEntityDetector()
        tech_phrases = [
            "We built this in React and in FastAPI backed by PostgreSQL and SQLite.",
            "Services run in Docker and in Kubernetes over Tailscale and Nginx.",
            "Team coordinates in Slack, in Notion, in Figma, in Miro, in Linear, and in Jira.",
            "Code runs in Python, in TypeScript, in JavaScript, in Rust, in Golang, in Swift, and in Kotlin.",
            "Tested in macOS, in Linux, in Windows, in Bun, in Deno, and in Node.",
            "Frontend in NextJS, in Vite, in Svelte, in Vue, and in Angular.",
            "Backend in Django, in Flask, in Redis, in PyTorch, in ONNX, and in GLiNER.",
            "Protected in Airlock, in Antigravity, in OpenCode, in Claude, in Gemini, and in Codex.",
        ]
        for text in tech_phrases:
            with self.subTest(text=text):
                spans = det.detect(text)
                self.assertEqual(spans, [], f"Unexpected false masks in {text!r}: {spans}")

    def test_toggles_priority_and_disabled_person_label(self) -> None:
        text = "Bel Pieter van der Berg over `AirlockSession` in React (pieter.berg@example.invalid, NL91ABNA0417164300)."

        # Default: person_scorer enabled -> Pieter van der Berg masked, EMAIL & IBAN intact, React & AirlockSession preserved.
        sess = AirlockSession("ps-int-1", config=AirlockConfig(mode="typed_token"))
        res = sess.mask(text)
        labels = {(sp.label, sp.text) for sp in res.spans}
        self.assertIn(("PERSON", "Pieter van der Berg"), labels)
        self.assertIn(("EMAIL", "pieter.berg@example.invalid"), labels)
        self.assertIn(("IBAN", "NL91ABNA0417164300"), labels)
        self.assertIn("`AirlockSession`", res.masked_text)
        self.assertIn("in React", res.masked_text)

        # Disabled PERSON label -> Pieter van der Berg stays unmasked while EMAIL & IBAN are still masked.
        sess_no_person = AirlockSession(
            "ps-int-2",
            config=AirlockConfig(mode="typed_token", disabled_mask_labels=("PERSON",)),
        )
        res_np = sess_no_person.mask(text)
        self.assertIn("Pieter van der Berg", res_np.masked_text)
        self.assertNotIn("NL91ABNA0417164300", res_np.masked_text)

        # enable_person_scorer=False backward-compatible toggle.
        sess_off = AirlockSession(
            "ps-int-3",
            config=AirlockConfig(mode="typed_token", enable_person_scorer=False),
        )
        res_off = sess_off.mask("Sanne de Vries en Joost ten Cate komen om 10:00.")
        self.assertIn("Sanne de Vries", res_off.masked_text)

        # ORG outranks person_scorer PERSON spans.
        org_text = "Northbridge Holdings B.V. and Cedarline Logistics Inc. met Clara Lindstrom."
        det = HeuristicEntityDetector()
        org_spans = {(sp.label, sp.text) for sp in det.detect(org_text)}
        self.assertIn(("ORG", "Northbridge Holdings B.V."), org_spans)
        self.assertIn(("ORG", "Cedarline Logistics Inc."), org_spans)
        self.assertIn(("PERSON", "Clara Lindstrom"), org_spans)

        # Caller-supplied known_entities ORG spans must also outrank person_scorer.
        known_org_spans = [
            (sp.label, sp.text)
            for sp in det.detect(
                "Pieter Bakker signed a contract with Anna Vermeer.",
                known_entities={"Pieter Bakker": "ORG"},
            )
        ]
        self.assertEqual(known_org_spans, [("ORG", "Pieter Bakker"), ("PERSON", "Anna Vermeer")])

    def test_composite_forwarding_and_preserve_code_syntax_propagation(self) -> None:
        comp = CompositeEntityDetector([HeuristicEntityDetector()])
        self.assertEqual(
            comp.detect(
                "hey pieter can you ask sanne to send the invoice?",
                preserve_code_syntax=True,
            ),
            [],
        )
        self.assertEqual(
            [sp.text for sp in comp.detect("hey pieter can you ask sanne to send the invoice?", preserve_code_syntax=False)],
            ["pieter", "sanne"],
        )
        self.assertEqual(
            comp.detect("Pieter Bakker called Anna Vermeer.", enable_person_detection=False),
            [],
        )

        # AirlockSession with preserve_code_syntax=True must not propagate PERSON into inline backticks.
        sess = AirlockSession(
            "ps-code-prop-1",
            config=AirlockConfig(mode="typed_token", preserve_code_syntax=True),
        )
        res = sess.mask("Pieter Bakker called about `Pieter Bakker` in code.")
        self.assertIn("`Pieter Bakker`", res.masked_text)
        self.assertTrue(res.masked_text.startswith("<<PERSON_"))

        # CompositeEntityDetector inside AirlockSession forwards preserve_code_syntax and disabled PERSON.
        sess_comp = AirlockSession(
            "ps-code-prop-2",
            detector=CompositeEntityDetector([HeuristicEntityDetector()]),
            config=AirlockConfig(mode="typed_token", preserve_code_syntax=True),
        )
        res_comp = sess_comp.mask("hey pieter can you ask sanne about `Pieter Bakker`?")
        self.assertEqual(res_comp.masked_text, "hey pieter can you ask sanne about `Pieter Bakker`?")

        # Outbound leak guard must still fail closed if a PERSON leaks OUTSIDE code syntax.
        with self.assertRaises(AirlockSecurityError):
            sess.verify_no_outbound_leaks(
                "Pieter Bakker leaked outside `Pieter Bakker`.",
                [EntitySpan(0, 13, "PERSON", "Pieter Bakker")],
            )

        # Hard-locked SECRET literals are STILL masked inside backticks even with preserve_code_syntax=True.
        sess_sec = AirlockSession(
            "ps-code-prop-sec",
            config=AirlockConfig(mode="typed_token", preserve_code_syntax=True),
        )
        res_sec = sess_sec.mask("password: SuperSecretValue99 and `SuperSecretValue99`")
        self.assertNotIn("SuperSecretValue99", res_sec.masked_text)

    def test_end_to_end_airlock_session_and_stream_rehydrator_roundtrip(self) -> None:
        prompt = (
            "Hoi Thijs, bel Pieter van der Berg (+31 6 12345678, pieter@example.invalid) en "
            "Lukas von der Heyden (DE89370400440532013000) over `AirlockSession` in React en "
            "FastAPI. Camille de la Tour en João dos Santos reviewen het verslag."
        )
        for mode in ("typed_token", "plausible_surrogate"):
            with self.subTest(mode=mode):
                sess = AirlockSession(f"e2e-7lang-{mode}", config=AirlockConfig(mode=mode))
                res = sess.mask(prompt)
                for secret in (
                    "Thijs",
                    "Pieter van der Berg",
                    "+31 6 12345678",
                    "pieter@example.invalid",
                    "Lukas von der Heyden",
                    "DE89370400440532013000",
                    "Camille de la Tour",
                    "João dos Santos",
                ):
                    self.assertNotIn(secret, res.masked_text, f"Leaked {secret!r} in {mode}")
                for preserved in ("`AirlockSession`", "in React", "FastAPI"):
                    self.assertIn(preserved, res.masked_text)

                # StreamRehydrator 7-char and 1-char chunk re-hydration round-trip.
                for step in (7, 1):
                    rehyd = StreamRehydrator(sess.vault)
                    chunks = [res.masked_text[i : i + step] for i in range(0, len(res.masked_text), step)]
                    restored = "".join(rehyd.feed(c) for c in chunks) + rehyd.finish()
                    self.assertEqual(restored, prompt)


if __name__ == "__main__":
    unittest.main()
