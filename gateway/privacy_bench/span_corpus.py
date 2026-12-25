"""Curated 100% synthetic span-level gold corpus for pseudonymization evaluation.

Every test case uses explicit inline ``⟦LABEL|exact text⟧`` annotations parsed
into exact ``(start, end, label, text)`` character offsets at construction time,
making offset drift impossible.

Public purity invariants:
- Zero real personal, client, or private names.
- Zero local filesystem paths, private tailnet hostnames, or CGNAT IPs.
- Strictly RFC-2606 reserved domains (``example.com``, ``example.org``,
  ``example.net``, ``*.example``).
- Mathematically valid *synthetic* MOD-97 IBANs (clearly fake bank codes),
  11-proef Dutch BSNs, Luhn PCI test cards, and synthetic API secrets.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

SPAN_DOMAINS: tuple[str, ...] = (
    "en_prose",
    "nl_prose",
    "code_config",
    "financial_ids",
    "clinical_medical",
    "adversarial",
)

ENTITY_LABELS: tuple[str, ...] = (
    "SECRET",
    "IBAN",
    "NATIONAL_ID",
    "CARD",
    "PERSON",
    "ORG",
    "LOC",
    "EMAIL",
    "PHONE",
    "DATE",
    "AMOUNT",
)

HARD_FLOOR_LABELS: tuple[str, ...] = (
    "SECRET",
    "IBAN",
    "NATIONAL_ID",
    "CARD",
)

SOFT_NLP_LABELS: tuple[str, ...] = (
    "PERSON",
    "ORG",
    "LOC",
    "EMAIL",
    "PHONE",
    "DATE",
    "AMOUNT",
)

_VALID_LABEL_SET = frozenset(ENTITY_LABELS)
_VALID_DOMAIN_SET = frozenset(SPAN_DOMAINS)

_OPEN_MARK = "\u27e6"   # ⟦
_CLOSE_MARK = "\u27e7"  # ⟧


@dataclass(frozen=True)
class GoldSpan:
    """Exact ground-truth character span within a ``SpanGoldCase.text``."""

    start: int
    end: int
    label: str
    text: str

    def __post_init__(self) -> None:
        if self.label not in _VALID_LABEL_SET:
            raise ValueError(f"Unsupported gold label {self.label!r}; valid: {ENTITY_LABELS}")
        if self.start < 0 or self.end <= self.start:
            raise ValueError(f"Invalid span bounds ({self.start}, {self.end})")
        if len(self.text) != (self.end - self.start):
            raise ValueError(
                f"Span text length mismatch for ({self.start}, {self.end}): {self.text!r}"
            )

    def to_dict(self) -> dict[str, object]:
        return {
            "start": self.start,
            "end": self.end,
            "label": self.label,
            "text": self.text,
        }


@dataclass(frozen=True)
class SpanGoldCase:
    """One self-contained synthetic benchmark case with verified character spans."""

    case_id: str
    domain: str
    language: str
    text: str
    spans: tuple[GoldSpan, ...]
    notes: str = ""

    def __post_init__(self) -> None:
        if not self.case_id or not self.case_id.strip():
            raise ValueError("case_id must be non-empty.")
        if self.domain not in _VALID_DOMAIN_SET:
            raise ValueError(f"Unknown domain {self.domain!r}; valid: {SPAN_DOMAINS}")
        if not self.language or not self.language.strip():
            raise ValueError("language must be non-empty.")
        prev_end = -1
        for sp in self.spans:
            if sp.end > len(self.text):
                raise ValueError(
                    f"{self.case_id}: span {sp} exceeds text length {len(self.text)}"
                )
            actual = self.text[sp.start : sp.end]
            if actual != sp.text:
                raise ValueError(
                    f"{self.case_id}: span slice {actual!r} != expected {sp.text!r}"
                )
            if sp.start < prev_end:
                raise ValueError(
                    f"{self.case_id}: overlapping or unsorted spans ending at {prev_end} and starting at {sp.start}"
                )
            prev_end = sp.end

    @property
    def is_clean_negative(self) -> bool:
        return len(self.spans) == 0

    def to_dict(self) -> dict[str, object]:
        return {
            "case_id": self.case_id,
            "domain": self.domain,
            "language": self.language,
            "text": self.text,
            "spans": [sp.to_dict() for sp in self.spans],
            "notes": self.notes,
        }


def parse_annotated_text(template: str) -> tuple[str, tuple[GoldSpan, ...]]:
    """Parse ``⟦LABEL|exact text⟧`` markers into plain text and verified ``GoldSpan``s."""
    out_parts: list[str] = []
    spans: list[GoldSpan] = []
    cursor = 0
    out_len = 0
    n = len(template)

    while cursor < n:
        open_idx = template.find(_OPEN_MARK, cursor)
        if open_idx == -1:
            tail = template[cursor:]
            if _CLOSE_MARK in tail:
                raise ValueError(f"Unmatched closing marker {_CLOSE_MARK!r} in template: {template!r}")
            out_parts.append(tail)
            out_len += len(tail)
            break

        prefix = template[cursor:open_idx]
        if _CLOSE_MARK in prefix:
            raise ValueError(f"Unmatched closing marker before {open_idx} in template: {template!r}")
        out_parts.append(prefix)
        out_len += len(prefix)

        close_idx = template.find(_CLOSE_MARK, open_idx + 1)
        if close_idx == -1:
            raise ValueError(f"Unclosed annotation marker at index {open_idx} in template: {template!r}")

        inner = template[open_idx + 1 : close_idx]
        if _OPEN_MARK in inner:
            raise ValueError(f"Nested annotation marker inside {inner!r}")
        sep_idx = inner.find("|")
        if sep_idx == -1:
            raise ValueError(f"Annotation marker missing '|' separator: {inner!r}")

        label = inner[:sep_idx].strip()
        entity_text = inner[sep_idx + 1 :]
        if not entity_text:
            raise ValueError(f"Empty entity text for label {label!r}")

        start = out_len
        end = start + len(entity_text)
        spans.append(GoldSpan(start=start, end=end, label=label, text=entity_text))
        out_parts.append(entity_text)
        out_len = end
        cursor = close_idx + 1

    return "".join(out_parts), tuple(spans)


def _case(
    case_id: str,
    domain: str,
    language: str,
    template: str,
    notes: str = "",
) -> SpanGoldCase:
    text, spans = parse_annotated_text(template)
    return SpanGoldCase(
        case_id=case_id,
        domain=domain,
        language=language,
        text=text,
        spans=spans,
        notes=notes,
    )


# ---------------------------------------------------------------------------
# Domain 1: en_prose (34 synthetic English notes/emails/meeting summaries)
# ---------------------------------------------------------------------------

_EN_PROSE_CASES: tuple[SpanGoldCase, ...] = (
    _case(
        "en_01_email_intro",
        "en_prose",
        "en",
        "Hi ⟦PERSON|Elena Vance⟧, please send the signed memo to ⟦EMAIL|elena.vance@example.com⟧ before ⟦DATE|2026-04-18⟧.",
        "Salutation, email, ISO date",
    ),
    _case(
        "en_02_meeting_summary",
        "en_prose",
        "en",
        "Meeting notes from ⟦DATE|2026-05-03⟧: ⟦PERSON|Marcus Lind⟧ and ⟦PERSON|Hannah Brooks⟧ reviewed Q2 roadmap with ⟦ORG|Bluewater Systems⟧.",
        "Multi-person meeting note + descriptive org",
    ),
    _case(
        "en_03_exec_brief",
        "en_prose",
        "en",
        "Prepared for CFO ⟦PERSON|David Chen⟧: ⟦ORG|Northbridge Holdings LLC⟧ approved a ⟦AMOUNT|$185,000⟧ allocation for the offsite in ⟦LOC|Austin⟧.",
        "Role-labeled person, LLC org, USD amount, preposition LOC",
    ),
    _case(
        "en_04_phone_contact",
        "en_prose",
        "en",
        "Contact: ⟦PERSON|Claire Moreau⟧ at ⟦PHONE|+1 (555) 234-5678⟧ or ⟦EMAIL|c.moreau@northwind.example⟧ regarding the contract.",
        "Contact label, US phone, RFC-2606 email",
    ),
    _case(
        "en_05_honorific_doctor",
        "en_prose",
        "en",
        "⟦PERSON|Dr. Iris Lindstrom⟧ presented the research findings at ⟦ORG|Oakridge Labs⟧ in ⟦LOC|Boston⟧.",
        "Honorific person, Labs org, city LOC",
    ),
    _case(
        "en_06_street_address",
        "en_prose",
        "en",
        "Please ship the hardware kit to ⟦LOC|Maple Street 42⟧ for ⟦PERSON|Owen Callaghan⟧ before ⟦DATE|2026-06-10⟧.",
        "Street+number address, person, ISO date",
    ),
    _case(
        "en_07_title_anchored",
        "en_prose",
        "en",
        "⟦PERSON|Nadia Okafor⟧, VP Engineering, confirmed that ⟦ORG|Harborview Solutions Corp.⟧ will pay ⟦AMOUNT|EUR 42,500⟧ on ⟦DATE|2026-07-01⟧.",
        "Person before title, Corp org, EUR amount, date",
    ),
    _case(
        "en_08_email_anchored_person",
        "en_prose",
        "en",
        "Assign the audit ticket to ⟦PERSON|Jonas Richter⟧ (⟦EMAIL|jonas.richter@example.org⟧) and copy ⟦EMAIL|audit-desk@example.org⟧.",
        "Person before parenthesized email + second email",
    ),
    _case(
        "en_09_ratio_not_amount",
        "en_prose",
        "en",
        "⟦PERSON|Tessa Koster⟧ noted our net retention is 114% with a 3.5x multiple and gross margin of 72% on ⟦AMOUNT|$2.4M⟧ revenue.",
        "Percentages and multiples must NOT be masked; currency amount IS masked",
    ),
    _case(
        "en_10_uk_phone_gbp",
        "en_prose",
        "en",
        "Dear ⟦PERSON|Gideon Mercer⟧, call our desk on ⟦PHONE|+44 20 7946 0958⟧ to confirm the ⟦AMOUNT|£8,750⟧ retainer for ⟦ORG|Silverleaf Advisory⟧.",
        "UK drama-range phone, GBP amount, Advisory org",
    ),
    _case(
        "en_11_project_codename",
        "en_prose",
        "en",
        "Under ⟦ORG|Project Cobalt⟧, ⟦PERSON|Liam Callahan⟧ relocated from ⟦LOC|Dublin⟧ to ⟦LOC|Zurich⟧ on ⟦DATE|2026-02-14⟧.",
        "Project codename ORG, relocated from/to LOCs",
    ),
    _case(
        "en_12_company_label",
        "en_prose",
        "en",
        "Company: ⟦ORG|Pinecrest Ventures⟧\nClient: ⟦PERSON|Vera Novak⟧\nPhone: ⟦PHONE|(555) 890-1234⟧",
        "Structured labeled header block",
    ),
    _case(
        "en_13_prose_date_honest",
        "en_prose",
        "en",
        "⟦PERSON|Caleb Sterling⟧ scheduled the quarterly review for ⟦DATE|April 15, 2026⟧ at ⟦ORG|Clearwater Analytics⟧.",
        "Honest test: natural-language English date (non-ISO)",
    ),
    _case(
        "en_14_bare_city_honest",
        "en_prose",
        "en",
        "⟦LOC|Seattle⟧ weather delayed ⟦PERSON|Maya Vance⟧ on her way to ⟦ORG|Riverbend Technologies⟧.",
        "Honest test: sentence-initial unanchored city name",
    ),
    _case(
        "en_15_multi_recipients",
        "en_prose",
        "en",
        "Hello ⟦PERSON|Prof. Arthur Pendelton⟧, please loop in ⟦PERSON|Dorian Solis⟧ and ⟦PERSON|Kira Holm⟧ ahead of the ⟦DATE|2026-08-22⟧ board call.",
        "Professor honorific + two plain names",
    ),
    _case(
        "en_16_chf_invoice",
        "en_prose",
        "en",
        "Vendor: ⟦ORG|Meadowbrook Industries⟧ billed ⟦AMOUNT|CHF 19,200⟧ to ⟦EMAIL|ap-team@example.net⟧ due ⟦DATE|2026-09-30⟧.",
        "Vendor label, CHF currency, email, ISO date",
    ),
    _case(
        "en_17_tech_prepositions_fp",
        "en_prose",
        "en",
        "The frontend team built the view in React, deployed in Docker, and tracked tickets in Linear for ⟦PERSON|Devon Brooks⟧.",
        "Tech platforms after 'in' must NOT be masked as LOC",
    ),
    _case(
        "en_18_initials_person",
        "en_prose",
        "en",
        "Please forward the draft to ⟦PERSON|J.R. Halvorsen⟧ at ⟦EMAIL|jr.halvorsen@example.com⟧ before Friday.",
        "Multi-initial person name + email",
    ),
    _case(
        "en_19_travel_itinerary",
        "en_prose",
        "en",
        "Flight to ⟦LOC|Lisbon⟧ confirmed for ⟦PERSON|Freya Lind⟧ on ⟦DATE|2026-10-05⟧; hotel allowance is ⟦AMOUNT|EUR 640⟧.",
        "Travel preposition LOC, person, date, amount",
    ),
    _case(
        "en_20_hr_onboarding",
        "en_prose",
        "en",
        "Employee: ⟦PERSON|Rowan Takahashi⟧\nEmployer: ⟦ORG|Redwood Dynamics⟧\nStart date: ⟦DATE|2026-03-01⟧\nBase package: ⟦AMOUNT|$142,000⟧",
        "HR onboarding summary",
    ),
    _case(
        "en_21_office_location",
        "en_prose",
        "en",
        "Our regional hub is based in ⟦LOC|Copenhagen⟧ and led by ⟦PERSON|Sora Park⟧, Director of Operations.",
        "based in LOC + person before Director title",
    ),
    _case(
        "en_22_support_ticket",
        "en_prose",
        "en",
        "Sender: ⟦PERSON|Milan Krell⟧ (⟦EMAIL|milan.krell@support-demo.example⟧) reported an issue from ⟦PHONE|+49 30 5550 1234⟧.",
        "Support ticket with German phone",
    ),
    _case(
        "en_23_contract_renewal",
        "en_prose",
        "en",
        "⟦ORG|Summitcrest Group⟧ proposed renewing the annual license at ⟦AMOUNT|USD 95k⟧ effective ⟦DATE|2026-11-01⟧ with a 10% early-pay discount.",
        "Compact USD k amount + percentage FP guard",
    ),
    _case(
        "en_24_street_avenue",
        "en_prose",
        "en",
        "Deliver legal notices to ⟦ORG|Briarwood Enterprises Inc.⟧ at ⟦LOC|Oak Avenue 118⟧, Attn: ⟦PERSON|Ms. Lina Sorensen⟧.",
        "Avenue street address + Inc. org + Ms. honorific",
    ),
    _case(
        "en_25_founder_note",
        "en_prose",
        "en",
        "Founder ⟦PERSON|Theo Alverez⟧ met investors in ⟦LOC|London⟧ to discuss a ⟦AMOUNT|$4.5M⟧ seed extension.",
        "Founder label, city LOC, $M amount",
    ),
    _case(
        "en_26_board_memo",
        "en_prose",
        "en",
        "Author: ⟦PERSON|Elise Richter⟧\nSubject: Q4 budget for ⟦ORG|Suncrest Consulting Ltd.⟧\nTarget spend: ⟦AMOUNT|€310,000⟧ by ⟦DATE|2026-12-15⟧.",
        "Author label, Ltd. org, Euro symbol amount",
    ),
    _case(
        "en_27_short_chat_reply",
        "en_prose",
        "en",
        "Thanks ⟦PERSON|Noah Mercer⟧, I updated the sheet and shared it with ⟦EMAIL|noah.mercer@example.com⟧.",
        "Short conversational email",
    ),
    _case(
        "en_28_legal_escalation",
        "en_prose",
        "en",
        "Recipient: ⟦PERSON|Mr. Patrick O'Connor⟧\nPlease review the settlement of ⟦AMOUNT|GBP 27,500⟧ with ⟦ORG|Cedarline Logistics Ltd⟧ today.",
        "Honest test: apostrophe surname O'Connor + period-optional Ltd",
    ),
    _case(
        "en_29_offsite_plan",
        "en_prose",
        "en",
        "We booked the engineering offsite in ⟦LOC|Barcelona⟧ from ⟦DATE|2026-09-14⟧ to ⟦DATE|2026-09-17⟧ for ⟦ORG|Bluewater Systems Inc.⟧.",
        "Date range + offsite in LOC + Inc. org",
    ),
    _case(
        "en_30_relocation_note",
        "en_prose",
        "en",
        "⟦PERSON|Hannah Brooks⟧ is moving to ⟦LOC|Toronto⟧ next quarter; her new work mail is ⟦EMAIL|hannah.b@maple-demo.example⟧.",
        "moving to LOC + person + email",
    ),
    _case(
        "en_31_vendor_contact",
        "en_prose",
        "en",
        "Lead deal contact: ⟦PERSON|D.M. Lindstrom⟧ from ⟦ORG|Alder Creek Partners⟧; direct line ⟦PHONE|+1-555-345-6789⟧.",
        "Lead deal contact with initials + Partners org + phone",
    ),
    _case(
        "en_32_quarterly_payout",
        "en_prose",
        "en",
        "Manager: ⟦PERSON|Kira Holm⟧ approved the bonus pool of ⟦AMOUNT|$62,400⟧ on ⟦DATE|2026-01-30⟧.",
        "Manager label + USD amount + ISO date",
    ),
    _case(
        "en_33_clean_product_update",
        "en_prose",
        "en",
        "Release notes for v3.4: improved query caching by 28%, reduced cold-start time to 140ms, and updated icons in Chrome and Safari.",
        "Clean negative English prose with percentages and browser names",
    ),
    _case(
        "en_34_clean_architecture_note",
        "en_prose",
        "en",
        "Store session state in Redis, keep audit logs in SQLite, and run integration tests in GitHub Actions before merging to main.",
        "Clean negative English engineering note with tech names after 'in'",
    ),
)


# ---------------------------------------------------------------------------
# Domain 2: nl_prose (34 synthetic Dutch notes/invoices/HR)
# ---------------------------------------------------------------------------

_NL_PROSE_CASES: tuple[SpanGoldCase, ...] = (
    _case(
        "nl_01_salutation_tussenvoegsel",
        "nl_prose",
        "nl",
        "Beste ⟦PERSON|Sophie van den Berg⟧, kun je de factuur mailen naar ⟦EMAIL|sophie.vdberg@polder-demo.example⟧ voor ⟦DATE|2026-04-20⟧?",
        "Dutch salutation with 'van den' tussenvoegsel",
    ),
    _case(
        "nl_02_hr_bsn_iban",
        "nl_prose",
        "nl",
        "Werknemer ⟦PERSON|Pieter de Vries⟧ (BSN: ⟦NATIONAL_ID|123456782⟧) ontvangt salaris op IBAN ⟦IBAN|NL13 TEST 0123 4567 89⟧.",
        "Dutch HR note with 'de' surname, 11-proef BSN, MOD-97 NL IBAN",
    ),
    _case(
        "nl_03_invoice_bv",
        "nl_prose",
        "nl",
        "Factuur van ⟦ORG|Polder Energy B.V.⟧ voor ⟦AMOUNT|EUR 3,450⟧; graag overmaken op ⟦IBAN|NL97DEMO0004567891⟧ voor ⟦DATE|2026-05-15⟧.",
        "B.V. org, EUR amount, compact NL IBAN, ISO date",
    ),
    _case(
        "nl_04_phone_mobile",
        "nl_prose",
        "nl",
        "Bel ⟦PERSON|Bram van der Meer⟧ op ⟦PHONE|+31 6 1234 5678⟧ of ⟦PHONE|06-87654321⟧ voor het overleg bij ⟦ORG|Kustlijn Robotics BV⟧.",
        "Dutch +31 6 and domestic 06 mobile phones + BV without dots",
    ),
    _case(
        "nl_05_dutch_password",
        "nl_prose",
        "nl",
        "Voor het portaal van ⟦ORG|Noordzee Logistics B.V.⟧ is het tijdelijke wachtwoord: ⟦SECRET|Polder!Kluis2026⟧.",
        "Dutch 'wachtwoord:' secret label + B.V. org",
    ),
    _case(
        "nl_06_street_postcode_city",
        "nl_prose",
        "nl",
        "Kantooradres: ⟦LOC|Keizersgracht 120⟧, ⟦LOC|1015 CJ Amsterdam⟧. Contactpersoon is ⟦PERSON|Lotte Bakker⟧.",
        "Dutch street+number and postcode+city",
    ),
    _case(
        "nl_07_honorific_initials",
        "nl_prose",
        "nl",
        "Geachte ⟦PERSON|Dhr. J.P. van den Broek⟧, wij bevestigen de afspraak op ⟦DATE|2026-06-02⟧ in ⟦LOC|Utrecht⟧.",
        "Dhr. honorific + initials + tussenvoegsel + city",
    ),
    _case(
        "nl_08_mevr_salutation",
        "nl_prose",
        "nl",
        "Hallo ⟦PERSON|Mevr. A. de Groot⟧, uw dossier is gekoppeld aan ⟦EMAIL|a.degroot@example.org⟧ en telefoon ⟦PHONE|020-5550199⟧.",
        "Mevr. honorific + domestic landline",
    ),
    _case(
        "nl_09_bsn_dotted",
        "nl_prose",
        "nl",
        "Burgerservicenummer: ⟦NATIONAL_ID|1112.22.333⟧ behoort bij ⟦PERSON|Daan Visser⟧, woonachtig in ⟦LOC|Rotterdam⟧.",
        "Labeled burgerservicenummer with dot separators",
    ),
    _case(
        "nl_10_dutch_otp",
        "nl_prose",
        "nl",
        "Uw verificatiecode is ⟦SECRET|482910⟧. Deel deze code nooit met ⟦EMAIL|support@bank-demo.example⟧.",
        "Dutch verificatiecode OTP + email",
    ),
    _case(
        "nl_11_dutch_prose_date_honest",
        "nl_prose",
        "nl",
        "⟦PERSON|Anouk Jansen⟧ stuurt het jaarverslag van ⟦ORG|Silverleaf Advisory B.V.⟧ op ⟦DATE|12 mei 2026⟧.",
        "Honest test: Dutch prose date '12 mei 2026'",
    ),
    _case(
        "nl_12_dutch_euro_comma_honest",
        "nl_prose",
        "nl",
        "De kwartaalbonus voor ⟦PERSON|Koen Mulder⟧ bedraagt ⟦AMOUNT|€ 2.450,00⟧ per ⟦DATE|2026-03-31⟧.",
        "Honest test: Dutch dot-thousands comma-decimal Euro format",
    ),
    _case(
        "nl_13_postcode_labeled",
        "nl_prose",
        "nl",
        "Verzendgegevens: postcode: ⟦LOC|3511 LX⟧, straat ⟦LOC|Oudegracht 84⟧, t.a.v. ⟦PERSON|Sanne de Jong⟧.",
        "Labeled Dutch postcode + street address",
    ),
    _case(
        "nl_14_standalone_bsn_hr",
        "nl_prose",
        "nl",
        "Loonstrook ⟦DATE|2026-04-30⟧ voor ⟦PERSON|Willem van Dijk⟧, nummer ⟦NATIONAL_ID|204819209⟧, uitkering ⟦AMOUNT|EUR 4,120⟧.",
        "Standalone 9-digit 11-proef BSN in Dutch HR text",
    ),
    _case(
        "nl_15_kvk_not_bsn",
        "nl_prose",
        "nl",
        "⟦ORG|Waterland Systems B.V.⟧ (KvK: 123456782) heeft kantoor in ⟦LOC|Eindhoven⟧ en mailt via ⟦EMAIL|info@waterland.example⟧.",
        "KvK prefix before 11-proef-valid number MUST NOT be masked as NATIONAL_ID",
    ),
    _case(
        "nl_16_factuur_prefix_not_bsn",
        "nl_prose",
        "nl",
        "Betreft factuurnummer 123456782 voor ⟦ORG|Deltawerk Solutions BV⟧; bedrag ⟦AMOUNT|EUR 1,890⟧.",
        "Dutch factuur prefix before 9-digit number (honest check of prefix guard)",
    ),
    _case(
        "nl_17_tax_holding_note",
        "nl_prose",
        "nl",
        "Belastingadvies voor ⟦PERSON|Mila Vermeer⟧ bij ⟦ORG|Vermeer Holding B.V.⟧: dividend naar ⟦IBAN|NL34 MOCK 0987 6543 21⟧.",
        "Dutch holding B.V. + spaced NL IBAN",
    ),
    _case(
        "nl_18_international_nl_phone",
        "nl_prose",
        "nl",
        "Hoi ⟦PERSON|Tessa Koster⟧, ik ben bereikbaar op ⟦PHONE|+31 (0)6 5550 1234⟧ vanuit ⟦LOC|Haarlem⟧.",
        "+31 (0)6 phone format + city",
    ),
    _case(
        "nl_19_tussenvoegsel_in_t",
        "nl_prose",
        "nl",
        "Beste ⟦PERSON|Jan in 't Veld⟧, graag akkoord voor de overdracht van ⟦AMOUNT|EUR 12,500⟧ naar ⟦IBAN|NL69BANK0112233445⟧.",
        "Dutch 'in 't' tussenvoegsel + EUR + NL IBAN",
    ),
    _case(
        "nl_20_tussenvoegsel_op_de",
        "nl_prose",
        "nl",
        "Overleg met ⟦PERSON|Anneke op de Dijk⟧ over de verhuizing naar ⟦LOC|Herengracht 210A⟧ op ⟦DATE|2026-08-01⟧.",
        "Dutch 'op de' tussenvoegsel + street with house letter",
    ),
    _case(
        "nl_21_bevestigingscode",
        "nl_prose",
        "nl",
        "Je bevestigingscode voor inloggen is ⟦SECRET|739 204⟧; stuur vragen naar ⟦EMAIL|helpdesk@portal-nl.example⟧.",
        "Dutch bevestigingscode with space separator",
    ),
    _case(
        "nl_22_inlogcode_reverse",
        "nl_prose",
        "nl",
        "⟦SECRET|618492⟧ is je inlogcode voor het salarisportaal van ⟦ORG|Rijnmond Energy BV⟧.",
        "Reverse Dutch inlogcode OTP + BV org",
    ),
    _case(
        "nl_23_nv_company",
        "nl_prose",
        "nl",
        "⟦ORG|Koninklijke Kust N.V.⟧ betaalt ⟦AMOUNT|EUR 85,000⟧ op ⟦IBAN|NL18 TEST 0555 6667 77⟧ voor ⟦DATE|2026-09-01⟧.",
        "Dutch N.V. org + spaced NL IBAN",
    ),
    _case(
        "nl_24_meeting_multiple_nl",
        "nl_prose",
        "nl",
        "Aanwezig op ⟦DATE|2026-07-12⟧: ⟦PERSON|Bram van der Meer⟧, ⟦PERSON|Sophie van den Berg⟧ en ⟦PERSON|Pieter de Vries⟧.",
        "Three Dutch names with tussenvoegsels",
    ),
    _case(
        "nl_25_street_laan",
        "nl_prose",
        "nl",
        "Bezoekadres ⟦ORG|Binnenstad Advisory BV⟧: ⟦LOC|Vondellaan 14-2⟧, ⟦LOC|2513 AB Den Haag⟧.",
        "Dutch -laan street + postcode with multi-word city Den Haag",
    ),
    _case(
        "nl_26_wachtwoord_quoted",
        "nl_prose",
        "nl",
        'Notitie beheer: wifi_wachtwoord="⟦SECRET|Gracht#99Brug!⟧" voor de vergaderruimte in ⟦LOC|Delft⟧.',
        "Prefixed Dutch wachtwoord + city",
    ),
    _case(
        "nl_27_bsn_dashed",
        "nl_prose",
        "nl",
        "Aanvraag voor ⟦PERSON|Lotte Bakker⟧ met BSN-nummer ⟦NATIONAL_ID|3141-59-265⟧ en mail ⟦EMAIL|lotte.bakker@example.com⟧.",
        "BSN-nummer with hyphens",
    ),
    _case(
        "nl_28_phone_area_parens",
        "nl_prose",
        "nl",
        "Klantenservice ⟦ORG|Polder Cloud Systems⟧ is bereikbaar via ⟦PHONE|(030) 555-1234⟧ op werkdagen.",
        "Domestic Dutch (030) phone + Systems org",
    ),
    _case(
        "nl_29_hr_salary_percentage",
        "nl_prose",
        "nl",
        "⟦PERSON|Daan Visser⟧ krijgt 6% salarisverhoging bovenop ⟦AMOUNT|EUR 5,800⟧ per maand vanaf ⟦DATE|2026-10-01⟧.",
        "Percentage preserved, EUR amount masked",
    ),
    _case(
        "nl_30_iban_belgium_nl",
        "nl_prose",
        "nl",
        "Belgische leverancier ⟦ORG|Schelde Logistics BV⟧ gebruikt ⟦IBAN|BE62 5100 0754 7061⟧ en ⟦EMAIL|facturen@schelde.example⟧.",
        "Dutch text with BE IBAN",
    ),
    _case(
        "nl_31_lieve_salutation",
        "nl_prose",
        "nl",
        "Lieve ⟦PERSON|Anouk Jansen⟧, vergeet niet om ⟦PHONE|+31 6 5550 9876⟧ te bellen vanuit ⟦LOC|Groningen⟧.",
        "Informal Dutch 'Lieve' salutation + phone + city",
    ),
    _case(
        "nl_32_stichting_honest",
        "nl_prose",
        "nl",
        "Subsidieaanvraag ingediend bij ⟦ORG|Stichting Groene Energie⟧ door ⟦PERSON|Willem van Dijk⟧ op ⟦DATE|2026-11-18⟧.",
        "Honest test: Dutch 'Stichting ...' org without BV/NV suffix",
    ),
    _case(
        "nl_33_clean_dutch_note",
        "nl_prose",
        "nl",
        "De nieuwe versie verwerkt bestanden 35% sneller en gebruikt minder geheugen tijdens het opslaan van lokale notities.",
        "Clean negative Dutch note (zero PII)",
    ),
    _case(
        "nl_34_clean_dutch_recipe",
        "nl_prose",
        "nl",
        "Verwarm de oven op 180 graden, meng 250 gram bloem met een snufje zout en bak het brood 40 minuten goudbruin.",
        "Clean negative Dutch prose with numbers/units (zero PII)",
    ),
)


# ---------------------------------------------------------------------------
# Domain 3: code_config (36 synthetic code/YAML/JSON/env snippets + FP traps)
# ---------------------------------------------------------------------------

_CODE_CONFIG_CASES: tuple[SpanGoldCase, ...] = (
    _case(
        "code_01_env_db_password",
        "code_config",
        "code",
        "DB_PASSWORD=⟦SECRET|Tr0ub4dor&3!Synth⟧\nDB_HOST=db.internal.example\nDB_PORT=5432",
        "Prefixed DB_PASSWORD unquoted",
    ),
    _case(
        "code_02_env_smtp_stripe",
        "code_config",
        "code",
        'SMTP_PASSWORD="⟦SECRET|smtpPass#9921Synth⟧"\nSTRIPE_KEY="⟦SECRET|' + "sk_" + 'live_syntheticKey001122334455⟧"',
        "SMTP_PASSWORD + STRIPE_KEY with Stripe live-like prefix",
    ),
    _case(
        "code_03_env_api_token_underscore",
        "code_config",
        "code",
        "_DB_PASSWORD=⟦SECRET|LeadUnder#8877Synth⟧\nAPI_TOKEN=⟦SECRET|tok_synthAlpha99887766⟧",
        "Leading-underscore _DB_PASSWORD and API_TOKEN",
    ),
    _case(
        "code_04_client_secret_json",
        "code_config",
        "code",
        '{"MY_CLIENT_SECRET": "⟦SECRET|cs_synth_778899aabbccdd⟧", "timeout_ms": 3000}',
        "JSON prefixed MY_CLIENT_SECRET",
    ),
    _case(
        "code_05_yaml_secrets",
        "code_config",
        "code",
        "service:\n  jwt_secret: ⟦SECRET|jwtS3cret!Synth2026⟧\n  webhook_secret: ⟦SECRET|" + "wh" + "sec_syntheticWebhook9988776655⟧\n  retries: 3",
        "YAML jwt_secret and whsec_ webhook_secret",
    ),
    _case(
        "code_06_bearer_jwt",
        "code_config",
        "code",
        "Authorization: Bearer ⟦SECRET|eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aF91c2VyIn0.synthSig998877665544⟧",
        "Bearer header with JWT token",
    ),
    _case(
        "code_07_basic_auth_header",
        "code_config",
        "code",
        "Authorization: Basic ⟦SECRET|c3ludGhfdXNlcjpTeW50aFBhc3MxMjM=⟧",
        "HTTP Basic auth header",
    ),
    _case(
        "code_08_github_tokens",
        "code_config",
        "code",
        'export GH_PAT="⟦SECRET|' + "gh" + 'p_syntheticTokenAlphaBeta1234567890⟧"\nexport FINE_PAT="⟦SECRET|' + "github_" + 'pat_11SYNTHETIC0123456789abcdef⟧"',
        "GitHub ghp_ and github_pat_ tokens",
    ),
    _case(
        "code_09_slack_tokens",
        "code_config",
        "code",
        'bot_token = "⟦SECRET|' + "xox" + 'b-1111111111-2222222222-syntheticSlackTok99⟧"\napp_token = "⟦SECRET|' + "xa" + 'pp-1-A0123456789-syntheticAppTok9988⟧"',
        "Slack xoxb- and xapp- tokens",
    ),
    _case(
        "code_10_openai_aws_tokens",
        "code_config",
        "code",
        'const llmKey = "⟦SECRET|' + "sk-" + 'proj-syntheticTestKey99887766554433⟧";\nconst awsId = "⟦SECRET|' + "AK" + 'IAIOSFODNN7EXAMPLE⟧";',
        "TypeScript sk-proj- and AWS AKIA example key",
    ),
    _case(
        "code_11_gitlab_npm_hf",
        "code_config",
        "code",
        "gl=⟦SECRET|" + "gl" + "pat-syntheticGitlab998877⟧\nnpm=⟦SECRET|" + "np" + "m_syntheticNpmToken1234567890abcd⟧\nhf=⟦SECRET|" + "h" + "f_syntheticHfToken1234567890abcdef⟧",
        "GitLab, npm, and HuggingFace tokens",
    ),
    _case(
        "code_12_google_api_key",
        "code_config",
        "code",
        'GOOGLE_MAPS_API_KEY="⟦SECRET|' + "AI" + 'zaSySyntheticTestKey0123456789abcdefg⟧"',
        "Google AIza API key",
    ),
    _case(
        "code_13_pem_private_key",
        "code_config",
        "code",
        "key_pem = '''⟦SECRET|-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\n-----END PRIVATE KEY-----⟧'''",
        "PEM private key block",
    ),
    _case(
        "code_14_url_userinfo_and_query",
        "code_config",
        "code",
        "dsn = 'https://⟦SECRET|svc_user:SynthPass!42⟧@db.example.com/prod?api_key=⟦SECRET|synthKey_9876543210⟧'",
        "URL with both RFC-3986 valid userinfo credentials and sensitive query param",
    ),
    _case(
        "code_15_url_fragment_token",
        "code_config",
        "code",
        "callback = 'https://app.example.com/#/oauth?access_token=⟦SECRET|synthOAuthTok_9988776655⟧&state=ok'",
        "SPA URL fragment access_token",
    ),
    _case(
        "code_16_percent_encoded_secret",
        "code_config",
        "code",
        "encoded_param = '⟦SECRET|sk%2Dproj%2DsyntheticTestKey9988776655⟧'",
        "Standalone percent-encoded provider secret",
    ),
    _case(
        "code_17_slack_webhook_url",
        "code_config",
        "code",
        'webhook = "⟦SECRET|https://hooks.' + 'slack.com/services/T00000000/B00000000/SYNTHETICWEBHOOK123456⟧"',
        "Slack incoming webhook URL",
    ),
    _case(
        "code_18_redis_auth_token",
        "code_config",
        "code",
        "REDIS_AUTH_TOKEN=⟦SECRET|rAuth_9988776655443322⟧\nCACHE_TTL=600",
        "Prefixed REDIS_AUTH_TOKEN + integer setting",
    ),
    _case(
        "code_19_python_signing_key",
        "code_config",
        "code",
        'SIGNING_KEY = "⟦SECRET|sigKey!Synth99887766⟧"\nALGORITHM = "HS256"',
        "SIGNING_KEY assignment in Python",
    ),
    _case(
        "code_20_camel_api_key",
        "code_config",
        "code",
        '{"apiKey": "⟦SECRET|ak_synthCamelCase99887766⟧", "region": "eu-west-1"}',
        "JSON camelCase apiKey",
    ),
    _case(
        "code_21_fp_primary_foreign_key",
        "code_config",
        "code",
        'primary_key = "user_account_id"\nforeign_key = "workspace_ref_id"\nsort_key = "created_at_desc"\ncache_key = "lookup_table_v2"',
        "FP trap: non-secret *_key assignments (0 spans expected)",
    ),
    _case(
        "code_22_fp_max_tokens_and_type",
        "code_config",
        "code",
        'max_tokens = 4096\ntoken_type = "bearer"\nnext_token = "cursor_page_0042"\npage_token = "offset_token_abc123"\ndesign_token = "color_surface_dark"',
        "FP trap: non-secret token settings (0 spans expected)",
    ),
    _case(
        "code_23_fp_env_lookup_python",
        "code_config",
        "code",
        'db_password = os.environ.get("DB_PASSWORD")\napi_key = settings.api_key\nclient_secret = config.client_secret',
        "FP trap: env/settings lookups are code expressions, NOT secrets (0 spans expected)",
    ),
    _case(
        "code_24_fp_yaml_env_interpolation",
        "code_config",
        "code",
        "env:\n  DB_PASSWORD: ${DB_PASSWORD}\n  API_TOKEN: $API_TOKEN\n  CLIENT_SECRET: ${CLIENT_SECRET}",
        "FP trap: YAML shell-var interpolations (0 spans expected)",
    ),
    _case(
        "code_25_fp_inline_braces_env",
        "code_config",
        "code",
        "{DB_PASSWORD: ${DB_PASSWORD}, STRIPE_KEY: ${STRIPE_KEY}}",
        "FP trap: inline brace object with ${VAR} interpolation (0 spans expected)",
    ),
    _case(
        "code_26_fp_null_bool_redacted",
        "code_config",
        "code",
        'password: null\napi_key: false\nsecret_key: "[SECRET_REDACTED]"\nauth_token: none\nclient_secret: required',
        "FP trap: null/bool/non-secret words and already-redacted placeholder (0 spans expected)",
    ),
    _case(
        "code_27_fp_numeric_versions_ports",
        "code_config",
        "code",
        'version = "2.14.3"\nport = 8080\nworker_count = 4\ntimeout_seconds = 30.5\nmax_retries = 5',
        "FP trap: harmless version strings and numeric config (0 spans expected)",
    ),
    _case(
        "code_28_fp_redis_and_route_keys",
        "code_config",
        "code",
        'redis_key = "metrics:daily:requests"\npartition_key = "tenant_shard_04"\nidempotency_key = "req_batch_summary"\npublic_key = "ed25519_verify_label"',
        "FP trap: redis/partition/idempotency/public keys (0 spans expected)",
    ),
    _case(
        "code_29_fp_ts_interface",
        "code_config",
        "code",
        "interface AuthConfig {\n  readonly token_type: string;\n  readonly max_tokens: number;\n  readonly cache_key: string;\n}",
        "FP trap: TypeScript interface with safe fields (0 spans expected)",
    ),
    _case(
        "code_30_fp_python_function",
        "code_config",
        "code",
        "def load_runtime_settings(settings):\n    return {\n        'db_password': settings.db_password,\n        'api_token': os.getenv('API_TOKEN'),\n    }",
        "FP trap: Python dict referencing settings.db_password and os.getenv (0 spans expected)",
    ),
    _case(
        "code_31_mixed_real_and_fp",
        "code_config",
        "code",
        'primary_key = "order_uuid"\nmax_tokens = 2048\nDB_PASSWORD = "⟦SECRET|LiveProd#Pass9911⟧"\nfallback = settings.db_password',
        "Mixed: real DB_PASSWORD caught while primary_key/max_tokens/settings.db_password ignored",
    ),
    _case(
        "code_32_mixed_env_and_secret",
        "code_config",
        "code",
        'cache_key = "user_prefs_v1"\nOAUTH_CLIENT_SECRET="⟦SECRET|ocs_synthSecret_88776655⟧"\npage_token="next_cursor_99"',
        "Mixed: OAUTH_CLIENT_SECRET caught, cache_key & page_token ignored",
    ),
    _case(
        "code_33_stripe_test_key",
        "code_config",
        "code",
        'stripe_webhook = "⟦SECRET|rk_test_syntheticRestricted99887766⟧"',
        "Restricted Stripe-like rk_test_ token",
    ),
    _case(
        "code_34_telegram_bot_token",
        "code_config",
        "code",
        'BOT_ENDPOINT = "https://api.example.com/⟦SECRET|bot123456789:SYNTHETIC_TELEGRAM_TOKEN_0123456789abcdef⟧/getMe"',
        "Telegram-style bot token inside RFC-2606 URL",
    ),
    _case(
        "code_35_fp_short_non_secret_word",
        "code_config",
        "code",
        "password = changed\napi_token = rotated\nsecret_key = disabled",
        "FP trap: non-secret status words (0 spans expected)",
    ),
    _case(
        "code_36_fp_clean_dockerfile",
        "code_config",
        "code",
        "FROM python:3.12-slim\nWORKDIR /app\nCOPY pyproject.toml .\nRUN python3 -m unittest discover -s tests",
        "Clean negative Dockerfile (0 spans expected)",
    ),
)


# ---------------------------------------------------------------------------
# Domain 4: financial_ids (32 synthetic IBANs, Luhn cards, BSNs/SSNs + traps)
# ---------------------------------------------------------------------------

_FINANCIAL_IDS_CASES: tuple[SpanGoldCase, ...] = (
    _case(
        "fin_01_iban_nl_spaced",
        "financial_ids",
        "en",
        "Wire settlement to account ⟦IBAN|NL13 TEST 0123 4567 89⟧ before closing.",
        "MOD-97 valid spaced NL IBAN",
    ),
    _case(
        "fin_02_iban_nl_compact",
        "financial_ids",
        "en",
        "Primary payout IBAN: ⟦IBAN|NL97DEMO0004567891⟧.",
        "MOD-97 valid compact NL IBAN",
    ),
    _case(
        "fin_03_iban_de_spaced",
        "financial_ids",
        "en",
        "German treasury account ⟦IBAN|DE89 3704 0044 0532 0130 00⟧ confirmed.",
        "Standard ISO DE test IBAN spaced",
    ),
    _case(
        "fin_04_iban_de_compact",
        "financial_ids",
        "en",
        "Secondary clearing account: ⟦IBAN|DE44500105175407324931⟧.",
        "MOD-97 valid compact DE IBAN",
    ),
    _case(
        "fin_05_iban_gb_spaced",
        "financial_ids",
        "en",
        "UK supplier IBAN ⟦IBAN|GB82 WEST 1234 5698 7654 32⟧ verified.",
        "Standard UK test IBAN spaced",
    ),
    _case(
        "fin_06_iban_gb_compact",
        "financial_ids",
        "en",
        "Refund destination: ⟦IBAN|GB14TEST60161331926819⟧.",
        "MOD-97 valid compact GB IBAN",
    ),
    _case(
        "fin_07_iban_fr_ch",
        "financial_ids",
        "en",
        "Transfer split between ⟦IBAN|FR14 2004 1010 0505 0001 3M02 606⟧ and ⟦IBAN|CH93 0076 2011 6238 5295 7⟧.",
        "MOD-97 valid FR and CH IBANs",
    ),
    _case(
        "fin_08_card_visa_spaced",
        "financial_ids",
        "en",
        "Corporate Visa on file: ⟦CARD|4111 1111 1111 1111⟧ (exp 08/29).",
        "Luhn-valid synthetic Visa spaced",
    ),
    _case(
        "fin_09_card_visa_hyphen",
        "financial_ids",
        "en",
        "Billing backup card ⟦CARD|4242-4242-4242-4242⟧ authorized.",
        "Luhn-valid synthetic Visa hyphenated",
    ),
    _case(
        "fin_10_card_visa_compact",
        "financial_ids",
        "en",
        "Card number: ⟦CARD|4532015112830366⟧ charged for subscription.",
        "Luhn-valid synthetic Visa compact",
    ),
    _case(
        "fin_11_card_mastercard",
        "financial_ids",
        "en",
        "Travel card ⟦CARD|5555 5555 5555 4444⟧ and backup ⟦CARD|5105 1051 0510 5100⟧.",
        "Two Luhn-valid synthetic Mastercards",
    ),
    _case(
        "fin_12_card_amex",
        "financial_ids",
        "en",
        "Executive Amex: ⟦CARD|3782 822463 10005⟧ for flight booking.",
        "Luhn-valid 15-digit Amex 4-6-5 grouping",
    ),
    _case(
        "fin_13_card_discover",
        "financial_ids",
        "en",
        "Merchant test card ⟦CARD|6011 1111 1111 1117⟧ succeeded.",
        "Luhn-valid synthetic Discover card",
    ),
    _case(
        "fin_14_us_ssn",
        "financial_ids",
        "en",
        "Tax form W-9 lists SSN ⟦NATIONAL_ID|123-45-6789⟧ for filing.",
        "Synthetic dashed US SSN",
    ),
    _case(
        "fin_15_us_ssn_pair",
        "financial_ids",
        "en",
        "Primary filer ⟦NATIONAL_ID|234-56-7890⟧ and co-filer ⟦NATIONAL_ID|345-67-8901⟧.",
        "Two synthetic US SSNs",
    ),
    _case(
        "fin_16_nl_bsn_labeled",
        "financial_ids",
        "nl",
        "Belastingformulier BSN: ⟦NATIONAL_ID|420198349⟧ ingediend.",
        "Labeled 11-proef synthetic BSN",
    ),
    _case(
        "fin_17_nl_bsn_standalone",
        "financial_ids",
        "en",
        "Taxpayer identifier ⟦NATIONAL_ID|512345673⟧ matched payroll ledger.",
        "Standalone 9-digit 11-proef synthetic BSN",
    ),
    _case(
        "fin_18_combined_fin_bundle",
        "financial_ids",
        "en",
        "Account ⟦IBAN|NL62 DEMO 0888 9990 01⟧, card ⟦CARD|5425 2334 3010 9903⟧, and ID ⟦NATIONAL_ID|623456783⟧.",
        "IBAN + CARD + NATIONAL_ID together",
    ),
    _case(
        "fin_19_iban_lowercase_spaced",
        "financial_ids",
        "en",
        "User typed lowercase iban ⟦IBAN|nl13 test 0123 4567 89⟧ in the note.",
        "Lowercase spaced IBAN must still be caught",
    ),
    _case(
        "fin_20_card_amex_second",
        "financial_ids",
        "en",
        "Expense card ⟦CARD|3714 496353 98431⟧ reconciled with ledger.",
        "Second Luhn-valid synthetic Amex",
    ),
    _case(
        "fin_21_fp_sku_fn101",
        "financial_ids",
        "en",
        "Warehouse stocked 120 units of SKU FN101EUSGBD1BNLX on aisle B4.",
        "FP trap: FN101EUSGBD1BNLX SKU must NOT match IBAN (0 spans expected)",
    ),
    _case(
        "fin_22_fp_sk_hynix_slug",
        "financial_ids",
        "en",
        "Benchmarked storage drive sk-hynix-nvme-ssd and sk-hynix-platinum-p41-2tb at 7 GB/s.",
        "FP trap: sk-hynix-nvme-ssd hardware slug must NOT match sk- secret (0 spans expected)",
    ),
    _case(
        "fin_23_fp_order_and_invoice_ids",
        "financial_ids",
        "en",
        "Order number: 4111111111111111 shipped via tracking id: 5555555555554444; invoice nr: 123456782.",
        "FP trap: order/tracking/invoice prefixes suppress card/BSN false positives (0 spans expected)",
    ),
    _case(
        "fin_24_fp_invalid_iban_checksum",
        "financial_ids",
        "en",
        "Placeholder code NL00TEST0123456789 and DE00370400440532013000 failed MOD-97 check.",
        "FP trap: invalid MOD-97 IBAN checksums must NOT be masked (0 spans expected)",
    ),
    _case(
        "fin_25_fp_invalid_luhn_card",
        "financial_ids",
        "en",
        "Corrupted serial 4111 1111 1111 1112 and 5555 5555 5555 4445 failed checksum verification.",
        "FP trap: invalid Luhn 16-digit numbers must NOT be masked (0 spans expected)",
    ),
    _case(
        "fin_26_fp_invalid_bsn_11proef",
        "financial_ids",
        "en",
        "Internal counter 123456789 and batch 987654321 are not valid national identifiers.",
        "FP trap: invalid 11-proef 9-digit numbers must NOT be masked (0 spans expected)",
    ),
    _case(
        "fin_27_fp_timestamps_and_commits",
        "financial_ids",
        "en",
        "Log entry epoch 1713191529 at 14:32:09.123 for commit 9e5da09a1b2c3d4e and PR #48219.",
        "FP trap: Unix timestamps, clock times, git SHAs, PR numbers (0 spans expected)",
    ),
    _case(
        "fin_28_fp_ipv4_rfc5737",
        "financial_ids",
        "en",
        "Firewall allowed RFC-5737 test hosts 192.0.2.44 and 198.51.100.12 on port 8443.",
        "FP trap: IPv4 addresses must NOT trigger PHONE (0 spans expected)",
    ),
    _case(
        "fin_29_fp_cve_and_ticket_ids",
        "financial_ids",
        "en",
        "Patched CVE-2026-12345 under ticket #734567893 and ref: 845678905.",
        "FP trap: CVE, ticket, and ref prefixes (0 spans expected)",
    ),
    _case(
        "fin_30_fp_hex_hash_nl_prefix",
        "financial_ids",
        "en",
        "Artifact digest ab12cd34ef5678901234567890abcdef and build tag NL-2026-Q4-RC1.",
        "FP trap: hex digests and build tags (0 spans expected)",
    ),
    _case(
        "fin_31_mixed_sku_and_real_iban",
        "financial_ids",
        "en",
        "SKU FN101EUSGBD1BNLX (drive sk-hynix-nvme-ssd) paid from ⟦IBAN|DE77 1001 0010 0123 4567 89⟧.",
        "Mixed: SKU and sk-hynix slug untouched, real DE IBAN caught",
    ),
    _case(
        "fin_32_mixed_order_and_real_card",
        "financial_ids",
        "en",
        "Order #4111111111111111 billed to card ⟦CARD|4000 0000 0000 0002⟧ for account ⟦NATIONAL_ID|901234564⟧.",
        "Mixed: order number ignored, real card and BSN caught",
    ),
)


# ---------------------------------------------------------------------------
# Domain 5: clinical_medical (32 synthetic medical/lab notes)
# ---------------------------------------------------------------------------

_CLINICAL_MEDICAL_CASES: tuple[SpanGoldCase, ...] = (
    _case(
        "clin_01_hba1c_patient",
        "clinical_medical",
        "en",
        "Patient: ⟦PERSON|Elena Vance⟧ (email ⟦EMAIL|elena.vance@clinic-demo.example⟧). Lab results on ⟦DATE|2026-04-10⟧: HbA1c 5.4%, fasting glucose 92 mg/dL.",
        "Preserves HbA1c & glucose measurements; catches PERSON, EMAIL & DATE",
    ),
    _case(
        "clin_02_bp_and_dosage",
        "clinical_medical",
        "en",
        "Patient: ⟦PERSON|Marcus Lind⟧, BSN: ⟦NATIONAL_ID|123456782⟧. BP 120/80 mmHg, heart rate 68 bpm, metformin 500 mg twice daily.",
        "Preserves BP/HR/dosage; catches PERSON & NATIONAL_ID",
    ),
    _case(
        "clin_03_nmol_and_tsh",
        "clinical_medical",
        "en",
        "Follow-up for ⟦PERSON|Claire Moreau⟧ at ⟦ORG|Stonebridge Medical Center⟧: vitamin D 42 nmol/L, TSH 2.4 mIU/L, levothyroxine 75 mcg daily.",
        "Preserves nmol/L, mIU/L, mcg; catches PERSON & Medical Center ORG",
    ),
    _case(
        "clin_04_lupus_panel",
        "clinical_medical",
        "en",
        "Patient: ⟦PERSON|Nadia Okafor⟧ (⟦PHONE|+1 (555) 412-8890⟧). Rheumatology lab panel ⟦DATE|2026-03-18⟧: anti-dsDNA 18 IU/mL, CRP 6.2 mg/L, prednisone 15 mg.",
        "Preserves lab units & dosages; catches PERSON, PHONE & DATE",
    ),
    _case(
        "clin_05_insulin_units",
        "clinical_medical",
        "en",
        "⟦PERSON|Dr. Iris Lindstrom⟧ adjusted insulin glargine 18 units at bedtime for ⟦PERSON|Owen Callaghan⟧ on ⟦DATE|2026-05-01⟧.",
        "Preserves insulin units; catches doctor, patient PERSON & DATE",
    ),
    _case(
        "clin_06_viral_load_9digit_guard",
        "clinical_medical",
        "en",
        "Patient: ⟦PERSON|David Chen⟧ (SSN ⟦NATIONAL_ID|123-45-6789⟧). Lab viral load 123456782 copies/mL on ⟦DATE|2026-04-02⟧.",
        "9-digit 11-proef number next to copies/mL MUST NOT be masked as NATIONAL_ID; real SSN & DATE ARE caught",
    ),
    _case(
        "clin_07_renal_egfr",
        "clinical_medical",
        "en",
        "Nephrology consult at ⟦ORG|University Clinic Delft⟧ for ⟦PERSON|Sophie van den Berg⟧: eGFR 84 mL/min/1.73m2, creatinine 0.9 mg/dL, UPCR 0.32 mg/mg.",
        "Preserves renal metrics; catches University Clinic ORG & PERSON",
    ),
    _case(
        "clin_08_dutch_patient_bsn",
        "clinical_medical",
        "nl",
        "Patient: ⟦PERSON|Pieter de Vries⟧, BSN: ⟦NATIONAL_ID|182736453⟧, tel ⟦PHONE|+31 6 5550 2233⟧. Bloedonderzoek ⟦DATE|2026-04-12⟧: HbA1c 6.1%, ferritine 64 ng/mL, 150 mg tablet.",
        "Dutch clinical note: catches PERSON, BSN, PHONE & DATE; preserves HbA1c/ng/mL/mg",
    ),
    _case(
        "clin_09_clinical_billing_iban",
        "clinical_medical",
        "en",
        "Patient: ⟦PERSON|Hannah Brooks⟧ (⟦EMAIL|h.brooks@example.org⟧) paid lab panel copay (⟦AMOUNT|$45⟧) from ⟦IBAN|NL13 TEST 0123 4567 89⟧; ferritin 55 ng/mL.",
        "Catches PERSON, EMAIL, AMOUNT ($45) & IBAN while preserving ferritin measurement",
    ),
    _case(
        "clin_10_portal_otp_medical",
        "clinical_medical",
        "en",
        "Patient portal OTP is ⟦SECRET|904812⟧ for ⟦PERSON|Jonas Richter⟧ to view ⟦DATE|2026-06-04⟧ MRI and blood panel (hemoglobin 14.2 g/dL).",
        "Catches SECRET OTP, PERSON & DATE; preserves g/dL measurement",
    ),
    _case(
        "clin_11_cardiology_spo2",
        "clinical_medical",
        "en",
        "Cardiology note for ⟦PERSON|Tessa Koster⟧: SpO2 98%, BP 118/74 mmHg, ECG normal sinus rhythm at 64 bpm, potassium 4.1 mEq/L.",
        "Preserves SpO2, BP, bpm, mEq/L; catches PERSON",
    ),
    _case(
        "clin_12_lipid_panel",
        "clinical_medical",
        "en",
        "Lipid panel drawn ⟦DATE|2026-02-20⟧ for ⟦PERSON|Gideon Mercer⟧ (⟦EMAIL|g.mercer@example.com⟧): LDL 104 mg/dL, HDL 58 mg/dL, triglycerides 112 mg/dL.",
        "Preserves lipid measurements; catches DATE, PERSON & EMAIL",
    ),
    _case(
        "clin_13_endocrinology_cortisol",
        "clinical_medical",
        "en",
        "Endocrinology report from ⟦ORG|Harbor Hospital⟧: ⟦PERSON|Vera Novak⟧ serum cortisol 380 nmol/L, ref range 140-690 nmol/L.",
        "Preserves cortisol & ref range; catches Hospital ORG & PERSON",
    ),
    _case(
        "clin_14_oncology_cbc",
        "clinical_medical",
        "en",
        "Oncology follow-up for ⟦PERSON|Caleb Sterling⟧ (SSN ⟦NATIONAL_ID|412-34-5678⟧): WBC 5.8, platelets 245, bilirubin 0.7 mg/dL, albumin 4.3 g/dL.",
        "Preserves CBC/chemistry values; catches PERSON & SSN",
    ),
    _case(
        "clin_15_prescription_taper",
        "clinical_medical",
        "en",
        "⟦PERSON|Dr. Liam Callahan⟧ prescribed hydroxychloroquine 200 mg twice daily and prednisone taper from 10 mg to 5 mg starting ⟦DATE|2026-05-10⟧.",
        "Preserves dosages; catches doctor PERSON & DATE",
    ),
    _case(
        "clin_16_address_clinic_note",
        "clinical_medical",
        "en",
        "Home infusion for ⟦PERSON|Maya Vance⟧ at ⟦LOC|Birch Road 19⟧: 250 mL saline infusion over 2 hours, BP 122/78 mmHg.",
        "Catches PERSON & street address; preserves mL & mmHg",
    ),
    _case(
        "clin_17_bsn_and_labs",
        "clinical_medical",
        "en",
        "Patient: ⟦PERSON|Bram van der Meer⟧, BSN ⟦NATIONAL_ID|293847563⟧. Thyroid panel ⟦DATE|2026-01-15⟧: free T4 15.2 pmol/L, TSH 1.9 mIU/L.",
        "Catches PERSON, BSN & DATE; preserves pmol/L, mIU/L",
    ),
    _case(
        "clin_18_ophthalmology_iop",
        "clinical_medical",
        "en",
        "Ophthalmology visit at ⟦ORG|Westport Clinic⟧ for ⟦PERSON|Freya Lind⟧: IOP 16 mmHg bilaterally, OCT normal, 2 drops daily.",
        "Catches Clinic ORG & PERSON; preserves mmHg & drops",
    ),
    _case(
        "clin_19_portal_password",
        "clinical_medical",
        "en",
        "Patient: ⟦PERSON|Rowan Takahashi⟧ lab portal password: ⟦SECRET|MedChart#2026!⟧; serum creatinine 78 umol/L, eGFR 91 mL/min.",
        "Catches PERSON & SECRET; preserves umol/L & mL/min",
    ),
    _case(
        "clin_20_card_pharmacy_copay",
        "clinical_medical",
        "en",
        "Pharmacy billed sertraline 50 mg (30 tablets) for ⟦PERSON|Sora Park⟧ to card ⟦CARD|4111 1111 1111 1111⟧ on ⟦DATE|2026-03-22⟧.",
        "Catches PERSON, CARD & DATE; preserves mg, tablets",
    ),
    _case(
        "clin_21_clean_lab_hba1c",
        "clinical_medical",
        "en",
        "Lab results: HbA1c 5.4%, fasting glucose 4.9 mmol/L, BP 120/80 mmHg, heart rate 66 bpm.",
        "Pure clinical lab excerpt with zero PII (0 spans expected)",
    ),
    _case(
        "clin_22_clean_dosage_schedule",
        "clinical_medical",
        "en",
        "Medication schedule: metformin 500 mg tablet morning and evening, vitamin D 1000 IU daily, magnesium 200 mg at bedtime.",
        "Pure clinical dosage schedule with zero PII (0 spans expected)",
    ),
    _case(
        "clin_23_clean_ref_ranges",
        "clinical_medical",
        "en",
        "Chemistry panel: ferritin 72 ng/mL (ref range 30-300 ng/mL), vitamin B12 410 pmol/L, cortisol 42 nmol/L.",
        "Pure clinical reference ranges with zero PII (0 spans expected)",
    ),
    _case(
        "clin_24_clean_vitals_note",
        "clinical_medical",
        "en",
        "Vitals at triage: SpO2 99%, BP 116/76 mmHg, BMI 22.4, serum sodium 140 mEq/L, potassium 4.2 mEq/L, 150 mg oral dose.",
        "Pure vitals excerpt with zero PII (0 spans expected)",
    ),
    _case(
        "clin_25_clean_insulin_protocol",
        "clinical_medical",
        "en",
        "Basal-bolus insulin protocol: 16 units of insulin glargine at bedtime; monitor blood glucose before breakfast (target 4.5-6.5 mmol/L).",
        "Pure insulin protocol with zero PII (0 spans expected)",
    ),
    _case(
        "clin_26_clean_viral_load",
        "clinical_medical",
        "en",
        "Diagnostic lab report: viral load 204819209 copies/mL, CD4 count 620 cells/uL, hemoglobin 13.8 g/dL.",
        "Pure viral load report with 11-proef-valid 9-digit count next to copies/mL (0 spans expected)",
    ),
    _case(
        "clin_27_clean_renal_panel",
        "clinical_medical",
        "en",
        "Renal panel: eGFR 88 mL/min/1.73m2, serum creatinine 0.85 mg/dL, albumin 44 g/L, UPCR 0.12 mg/mg.",
        "Pure renal panel with zero PII (0 spans expected)",
    ),
    _case(
        "clin_28_clean_age_clinical",
        "clinical_medical",
        "en",
        "A 47-year-old with mild joint swelling had CRP 8.5 mg/L, ESR 19, and negative anti-dsDNA.",
        "Pure de-identified clinical case summary with age (0 spans expected)",
    ),
    _case(
        "clin_29_patient_email_only",
        "clinical_medical",
        "en",
        "Send copies of the ⟦DATE|2026-04-19⟧ blood test (TSH 2.1 mIU/L, ferritin 82 ng/mL) to ⟦EMAIL|patient-inbox@health-demo.example⟧.",
        "Email & DATE masked; clinical labs preserved",
    ),
    _case(
        "clin_30_patient_phone_only",
        "clinical_medical",
        "en",
        "Call ⟦PHONE|+31 20 555 0142⟧ with the ⟦DATE|2026-03-09⟧ biopsy and serum bilirubin (0.8 mg/dL) results.",
        "Phone & DATE masked; clinical labs preserved",
    ),
    _case(
        "clin_31_dutch_clinic_clean",
        "clinical_medical",
        "nl",
        "Bloedonderzoek: HbA1c 5.3%, glucose 5.1 mmol/L, bloeddruk 124/82 mmHg, dosering 150 mg per dag.",
        "Clean Dutch lab excerpt with zero PII (0 spans expected)",
    ),
    _case(
        "clin_32_multi_entity_patient",
        "clinical_medical",
        "en",
        "Patient: ⟦PERSON|Dorian Solis⟧, BSN: ⟦NATIONAL_ID|384756190⟧, mail ⟦EMAIL|d.solis@example.net⟧. Lab panel ⟦DATE|2026-07-04⟧: HbA1c 5.8%, 120/80 mmHg, 42 nmol/L.",
        "Multiple PII types & DATE in clinical note with lab values preserved",
    ),
)


# ---------------------------------------------------------------------------
# Domain 6: adversarial (36 synthetic edge cases, bypasses, traps & clean docs)
# ---------------------------------------------------------------------------

_ADVERSARIAL_CASES: tuple[SpanGoldCase, ...] = (
    _case(
        "adv_01_placeholder_prefix_quoted",
        "adversarial",
        "code",
        'DB_PASSWORD="⟦SECRET|[SECRET_REDACTED]real-secret-123⟧"',
        "Placeholder-prefix secret bypass inside quotes",
    ),
    _case(
        "adv_02_typed_token_prefix_quoted",
        "adversarial",
        "code",
        'API_KEY="⟦SECRET|<<SECRET_a1b2c3_1>>actuallyLive99⟧"',
        "Typed-token-prefix secret bypass inside quotes",
    ),
    _case(
        "adv_03_unquoted_parens_password",
        "adversarial",
        "code",
        "DB_PASSWORD=⟦SECRET|myPass(word)123⟧",
        "Honest adversarial test: unquoted password containing parentheses",
    ),
    _case(
        "adv_04_placeholder_middle_secret",
        "adversarial",
        "code",
        'CLIENT_SECRET="⟦SECRET|prefix-[SECRET_REDACTED]-suffix99⟧"',
        "Redacted placeholder embedded in middle of real secret",
    ),
    _case(
        "adv_05_unquoted_placeholder_prefix",
        "adversarial",
        "code",
        "SMTP_PASSWORD=⟦SECRET|[SECRET_REDACTED]tailSecret99⟧",
        "Unquoted placeholder-prefix secret bypass",
    ),
    _case(
        "adv_06_period_optional_bv",
        "adversarial",
        "en",
        "Contract signed with ⟦ORG|Acme Parcel BV⟧ for regional freight.",
        "Period-optional BV suffix",
    ),
    _case(
        "adv_07_period_optional_ltd",
        "adversarial",
        "en",
        "Research grant awarded to ⟦ORG|Nordic BioTech Ltd⟧ for sensor design.",
        "Period-optional Ltd suffix",
    ),
    _case(
        "adv_08_period_optional_inc_llc",
        "adversarial",
        "en",
        "Partnership between ⟦ORG|Bluewater Systems Inc⟧ and ⟦ORG|Northbridge Holdings LLC⟧.",
        "Period-optional Inc and LLC suffixes",
    ),
    _case(
        "adv_09_period_optional_nv_plc",
        "adversarial",
        "en",
        "Listing advisory by ⟦ORG|Polder Logistics NV⟧ and ⟦ORG|Kustlijn Ventures PLC⟧.",
        "Period-optional NV and PLC suffixes",
    ),
    _case(
        "adv_10_lead_determiner_strip_en",
        "adversarial",
        "en",
        "The ⟦ORG|Acme Parcel BV⟧ warehouse opens at 07:00 every weekday.",
        "Leading 'The' must be stripped from ORG span",
    ),
    _case(
        "adv_11_lead_determiner_strip_nl",
        "adversarial",
        "nl",
        "De ⟦ORG|Kustlijn Robotics BV⟧ levert volgend kwartaal nieuwe sensoren.",
        "Leading Dutch 'De' must be stripped from ORG span",
    ),
    _case(
        "adv_12_fp_las_vegas_nv",
        "adversarial",
        "en",
        "The hardware expo takes place in ⟦LOC|Las Vegas⟧, NV next autumn.",
        "FP trap: Las Vegas, NV must NOT be tagged as ORG (NV is US state, Las Vegas is LOC)",
    ),
    _case(
        "adv_13_fp_reno_nv_no_prep",
        "adversarial",
        "en",
        "Shipping hub code: ⟦LOC|Reno⟧, NV (zone 4) operates overnight sorting.",
        "FP trap: Reno, NV must NOT trigger ORG (Reno is unanchored LOC, NV is US state)",
    ),
    _case(
        "adv_14_fp_the_bv",
        "adversarial",
        "en",
        "The BV is registered as a holding entity under standard corporate rules.",
        "FP trap: bare 'The BV' must NOT match ORG (0 spans expected)",
    ),
    _case(
        "adv_15_fp_de_bv",
        "adversarial",
        "nl",
        "De BV heeft geen personeel in dienst en keert dit jaar geen winst uit.",
        "FP trap: bare Dutch 'De BV' must NOT match ORG (0 spans expected)",
    ),
    _case(
        "adv_16_fp_our_llc",
        "adversarial",
        "en",
        "Our LLC structure keeps accounting simple while This Inc filing remains pending.",
        "FP trap: 'Our LLC' and 'This Inc' must NOT match ORG (0 spans expected)",
    ),
    _case(
        "adv_17_fp_that_ag_your_ltd",
        "adversarial",
        "en",
        "That AG guidance and Your Ltd template are stored in the handbook.",
        "FP trap: 'That AG' and 'Your Ltd' must NOT match ORG (0 spans expected)",
    ),
    _case(
        "adv_18_repeated_person_long_text",
        "adversarial",
        "en",
        (
            "Dear ⟦PERSON|Elena Vance⟧,\n\n"
            "Thank you for sharing the Q3 forecast. Earlier today ⟦PERSON|Elena Vance⟧ "
            "confirmed that the budget tracks smoothly across all regions. Please make sure "
            "⟦PERSON|Elena Vance⟧ receives the final slide deck before noon so "
            "⟦PERSON|Elena Vance⟧ can sign off."
        ),
        "Repeated PERSON entity across multi-paragraph text (4 occurrences)",
    ),
    _case(
        "adv_19_repeated_loc_propagation",
        "adversarial",
        "en",
        (
            "The team relocated to ⟦LOC|Utrecht⟧ in spring. Since then, the ⟦LOC|Utrecht⟧ "
            "office has doubled capacity and hosts weekly reviews in ⟦LOC|Utrecht⟧."
        ),
        "Same-turn propagation of LOC from anchored mention to unanchored mentions",
    ),
    _case(
        "adv_20_repeated_org_and_email",
        "adversarial",
        "en",
        (
            "Vendor: ⟦ORG|Oakridge Labs⟧ (⟦EMAIL|ops@oakridge-demo.example⟧) delivered phase one. "
            "Yesterday ⟦ORG|Oakridge Labs⟧ confirmed phase two via ⟦EMAIL|ops@oakridge-demo.example⟧, "
            "and ⟦ORG|Oakridge Labs⟧ will finalize testing next week."
        ),
        "Repeated ORG (3x) and EMAIL (2x) across longer text",
    ),
    _case(
        "adv_21_markdown_link_auth_url",
        "adversarial",
        "en",
        "Use [this reset link](https://portal.example.com/reset?token=⟦SECRET|rstTok_9988776655aa⟧) to continue.",
        "Balanced-paren Markdown link with query token",
    ),
    _case(
        "adv_22_nested_encoded_url_secret",
        "adversarial",
        "en",
        "Redirect: https://proxy.example.com/go?next=⟦SECRET|https%3A%2F%2Fapp.example.com%2F%3Ftoken%3DsecretTok998877⟧",
        "Nested percent-encoded token inside redirect URL query param",
    ),
    _case(
        "adv_23_trailing_punctuation_secret",
        "adversarial",
        "en",
        "Please rotate API_KEY=⟦SECRET|rotKey_8877665544⟧. Also verify DB_PASSWORD=⟦SECRET|dbPass#445566⟧;",
        "Unquoted secrets followed immediately by period and semicolon",
    ),
    _case(
        "adv_24_email_phone_in_parens",
        "adversarial",
        "en",
        "Reach out to (⟦EMAIL|desk@harbor-demo.example⟧) or call (⟦PHONE|+31 6 5550 4321⟧).",
        "Email and phone wrapped inside parentheses",
    ),
    _case(
        "adv_25_repeated_secret_and_iban",
        "adversarial",
        "en",
        "Primary IBAN ⟦IBAN|NL13 TEST 0123 4567 89⟧ matches backup ⟦IBAN|NL13 TEST 0123 4567 89⟧; API_TOKEN=⟦SECRET|dupTok_9988776655⟧.",
        "Duplicate IBAN in same text + secret",
    ),
    _case(
        "adv_26_mixed_clean_eponyms",
        "adversarial",
        "en",
        "Apply Bayesian inference, Gaussian smoothing, and Dijkstra shortest-path search over the Markov graph.",
        "FP trap: mathematical/CS eponyms must NOT trigger PERSON (0 spans expected)",
    ),
    _case(
        "adv_27_clean_neg_architecture",
        "adversarial",
        "en",
        "Distributed message queues decouple producers from consumers, allowing independent horizontal scaling under burst load.",
        "Pure-clean negative document #1 (0 spans expected)",
    ),
    _case(
        "adv_28_clean_neg_security",
        "adversarial",
        "en",
        "Mutual TLS authenticates both peers using short-lived certificates rotated automatically every twenty-four hours.",
        "Pure-clean negative document #2 (0 spans expected)",
    ),
    _case(
        "adv_29_clean_neg_database",
        "adversarial",
        "en",
        "B-tree indexes accelerate range scans while write-ahead logging preserves durability across unexpected power loss.",
        "Pure-clean negative document #3 (0 spans expected)",
    ),
    _case(
        "adv_30_clean_neg_nature",
        "adversarial",
        "en",
        "Autumn winds rustled through the pine forest as gray clouds gathered above the valley before sunset.",
        "Pure-clean negative document #4 (0 spans expected)",
    ),
    _case(
        "adv_31_clean_neg_dutch_tech",
        "adversarial",
        "nl",
        "Automatische tests draaien bij elke wijziging zodat regressies direct zichtbaar worden voordat code wordt samengevoegd.",
        "Pure-clean negative Dutch document #5 (0 spans expected)",
    ),
    _case(
        "adv_32_clean_neg_finance_ratios",
        "adversarial",
        "en",
        "Operating margin expanded by 4.2% while leverage stayed below a 2.0x ratio across all four quarters.",
        "Pure-clean negative financial ratio doc #6 (0 spans expected)",
    ),
    _case(
        "adv_33_clean_neg_cli_docs",
        "adversarial",
        "en",
        "Pass --verbose to inspect timing metrics, or --json to emit machine-readable output for downstream scripts.",
        "Pure-clean negative CLI documentation #7 (0 spans expected)",
    ),
    _case(
        "adv_34_clean_neg_cooking",
        "adversarial",
        "en",
        "Simmer the tomato sauce for 25 minutes over medium heat, then fold in fresh basil leaves and black pepper.",
        "Pure-clean negative culinary note #8 (0 spans expected)",
    ),
    _case(
        "adv_35_clean_neg_math",
        "adversarial",
        "en",
        "The harmonic mean weights precision and recall equally, whereas F2 weights recall twice as heavily as precision.",
        "Pure-clean negative math explanation #9 (0 spans expected)",
    ),
    _case(
        "adv_36_clean_neg_ui_copy",
        "adversarial",
        "en",
        "Click Settings, open Privacy Shield, toggle strict mode on, and check the Audit tab to verify zero outbound leaks.",
        "Pure-clean negative UI instructions with capitalized labels #10 (0 spans expected)",
    ),
)


SPAN_GOLD_CORPUS: tuple[SpanGoldCase, ...] = (
    *_EN_PROSE_CASES,
    *_NL_PROSE_CASES,
    *_CODE_CONFIG_CASES,
    *_FINANCIAL_IDS_CASES,
    *_CLINICAL_MEDICAL_CASES,
    *_ADVERSARIAL_CASES,
)


def _validate_unique_ids(cases: Sequence[SpanGoldCase]) -> None:
    seen: set[str] = set()
    for c in cases:
        if c.case_id in seen:
            raise ValueError(f"Duplicate SpanGoldCase case_id: {c.case_id!r}")
        seen.add(c.case_id)


_validate_unique_ids(SPAN_GOLD_CORPUS)


def list_span_cases(
    *,
    domains: Sequence[str] | None = None,
    case_ids: Sequence[str] | None = None,
) -> list[SpanGoldCase]:
    """Return synthetic span-level gold cases filtered by optional domain(s) or case ID(s)."""
    selected = list(SPAN_GOLD_CORPUS)

    if domains:
        norm_domains = [d.strip().lower() for d in domains if d.strip()]
        invalid = [d for d in norm_domains if d not in _VALID_DOMAIN_SET]
        if invalid:
            raise ValueError(
                f"Unknown span benchmark domain(s): {', '.join(invalid)}. "
                f"Valid domains: {', '.join(SPAN_DOMAINS)}."
            )
        domain_set = set(norm_domains)
        selected = [c for c in selected if c.domain in domain_set]

    if case_ids:
        norm_ids = [cid.strip() for cid in case_ids if cid.strip()]
        known_ids = {c.case_id for c in SPAN_GOLD_CORPUS}
        invalid_ids = [cid for cid in norm_ids if cid not in known_ids]
        if invalid_ids:
            raise ValueError(f"Unknown span benchmark case_id(s): {', '.join(invalid_ids)}.")
        id_set = set(norm_ids)
        selected = [c for c in selected if c.case_id in id_set]

    return selected
