# src/hackerone_mcp/core_ineligible.py
"""HackerOne's platform-wide "Core Ineligible Findings", as a do-not-hunt list.

These apply to bug bounty and VDP programs unless a program's own policy says
otherwise. They are not available through the API, so they are summarised
here (in our own words) from:
  https://docs.hackerone.com/en/articles/8494488-core-ineligible-findings
Article last updated 2025-05-19; summarised 2026-12-02. Re-check the article
from time to time, and treat the program's policy as the final word.
"""
import re

SOURCE_URL = "https://docs.hackerone.com/en/articles/8494488-core-ineligible-findings"
SOURCE_REVISED = "2025-05-19"
SUMMARISED_ON = "2026-12-02"

CATEGORIES = [
    {
        "id": "unlikely-interaction",
        "label": "Needs unlikely user interaction or circumstances",
        "action": "do_not_hunt",
        "exception": ("Only reportable in rare cases with clear, demonstrated "
                      "security impact (e.g. self-XSS that can be used against "
                      "another account), or if the program puts it in scope."),
        "examples": [
            ("unsupported-platform", "Issues only affecting outdated or unsupported browsers or operating systems",
             r"outdated browser|unsupported browser|old browser|legacy browser|internet explorer"),
            ("broken-link-hijack", "Broken link hijacking",
             r"broken link"),
            ("tabnabbing", "Tabnabbing",
             r"tabnabbing|tab.?nabbing|rel=.?noopener"),
            ("content-spoofing", "Content spoofing and text injection",
             r"content spoofing|text injection"),
            ("physical-access", "Attacks that need physical access to a device",
             r"physical access"),
            ("self-inflicted", "Self-XSS and self-DoS",
             r"self[- ]?xss|self[- ]?dos"),
        ],
    },
    {
        "id": "no-real-impact",
        "label": "Theoretical, with no real-world impact",
        "action": "do_not_hunt",
        "exception": ("Only reportable in rare cases with clear, demonstrated "
                      "security impact (e.g. an open redirect chained into "
                      "token theft)."),
        "examples": [
            ("clickjacking", "Clickjacking on pages with no sensitive action",
             r"clickjacking|click.?jacking|x-frame-options|frame-ancestors|ui redress"),
            ("csrf-nonsensitive", "CSRF on forms with no sensitive action (login, logout, etc.)",
             r"logout csrf|login csrf|csrf on (log|sign)"),
            ("cors-permissive", "Permissive CORS with no demonstrated data exposure",
             r"\bcors\b|cross-origin resource sharing"),
            ("version-disclosure", "Software version disclosure, banners, verbose errors, stack traces",
             r"version disclosure|banner|verbose error|stack trace|information disclosure.*version|server header"),
            ("csv-injection", "CSV / formula injection",
             r"csv injection|formula injection"),
            ("open-redirect", "Open redirects without further impact",
             r"open redirect|unvalidated redirect"),
        ],
    },
    {
        "id": "missing-hardening",
        "label": "Optional hardening and missing best practices",
        "action": "do_not_hunt",
        "exception": ("Not rewarded on their own. Reportable only as part of "
                      "a finding with a working exploit that depends on them."),
        "examples": [
            ("tls-config", "SSL/TLS configuration opinions (ciphers, protocol versions)",
             r"\bssl\b|\btls\b|weak cipher|certificate"),
            ("mobile-hardening", "Missing SSL pinning or jailbreak/root detection",
             r"ssl pinning|certificate pinning|jailbreak|root detection"),
            ("cookie-flags", "Missing cookie flags",
             r"cookie flag|httponly|secure flag|samesite"),
            ("csp", "Content Security Policy opinions and other missing security headers",
             r"content security policy|\bcsp\b|security header|hsts|strict-transport|x-content-type|referrer-policy"),
            ("email-auth", "Email authentication records (SPF, DKIM, DMARC)",
             r"\bspf\b|\bdkim\b|\bdmarc\b|email spoofing"),
            ("rate-limiting", "Most missing rate limiting / brute-force observations",
             r"rate limit|rate-limit|brute.?force|no captcha|missing captcha"),
        ],
    },
    {
        "id": "hazardous-testing",
        "label": "Needs hazardous testing",
        "action": "never_attempt",
        "exception": ("No impact-based exception. Never attempt unless the "
                      "program explicitly authorises it in writing."),
        "examples": [
            ("dos", "Denial of service or anything that degrades availability",
             r"denial of service|\bd?dos\b|resource exhaustion|redos|slowloris|(http|request|syn) flood"),
            ("social-engineering", "Social engineering, including phishing of staff or users",
             r"social engineering|phishing|vishing|pretext"),
            ("noisy-on-users", "Noisy or disruptive actions against real users or administrators",
             r"mass email|email bombing|account lockout"),
            ("physical", "Physical attacks on offices or data centres",
             r"physical (attack|intrusion|security)|tailgating"),
        ],
    },
]


def as_list() -> dict:
    """The list in a form an agent can load as its do-not-hunt rules."""
    return {
        "source": SOURCE_URL,
        "source_last_updated": SOURCE_REVISED,
        "summarised_on": SUMMARISED_ON,
        "applies_to": ("Bug bounty and VDP programs by default. A program's "
                       "own policy overrides this list in either direction."),
        "how_to_use": ("Do not spend testing effort on 'do_not_hunt' items; "
                       "report one only with a working exploit showing real "
                       "impact. Never perform 'never_attempt' items."),
        "categories": [
            {"id": cat["id"], "label": cat["label"], "action": cat["action"],
             "exception": cat["exception"],
             "examples": [{"id": ex_id, "description": text}
                          for ex_id, text, _pattern in cat["examples"]]}
            for cat in CATEGORIES],
    }


def match(*texts: str) -> list:
    """Core-ineligible examples that the given text (a weakness name, title,
    finding description) appears to describe. A keyword heuristic: use the
    result as a prompt to stop and justify impact, not as a verdict."""
    haystack = " ".join(str(t or "") for t in texts).lower()
    hits = []
    if not haystack.strip():
        return hits
    for cat in CATEGORIES:
        for ex_id, text, pattern in cat["examples"]:
            if re.search(pattern, haystack):
                hits.append({"category": cat["id"], "example": ex_id,
                             "description": text, "action": cat["action"],
                             "exception": cat["exception"]})
    return hits
