"""SIEM.LT — lokali Threat Intelligence ir SOC situational awareness darbo vieta."""

VERSION = "0.4.1"

# Vienas User-Agent visoms išeinančioms užklausoms. Kai kurie šaltiniai (pvz. CISA)
# atmeta užklausas be `Accept` antraštės, todėl ji siunčiama kartu.
USER_AGENT = f"SIEM.LT/{VERSION} (+https://siem.lt)"
OUTBOUND_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "application/rss+xml, application/xml, text/xml, application/json, text/csv, text/plain, */*",
    "Accept-Language": "en",
}
