# SIEM.LT roadmap

## v0.2 – Threat Intelligence / SOC situational awareness

- MISP, CSV, freetext ir RSS šaltiniai.
- Automatinis atnaujinimas, feed health, demo/live režimai.
- IOC eksportas, AI vertimas, API tokenas, SSRF apsauga ir auditas.

## v0.3 – MISP IP geografija

- Interaktyvus žemėlapis iš MISP IP IOC ir jų šalių agregatų.
- Geolokacijos cache, automatinis persipiešimas ir `VISUR / EU / LT` filtrai.
- Aiškiai nurodoma, kad IP vieta yra apytikslė ir nėra organizacijos telemetrija.

## v1.0 – SIEM branduolys

- Syslog TCP/TLS ir JSON/CEF/LEEF ingest.
- ECS arba OCSF normalizavimas ir paieškos saugykla.
- IOC matching prieš organizacijos įvykius.
- Alertų eilė, priskyrimas, statusas ir webhook/email pranešimai.
- Atskirti MISP IOC geolokaciją nuo organizacijos įvykių GeoIP sluoksnio.

## v2.0 – koreliacija ir reagavimas

- Sigma taisyklių vykdymas ir threshold/anomaly detekcijos.
- MITRE ATT&CK mapping.
- Case management, įrodymų istorija ir RBAC.
- SOAR-light playbooks bei firewall/EDR integracijos.
- Ilgalaikė saugykla, retencija ir multi-tenant profiliai.

Roadmap nurodo kryptį, o ne dabartinio leidimo pažadą.
