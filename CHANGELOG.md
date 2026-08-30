# Changelog

## 0.4.1 – 2026-08-30

### Pataisyta

- Pašalintas tylus `change-me-local` administratoriaus tokeno fallback
  `docker-compose.yml` faile. Tuščias `SIEM_API_TOKEN` anksčiau reiškė, kad
  veikianti sistema naudoja viešai žinomą reikšmę ir apie tai nepranešama.
- Silpnas arba nenustatytas tokenas dabar aptinkamas paleidimo metu, rašomas į
  auditą ir matomas `/api/health` lauke `auth_warning`.
- Šaltinio klaida nebelieka tuščia: `httpx` timeout išimčių `str()` yra tuščias,
  todėl skydelyje vietoje priežasties matydavosi tuštuma. Dabar rodomas
  išimties tipas (pvz. `ConnectTimeout`).
- Į išeinančias užklausas pridėta `Accept` antraštė. Be jos CISA įspėjimų RSS
  grąžindavo `403 Forbidden`, todėl kanalas niekada neveikdavo.
- Per didelis arba sugadintas MISP manifesto Event JSON nebenutraukia viso
  šaltinio: toks įvykis praleidžiamas, imamas kitas, o kiekis matomas
  `skipped_events` lauke. Šaltinis laikomas klaidingu tik tada, kai nepavyksta
  nė vienas įvykis.

### Pakeista

- Numatytasis MISP šaltinis „All current domains belonging to known malicious
  DGAs“ pakeistas į „blockrules of rules.emergingthreats.net“. Ankstesnis
  grąžina Cloudflare `403` bet kokioms antraštėms, todėl naujas diegimas
  visada rodydavo klaidą.
- Versija ir vienodas `User-Agent` sujungti į `app/__init__.py`; anksčiau
  moduliuose buvo skirtingos reikšmės (`SIEM.LT/0.2`, `SIEM.LT/0.3`).
- `docker-compose.yml` fiksuoja image pavadinimą `siem-lt:0.4.1`.
- `.env.example` nebeturi numatytojo tokeno; pridėta generavimo komanda.

## 0.4.0 – 2026-08-07

### Pridėta

- Tiekėjo-neutralus AI rakto pavadinimo ir rakto įvedimas.
- Reali API ryšio patikra ir modelių sąrašas tik po sėkmingo patvirtinimo.
- Signalų santraukos RSS atnaujinimo intervalas minutėmis (numatyta 180).
- Daniel Miessler RSS kanalo CRUD ir gyvo parsisiuntimo integracinė patikra.

### Pakeista

- RSS pridėjimui, įjungimui, išjungimui, pašalinimui ir atnaujinimui
  administratoriaus tokeno nebereikia.
- Administratoriaus prieiga aiškiai apribota MISP ir AI nustatymais.
- AI raktas lieka tik veikiančio serverio atmintyje; modelių sąrašas ir raktas
  nustatymų faile nepersistuojami.

## 0.3.0 – 2026-08-07

### Pridėta

- Interaktyvus MISP `ip-src` / `ip-dst` geolokacijos žemėlapis.
- MISP šalių agregavimas, rizikos spalvos, šalies ir `VISUR / EU / LT` filtrai.
- IP informacijos užuominos, klaviatūros navigacija ir tekstinė alternatyva.
- Geolokacijos cache, dienos limitas ir automatinis žemėlapio atnaujinimas.

### Pakeista

- Demonstraciniai atakų lankai pašalinti; žemėlapis rodo tik MISP IOC duomenis.
- IP vieta pažymėta kaip apytikslė, o geolokacijos teikėją galima išjungti.

## 0.2.0 – 2026-08-07

### Pridėta

- MISP manifest/Event JSON, CSV ir freetext IOC palaikymas.
- Fono scheduleris, per-feed health, partial-success ir force refresh.
- `demo` / `stale` / `live` režimai bei dinaminės metrikos.
- IOC CSV/STIX 2.1 eksportas, deduplikacija, confidence ir VT nuorodos.
- Administratoriaus API tokenas, audit JSONL, request ID ir security headers.
- SSRF, response dydžio, redirect ir OPML entity/outline apsaugos.
- Batch AI vertimas, cache, lietuviško teksto praleidimas ir dienos limitas.
- API/saugumo testai ir CI workflow.

### Pakeista

- AI raktai nebepersistuojami `settings.json`.
- Demonstracinis atakų žemėlapis aiškiai pažymėtas.
- Vieša komunikacija patikslinta į Threat Intelligence / SOC situational awareness.

## 0.1.0 – 2026-08-02

- Pradinis Docker skydelis, 88 MISP šaltinių katalogas, RSS/OPML ir AI vertimas.
