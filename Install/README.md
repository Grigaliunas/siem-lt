# SIEM.LT v0.4.1 diegimas

SIEM.LT v0.4.1 yra lokali Threat Intelligence ir SOC situational awareness darbo
vieta. Ji dar nėra pilnas SIEM: syslog/agentų ingest, koreliacija, alertų ir
incidentų gyvavimo ciklas numatyti roadmap.

## Paleidimas

1. Nukopijuokite `.env.example` į `.env`.
2. Sugeneruokite administratoriaus tokeną ir įrašykite jį į `.env`:
   `echo "SIEM_API_TOKEN=$(openssl rand -hex 32)" >> .env`.
   Numatytosios reikšmės nėra — be tokeno `docker compose` sustos su klaida.
3. Jei reikia AI vertimo, raktą galima įvesti skydelio nustatymuose; `.env`
   kintamieji lieka alternatyva serverio administratoriui.
4. Paleiskite `docker compose up --build -d`.
5. Atverkite `http://localhost:8088`.
6. Skydelio **Nustatymuose → Administratoriaus prieiga** įveskite tą patį
   `SIEM_API_TOKEN`. Jis saugomas tik naršyklės skirtuko `sessionStorage`.

Konteineris pasiekiamas tik iš `127.0.0.1`, veikia kaip non-root, su read-only
root filesystem, numestomis Linux capabilities ir CPU / RAM / PID ribomis.

## Kas veikia

- 88 oficialių MISP šaltinių katalogas; pirmi trys (abuse.ch SSL IPBL,
  AlienVault Reputation, Emerging Threats compromised-ips) įjungti automatiškai.
- MISP `manifest.json` + Event JSON, tiesioginis MISP JSON, CSV ir freetext
  formatų parsavimas.
- IOC deduplikacija, severity/confidence, šaltinių sujungimas, CSV ir STIX 2.1
  eksportas.
- Lygiagretus RSS/MISP gavimas su 4–5 užklausų semaforu, response dydžio ir
  redirect limitais.
- SSRF apsauga: blokuojami privatūs, loopback, link-local, rezervuoti IP,
  nestandartiniai prievadai ir vartotojo duomenys URL.
- Automatinis atnaujinimas pagal `SIEM_REFRESH_MINUTES` ir rankinis
  „Atnaujinti viską“.
- Aktyvių RSS kanalų signalų santrauka atnaujinama pagal UI pasirenkamą
  intervalą; numatytoji reikšmė – 180 minučių.
- Per-feed `last_ok`, `last_error`, trukmė ir partial-success būsena.
- Interaktyvus žemėlapis iš MISP `ip-src` / `ip-dst` IOC: apytikslė vieta,
  šalių agregatai, rizikos spalvos ir `VISUR / EU / LT` filtrai.
- Žemėlapis automatiškai tikrina `/api/misp/map` kas 30 sekundžių ir persipiešia
  pasikeitus schedulerio atnaujintiems MISP įrašams.
- Dinaminis rizikos indeksas ir signalų metrikos iš RSS/IOC cache.
- Tiekėjo-neutralus AI rakto laukas: reali ryšio patikra, tik tada pateikiamas
  prieinamų modelių sąrašas; batch vertimas turi cache ir dienos limitą.
- Administratoriaus tokenas saugo MISP ir AI nustatymus. RSS kanalus galima
  pridėti, įjungti, išjungti ir pašalinti be papildomų teisių.
- Request ID, audit JSONL ir HTTP saugumo antraštės.

## Paslaptys

AI raktai nerašomi į `runtime/settings.json`. Iš `.env` jie įkeliami paleidimo
metu; per UI įvesti raktai laikomi tik proceso atmintyje ir dingsta perkrovus
konteinerį. Produkcijoje naudokite Docker secrets ar dedikuotą secrets manager.

## IP geolokacija

Pagal nutylėjimą nauji vieši MISP IP tikrinami per `ipwho.is`. Rezultatai
išsaugomi lokaliame cache; vieno atnaujinimo ir dienos ribas valdo
`SIEM_GEO_PER_REFRESH` bei `SIEM_GEO_DAILY_LIMIT`. Jei IP adresų siųsti išorinei
paslaugai nenorite, nustatykite `SIEM_GEOLOOKUP_ENABLED=false` – tada žemėlapis
naudos tik pačiuose MISP objektuose pateiktą šalį arba koordinates. IP
geolokacija yra apytikslė ir nereiškia atakos kilmės priskyrimo.

## API atsakymai

`/api/rss/items` ir `/api/misp/top` grąžina:

```json
{
  "items": [],
  "live": false,
  "mode": "demo",
  "updated_at": null,
  "feed_status": []
}
```

MISP ir AI keičiančioms užklausoms reikia `X-SIEM-Token` arba
`Authorization: Bearer ...`. RSS valdymo užklausoms tokeno nereikia.

## Testai

```sh
docker compose exec -T siem-lt python -m unittest discover -s tests -v
```

26 testai, visi be tinklo prieigos. Testuojami MISP parseris ir manifest
įvykių praleidimas, IOC eksportas, OPML ribos, SSRF, API tokeno stiprumas,
security headers, feed CRUD, RSS intervalas, AI rakto patikra ir paslapčių
nepersistavimas.

Autorius: dr. Šarūnas Grigaliūnas.
