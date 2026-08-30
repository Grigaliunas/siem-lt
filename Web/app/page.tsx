import Image from "next/image";
import { ThemeSwitch } from "./theme-switch";

const REPO = "https://github.com/Grigaliunas/siem-lt";
const RELEASE_ZIP = `${REPO}/archive/refs/tags/v0.4.1.zip`;

const capabilities = [
  { number: "01", title: "MISP IP geografija", copy: "Interaktyvus pasaulio, Europos ir Lietuvos vaizdas generuojamas iš MISP IP indikatorių. Šalys agreguojamos, o taško detalės rodo IOC, riziką, patikimumą ir šaltinį." },
  { number: "02", title: "Lietuviškas radaras", copy: "Aktyvūs RSS srautai sujungiami į periodinę apžvalgą. API raktas patikrinamas, modelis pasirenkamas iš prieinamo sąrašo, o vertimai turi cache ir aiškią „versta AI“ žymą." },
  { number: "03", title: "IOC darbo vieta", copy: "MISP, CSV ir freetext indikatoriai deduplikuojami, reitinguojami ir eksportuojami CSV arba STIX 2.1 formatu." },
];

const flow = [
  ["01", "Surinkti", "MISP, CSV, RSS ir pasirinktinių organizacijos šaltinių signalai."],
  ["02", "Prioritetizuoti", "Deduplikacija, confidence, lietuviška santrauka ir aiški kilmė."],
  ["03", "Patikrinti", "Operatorius kopijuoja IOC, tikrina VT arba grįžta į pirminį šaltinį."],
];

export default function Home() {
  return (
    <main>
      <header className="site-header">
        <a className="logo" href="#pradzia" aria-label="SIEM.LT pradžia"><span className="logo-bars"><i /><i /><i /></span><span>SIEM<b>.LT</b></span></a>
        <nav aria-label="Pagrindinė navigacija"><a href="#sprendimas">Sprendimas</a><a href="#architektura">Architektūra</a><a href="#roadmap">Roadmap</a><a href="#diegimas">Atsisiųsti</a></nav>
        <ThemeSwitch />
      </header>

      <section className="hero" id="pradzia">
        <div className="hero-grid">
          <div className="hero-copy">
            <p className="kicker"><span /> THREAT INTELLIGENCE · LOCAL-FIRST · LIETUVIŠKAI</p>
            <h1>Kibernetinio saugumo situacija. <em>Vienu žvilgsniu.</em></h1>
            <p className="hero-lead">SIEM.LT v0.4.1 sujungia MISP grėsmių žvalgybą, interaktyvią IP geolokaciją ir lietuvišką naujienų radarą. Tai TI/SOC darbo vieta ir pamatas būsimam pilnam SIEM.</p>
            <div className="hero-actions"><a className="button primary" href="#sprendimas">Peržiūrėti sprendimą <span>↘</span></a><a className="button ghost" href="#diegimas">Atsisiųsti ir paleisti</a></div>
          </div>
          <aside className="hero-note"><span>DABARTINĖ APIMTIS</span><strong>v0.4.1 · TI</strong><p>MISP IOC, IP geografija ir OSINT stebėsena dabar. Ingest, koreliacija ir incidentai — roadmap.</p></aside>
        </div>
        <div className="product-frame">
          <div className="frame-top"><span>SIEM.LT / STEBĖSENA</span><i>MISP GEO / LIVE</i></div>
          <Image src="/screens/dashboard-dark.png" width={1264} height={710} loading="eager" alt="Tamsus SIEM.LT stebėsenos skydelis su pasaulio žemėlapiu, RSS radaru ir MISP TOP 5" />
          <div className="frame-tag"><b>01</b><span>Threat Intelligence situacijos vaizdas</span></div>
        </div>
        <div className="hero-stats"><div><strong>88</strong><span>oficialūs MISP šaltiniai</span></div><div><strong>03</strong><span>aktyvūs iš karto</span></div><div><strong>180</strong><span>min. RSS intervalas</span></div><div><strong>v0.4.1</strong><span>MISP GEO leidimas</span></div></div>
      </section>

      <section className="manifesto" id="sprendimas">
        <div className="section-index">01 / SPRENDIMAS</div>
        <div className="manifesto-copy"><p>Operatoriaus dėmesys yra ribotas išteklius.</p><h2>Viskas svarbu.<br /><em>Ne viskas vienodai skubu.</em></h2></div>
        <p className="manifesto-side">SIEM.LT sumažina OSINT triukšmą ir išlaiko ryšį su pirminiais šaltiniais. MISP IP vieta pateikiama kaip apytikslė IOC geografija, o ne organizacijos telemetrija ar patvirtinta atakos kilmė.</p>
      </section>

      <section className="capabilities section-wrap">
        <header className="section-heading"><div><span className="section-index">02 / DARBO VIETA</span><h2>Vienas ekranas.<br />Trys signalų sluoksniai.</h2></div><p>Skydelis skirtas nuolatinei Threat Intelligence stebėsenai: santūri tipografija, aiški hierarchija ir spalva tik ten, kur ji reiškia riziką.</p></header>
        <div className="capability-grid">{capabilities.map((item) => <article key={item.number}><span>{item.number}</span><h3>{item.title}</h3><p>{item.copy}</p><i aria-hidden="true">↗</i></article>)}</div>
      </section>

      <section className="screens-section">
        <div className="screens-copy"><span className="section-index">03 / REŽIMAI</span><h2>Šviesa dienai.<br />Tamsa operacijoms.</h2><p>Abu spalvų režimai išlaiko tą pačią informacijos hierarchiją. Pasirinkimas išsaugomas įrenginyje ir gali sekti operacinės sistemos nustatymą.</p><ul><li>MISP IP, šalių ir VISUR / EU / LT filtrai</li><li>Automatiškai atsinaujinantys IOC taškai</li><li>Rizika, patikimumas ir šaltinis užuominoje</li></ul></div>
        <div className="screens-stack"><figure className="screen-dark"><Image src="/screens/dashboard-dark.png" width={1264} height={710} alt="SIEM.LT tamsus režimas" /><figcaption>TAMSUS / SOC</figcaption></figure><figure className="screen-light"><Image src="/screens/dashboard-light.png" width={1264} height={710} alt="SIEM.LT šviesus režimas" /><figcaption>ŠVIESUS / DIENA</figcaption></figure></div>
      </section>

      <section className="architecture section-wrap" id="architektura">
        <header className="section-heading inverse"><div><span className="section-index">04 / ARCHITEKTŪRA</span><h2>Nuo šaltinio<br />iki prioriteto.</h2></div><p>Docker aplinka užtikrina pakartojamą paleidimą, o serverio API atskiria išorinius srautus ir paslaptis nuo naršyklės.</p></header>
        <div className="flow-grid">{flow.map(([number, title, copy]) => <article key={number}><span>{number}</span><div className="flow-line" /><h3>{title}</h3><p>{copy}</p></article>)}</div>
        <div className="architecture-strip"><div><small>ĮVESTIS</small><b>MISP · CSV · RSS · OPML</b></div><i>→</i><div><small>APDOROJIMAS</small><b>FASTAPI · AI VERTIMAS</b></div><i>→</i><div><small>IŠVESTIS</small><b>ŽEMĖLAPIS · RADARAS · IOC</b></div></div>
      </section>

      <section className="sources section-wrap">
        <div className="source-shot"><Image src="/screens/feeds-dark.png" width={1264} height={710} alt="SIEM.LT MISP ir RSS srautų valdymo ekranas" /></div>
        <div className="source-copy"><span className="section-index">05 / ŠALTINIAI</span><h2>Atvira kilmė.<br />Aiški kontrolė.</h2><p>Įtrauktas visas oficialus MISP OSINT sąrašas. Pirmieji trys šaltiniai pažymėti pagal projekto numatytąją konfigūraciją, o likusius galima įjungti vienu paspaudimu.</p><div className="source-list"><span>abuse.ch SSL IPBL</span><span>AlienVault Reputation</span><span>Emerging Threats blockrules</span><span>+ 85 oficialūs šaltiniai</span></div><p className="small-note">Palaikomi MISP manifest/Event JSON, tiesioginis JSON, CSV ir freetext. RSS kanalus galima be papildomų teisių pridėti, įjungti, išjungti, pašalinti arba importuoti iš OPML.</p></div>
      </section>

      <section className="install section-wrap" id="diegimas">
        <div className="install-copy"><span className="section-index">06 / DIEGIMAS</span><h2>Lokaliai.<br />Per kelias minutes.</h2><p>Vienas Docker Compose failas paleidžia skydelį, API ir foninius atnaujinimus. Administratoriaus tokenas saugo MISP bei AI nustatymus, o RSS valdomas be papildomų teisių. AI raktai į nustatymų failą nerašomi.</p><div className="requirements"><span>Docker 24+</span><span>Compose v2+</span><span>macOS / Linux / Windows</span></div>
          <div className="download">
            <a className="button primary" href={REPO} target="_blank" rel="noopener noreferrer">Atsisiųsti iš GitHub <span>↗</span></a>
            <a className="button ghost" href={RELEASE_ZIP}>v0.4.1 · .zip archyvas</a>
          </div>
          <p className="download-note">Visas kodas ir Docker konfigūracija — vienoje repozitorijoje, MIT licencija. Konteineris pasiekiamas tik iš <code>127.0.0.1</code>, veikia kaip non-root su read-only failų sistema. AI raktai į nustatymų failą nerašomi.</p></div>
        <div className="terminal" aria-label="SIEM.LT paleidimo komandos"><div><i /><i /><i /><span>terminalas — siem.lt</span></div><pre><code><em># 01 · atsisiųsti</em>{"\n"}git clone {REPO}.git{"\n"}cd siem-lt/Install{"\n\n"}<em># 02 · konfigūracija</em>{"\n"}cp .env.example .env{"\n\n"}<em># 03 · administratoriaus tokenas</em>{"\n"}echo &quot;SIEM_API_TOKEN=$(openssl rand -hex 32)&quot; &gt;&gt; .env{"\n\n"}<em># 04 · paleisti</em>{"\n"}docker compose up --build -d{"\n\n"}<b>✓ SIEM.LT veikia → localhost:8088</b></code></pre></div>
      </section>

      <section className="scope section-wrap" id="roadmap">
        <div className="scope-heading"><span className="section-index">DABAR / TOLIAU</span><h2>Aiški riba.<br />Nuoseklus kelias.</h2></div>
        <div className="scope-columns"><article><span>VEIKIA · v0.4.1</span><h3>Threat Intelligence</h3><ul><li>MISP, CSV, freetext ir RSS</li><li>Interaktyvi MISP IP geolokacija</li><li>IOC eksportas ir patikrinama AI prieiga</li><li>Atskiri intervalai, feed health, audit</li></ul></article><article><span>ROADMAP · v1–v2</span><h3>Pilnas SIEM</h3><ul><li>Syslog / agentų / cloud ingest</li><li>ECS arba OCSF normalizavimas</li><li>Sigma koreliacija ir alertai</li><li>Case management ir SOAR</li></ul></article></div>
      </section>

      <section className="author" id="kontaktas"><div className="author-mark">ŠG</div><div><span className="section-index">PROJEKTO AUTORIUS</span><strong>dr. Šarūnas Grigaliūnas</strong></div><p>Susidomėjote projektu ir norite jį išbandyti?</p><a href="mailto:forall@tuta.com?subject=SIEM.LT%20projekto%20išbandymas">forall@tuta.com <span>↗</span></a></section>
      <footer><a className="logo" href="#pradzia"><span className="logo-bars"><i /><i /><i /></span><span>SIEM<b>.LT</b></span></a><p>Threat Intelligence dabar. Pilnas SIEM — roadmap.</p><span>© 2026 · LIETUVA</span></footer>
    </main>
  );
}
