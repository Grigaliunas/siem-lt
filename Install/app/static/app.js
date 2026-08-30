const appState = {
  config: null,
  news: [],
  misp: [],
  attacks: [],
  countries: [],
  rssMeta: { mode: "demo", updated_at: null },
  mispMeta: { mode: "demo", updated_at: null },
  attackMeta: { mode: "demo", updated_at: null, total_ips: 0, located_ips: 0, unresolved_ips: 0 },
  metrics: null,
  health: null,
  feedStatus: { rss: [], misp: [] },
  radarQuery: "",
  radarSeverity: "all",
  world: null,
  scope: "world",
  countryFilter: "all",
  mapHits: [],
  mapInitialized: false,
  paused: false,
  themeChoice: localStorage.getItem("siem-theme-choice") || "dark",
};

const $ = (selector, parent = document) => parent.querySelector(selector);
const $$ = (selector, parent = document) => [...parent.querySelectorAll(selector)];
const api = async (url, options = {}) => {
  const token = sessionStorage.getItem("siem-api-token") || "";
  const response = await fetch(url, {
    ...options,
    headers: { "Content-Type": "application/json", ...(token ? { "X-SIEM-Token": token } : {}), ...(options.headers || {}) },
  });
  if (!response.ok) {
    let message = "Įvyko klaida";
    try { message = (await response.json()).detail || message; } catch (_) {}
    throw new Error(message);
  }
  return response.status === 204 ? null : response.json();
};

function toast(message, error = false) {
  const element = $("#toast");
  element.textContent = message;
  element.className = error ? "show error" : "show";
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { element.className = ""; }, 3200);
}

function effectiveTheme(choice = appState.themeChoice) {
  if (choice !== "system") return choice;
  return matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
}

function setTheme(choice) {
  appState.themeChoice = choice;
  localStorage.setItem("siem-theme-choice", choice);
  document.documentElement.dataset.theme = effectiveTheme(choice);
  $$("[data-theme-choice]").forEach((button) => button.classList.toggle("active", button.dataset.themeChoice === choice));
}

function showView(name) {
  $$(".view").forEach((view) => view.classList.toggle("active", view.id === `view-${name}`));
  $$(".nav-item").forEach((item) => item.classList.toggle("active", item.dataset.view === name));
  history.replaceState(null, "", `#${name}`);
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function tickClock() {
  $("#clock").textContent = new Intl.DateTimeFormat("lt-LT", { hour: "2-digit", minute: "2-digit", second: "2-digit" }).format(new Date());
}

function renderNews() {
  const list = $("#news-list");
  list.innerHTML = appState.news.slice(0, 7).map((item, index) => `
    <a class="news-item ${item.severity}" href="${escapeHtml(item.link)}" target="_blank" rel="noreferrer">
      <span class="news-index">${String(index + 1).padStart(2, "0")}</span>
      <div>
        <div class="news-meta"><b>${escapeHtml(item.category)}</b><i></i><span>${escapeHtml(item.source)}</span><span>${escapeHtml(item.published)}</span>${item.translated ? '<mark>VERSTA AI</mark>' : ''}</div>
        <h3>${escapeHtml(item.title)}</h3>
        <p>${escapeHtml(item.summary)}</p>
      </div>
    </a>`).join("") || `<div class="empty-state">Aktyviuose RSS kanaluose įrašų nėra.</div>`;

  const counts = { critical: 0, high: 0, medium: 0 };
  appState.news.forEach((item) => { counts[item.severity] = (counts[item.severity] || 0) + 1; });
  Object.entries(counts).forEach(([key, value]) => { const el = $(`#count-${key}`); if (el) el.textContent = String(value).padStart(2, "0"); });
  $("#count-sources").textContent = String(new Set(appState.news.map((item) => item.source)).size).padStart(2, "0");
  const filtered = appState.news.filter((item) => {
    const matchesSeverity = appState.radarSeverity === "all" || item.severity === appState.radarSeverity;
    const haystack = `${item.title} ${item.summary} ${item.source}`.toLowerCase();
    return matchesSeverity && haystack.includes(appState.radarQuery);
  });
  $("#radar-story-grid").innerHTML = filtered.map((item, index) => `
    <article class="radar-story ${item.severity}">
      <div class="story-meta"><span>${String(index + 1).padStart(2, "0")} / ${escapeHtml(item.category)}${item.translated ? " · VERSTA AI" : ""}</span><span>${escapeHtml(item.published)}</span></div>
      <h2>${escapeHtml(item.title)}</h2>
      <p>${escapeHtml(item.summary)}</p>
      <div class="story-action"><div><b>REKOMENDACIJA</b><br />${recommendation(item.severity)}</div><a href="${escapeHtml(item.link)}" target="_blank" rel="noreferrer">Pirminis šaltinis ↗</a></div>
    </article>`).join("") || '<div class="empty-state">Pagal pasirinktus filtrus naujienų nėra.</div>';
}

function recommendation(severity) {
  if (severity === "critical") return "Nedelsiant patikrinti paveiktų technologijų inventorių ir pirminio šaltinio nurodymus.";
  if (severity === "high") return "Per 24 val. įvertinti aktualumą organizacijai ir suplanuoti apsaugos veiksmus.";
  return "Stebėti signalą ir įtraukti į artimiausią grėsmių peržiūrą.";
}

function renderMisp() {
  $("#misp-list").innerHTML = appState.misp.slice(0, 5).map((item) => `
    <article class="misp-item" data-threat="${item.threat}">
      <span><b>${escapeHtml(item.type)}</b><i>${escapeHtml(item.age)} · ${escapeHtml(item.confidence ?? 60)}%</i></span>
      <code title="${escapeHtml(item.value)}">${escapeHtml(item.value)}</code>
      <div class="ioc-footer"><small>${escapeHtml(item.source)}</small><button data-copy-ioc="${escapeHtml(item.value)}" type="button">Kopijuoti</button>${iocLookupUrl(item) ? `<a href="${iocLookupUrl(item)}" target="_blank" rel="noreferrer">VT ↗</a>` : ""}</div>
    </article>`).join("");
  $$('[data-copy-ioc]').forEach((button) => button.addEventListener("click", async () => {
    await navigator.clipboard.writeText(button.dataset.copyIoc); toast("IOC nukopijuotas");
  }));
}

function iocLookupUrl(item) {
  const value = encodeURIComponent(item.value || "");
  if (["ip-src", "ip-dst"].includes(item.type)) return `https://www.virustotal.com/gui/ip-address/${value}`;
  if (item.type === "domain") return `https://www.virustotal.com/gui/domain/${value}`;
  if (["md5", "sha1", "sha256", "sha512"].includes(item.type)) return `https://www.virustotal.com/gui/file/${value}`;
  if (item.type === "url") return `https://www.virustotal.com/gui/search/${value}`;
  return "";
}

function renderFeedConfig() {
  if (!appState.config) return;
  const mispFeeds = appState.config.misp_feeds;
  const rssFeeds = appState.config.rss_feeds;
  $("#active-misp-count").textContent = mispFeeds.filter((feed) => feed.enabled).length;
  $("#feed-total-active").textContent = mispFeeds.filter((feed) => feed.enabled).length + rssFeeds.filter((feed) => feed.enabled).length;
  renderMispFeedRows(mispFeeds);
  $("#rss-feed-list").innerHTML = rssFeeds.map((feed) => `
    <div class="rss-config-row">
      <div><b>${escapeHtml(feed.name)}</b><small>${escapeHtml(feed.category)} · ${escapeHtml(feed.url)}</small>${renderFeedStatus("rss", feed.id)}</div>
      <label class="toggle"><input type="checkbox" data-rss-id="${feed.id}" ${feed.enabled ? "checked" : ""} /><span></span></label>
      <button class="remove-feed" data-delete-rss="${feed.id}" title="Pašalinti">×</button>
    </div>`).join("");
  wireFeedInputs();
  renderAiConfig();
  renderRssInterval();
}

function renderMispFeedRows(feeds) {
  $("#misp-feed-list").innerHTML = feeds.map((feed) => `
    <div class="feed-row" data-search="${escapeHtml((feed.name + " " + feed.provider).toLowerCase())}">
      <div class="feed-name"><b>${escapeHtml(feed.name)}</b><small>${escapeHtml(feed.url)}</small>${renderFeedStatus("misp", feed.id)}</div>
      <span class="feed-provider">${escapeHtml(feed.provider)}</span>
      <span class="format-badge">${escapeHtml(feed.format)}</span>
      <div>
        ${feed.custom ? `<button class="remove-feed" data-delete-misp="${feed.id}" title="Pašalinti">×</button>` : ""}
        <label class="toggle"><input type="checkbox" data-misp-id="${feed.id}" ${feed.enabled ? "checked" : ""} /><span></span></label>
      </div>
    </div>`).join("");
}

function renderFeedStatus(kind, id) {
  const status = (appState.feedStatus[kind] || []).find((item) => item.id === id);
  if (!status) return '<small class="feed-health idle">Dar netikrinta</small>';
  return `<small class="feed-health ${status.ok ? "ok" : "error"}">${status.ok ? `Veikia · ${status.count} įraš.` : `Klaida · ${escapeHtml(status.error || "nepasiekiama")}`}</small>`;
}

function wireFeedInputs() {
  $$('[data-misp-id]').forEach((input) => input.addEventListener("change", saveMispSelection));
  $$('[data-rss-id]').forEach((input) => input.addEventListener("change", saveRssSelection));
  $$('[data-delete-misp]').forEach((button) => button.addEventListener("click", () => deleteFeed("misp", button.dataset.deleteMisp)));
  $$('[data-delete-rss]').forEach((button) => button.addEventListener("click", () => deleteFeed("rss", button.dataset.deleteRss)));
}

async function saveMispSelection() {
  const ids = $$('[data-misp-id]:checked').map((input) => input.dataset.mispId);
  try {
    await api("/api/misp/feeds", { method: "PUT", body: JSON.stringify({ ids }) });
    appState.config.misp_feeds.forEach((feed) => { feed.enabled = ids.includes(feed.id); });
    renderFeedConfig(); toast("MISP šaltinių pasirinkimas išsaugotas");
  } catch (error) { toast(error.message, true); }
}

async function saveRssSelection() {
  const ids = $$('[data-rss-id]:checked').map((input) => input.dataset.rssId);
  try {
    await api("/api/rss/feeds", { method: "PUT", body: JSON.stringify({ ids }) });
    appState.config.rss_feeds.forEach((feed) => { feed.enabled = ids.includes(feed.id); });
    renderFeedConfig(); toast("RSS kanalų pasirinkimas išsaugotas");
  } catch (error) { toast(error.message, true); }
}

async function deleteFeed(type, id) {
  try {
    await api(`/api/${type}/feeds/${id}`, { method: "DELETE" });
    appState.config[`${type}_feeds`] = appState.config[`${type}_feeds`].filter((feed) => feed.id !== id);
    renderFeedConfig(); toast("Šaltinis pašalintas");
  } catch (error) { toast(error.message, true); }
}

function renderAiConfig() {
  const ai = appState.config.ai;
  const status = $("#ai-config-status");
  status.textContent = ai.validated ? (ai.model ? "Paruošta" : "Ryšys patikrintas") : (ai.configured ? "Raktą reikia patikrinti" : "Nesukonfigūruota");
  status.classList.toggle("ok", Boolean(ai.validated));
  const keyName = $('#ai-key-form input[name="key_name"]');
  if (!keyName.value && ai.key_name) keyName.value = ai.key_name;
  const panel = $("#ai-model-form");
  const select = $('#ai-model-form select[name="model"]');
  const models = Array.isArray(ai.models) ? ai.models : [];
  select.innerHTML = models.map((model) => `<option value="${escapeHtml(model)}" ${model === ai.model ? "selected" : ""}>${escapeHtml(model)}</option>`).join("");
  panel.hidden = !ai.validated || !models.length;
}

function renderRssInterval() {
  const input = $('#rss-interval-form input[name="minutes"]');
  const minutes = Number(appState.config?.settings?.rss_refresh_minutes || 180);
  input.value = String(minutes);
}

function renderAccessConfig() {
  const configured = Boolean(sessionStorage.getItem("siem-api-token"));
  const status = $("#access-status");
  status.textContent = configured ? "Tokenas įvestas" : "Neįvestas";
  status.classList.toggle("ok", configured);
}

function formatUpdated(value) {
  if (!value) return "neatnaujinta";
  try { return new Intl.DateTimeFormat("lt-LT", { dateStyle: "short", timeStyle: "short" }).format(new Date(value)); }
  catch (_) { return value; }
}

function countryName(code, fallback = "Nežinoma") {
  if (!code) return fallback || "Nežinoma";
  try { return new Intl.DisplayNames(["lt"], { type: "region" }).of(code) || fallback || code; }
  catch (_) { return fallback || code; }
}

function renderMapSummary() {
  const meta = appState.attackMeta;
  const located = Number(meta.located_ips || 0);
  const total = Number(meta.total_ips || 0);
  $("#metric-events").textContent = new Intl.NumberFormat("lt-LT").format(total);
  $("#metric-threats").textContent = new Intl.NumberFormat("lt-LT").format(located);
  $("#metric-critical").textContent = `${appState.countries.length} šalių · ${Math.max(0, total - located)} negeolokuota`;
  $("#metric-mode").textContent = String(meta.mode || "demo").toUpperCase();
  $("#metric-updated").textContent = formatUpdated(meta.updated_at);

  const select = $("#map-country-filter");
  const options = appState.countries.map((country) => ({
    code: country.country_code || "unknown",
    label: countryName(country.country_code, country.country),
    count: country.count,
  })).sort((a, b) => b.count - a.count || a.label.localeCompare(b.label, "lt"));
  select.innerHTML = `<option value="all">VISOS · ${located}</option>${options.map((item) => `<option value="${escapeHtml(item.code)}">${escapeHtml(item.label.toUpperCase())} · ${item.count}</option>`).join("")}`;
  if (options.some((item) => item.code === appState.countryFilter)) select.value = appState.countryFilter;
  else { appState.countryFilter = "all"; select.value = "all"; }

  const visible = appState.attacks.filter((item) => appState.countryFilter === "all" || item.country_code === appState.countryFilter);
  $("#attack-alternative").textContent = visible.length
    ? `MISP IP geolokacijos: ${visible.slice(0, 25).map((item) => `${item.ip}, ${countryName(item.country_code, item.country)}, ${item.severity}`).join("; ")}.`
    : "Geolokuotų MISP IP indikatorių pagal pasirinktą filtrą nėra.";
  if (visible.length) updateTicker(visible[0]);
  else {
    $("#ticker-country").textContent = "Duomenų nėra";
    $("#ticker-type").textContent = "Pakeiskite sritį arba šalies filtrą";
    $("#ticker-time").textContent = "—";
  }
}

function renderOperationalState() {
  const rssMode = appState.rssMeta.mode || "demo";
  const mispMode = appState.mispMeta.mode || "demo";
  const mapMode = appState.attackMeta.mode || mispMode;
  const banner = $("#data-mode-banner");
  const hasLive = mapMode === "live";
  const hasStale = mapMode === "stale";
  banner.className = `data-mode-banner ${hasLive ? "live" : hasStale ? "stale" : "demo"}`;
  banner.innerHTML = `<b>ŽEMĖLAPIS: MISP ${mapMode.toUpperCase()}</b><span>${appState.attackMeta.located_ips || 0}/${appState.attackMeta.total_ips || 0} IP geolokuota · RSS: ${rssMode.toUpperCase()} · vieta yra apytikslė.</span>`;
  $("#map-mode-badge").textContent = mapMode.toUpperCase();
  renderMapSummary();
}

function renderMetrics() {
  if (!appState.metrics) return;
  $("#risk-score").textContent = appState.metrics.risk_index;
  renderMapSummary();
}

function renderHealth() {
  const indicator = $("#system-status");
  const label = $("#system-status-label");
  if (!appState.health || appState.health.status !== "ok") {
    indicator.classList.add("error"); label.textContent = "API nepasiekiama";
    $("#health-summary").textContent = "API nepasiekiama. Patikrinkite Docker konteinerį.";
    return;
  }
  indicator.classList.remove("error");
  label.textContent = appState.health.refresh_in_progress ? "Atnaujinama" : "Veikia";
  $("#health-summary").textContent = `v${appState.health.version} · RSS kas ${appState.health.rss_refresh_minutes || "—"} min. · MISP kas ${appState.health.misp_refresh_minutes || "—"} min. · šaltiniai OK ${appState.health.feeds_ok} · klaidos ${appState.health.feeds_error}`;
}

async function pollHealth() {
  try { appState.health = await api("/api/health"); }
  catch (_) { appState.health = null; }
  renderHealth();
}

async function reloadOperationalMeta() {
  const [metrics, feedStatus, health] = await Promise.all([api("/api/metrics"), api("/api/feed-status"), api("/api/health")]);
  Object.assign(appState, { metrics, feedStatus, health });
  renderMetrics(); renderFeedConfig(); renderHealth(); renderOperationalState();
}

async function reloadMapData() {
  try {
    const response = await api("/api/misp/map");
    appState.attacks = response.items || [];
    appState.countries = response.countries || [];
    appState.attackMeta = response;
    renderOperationalState();
  } catch (_) {}
}

function escapeHtml(value = "") {
  return String(value).replace(/[&<>'"]/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;" })[character]);
}

async function loadData() {
  $("#news-list").innerHTML = '<div class="empty-state skeleton">Kraunami RSS signalai…</div>';
  $("#misp-list").innerHTML = '<div class="empty-state skeleton">Kraunami IOC…</div>';
  try {
    const [config, newsResponse, mispResponse, attackResponse, metrics, feedStatus, health, world] = await Promise.all([
      api("/api/config"), api("/api/rss/items"), api("/api/misp/top"), api("/api/misp/map"), api("/api/metrics"), api("/api/feed-status"), api("/api/health"), fetch("/assets/world.geojson").then((response) => response.json()),
    ]);
    Object.assign(appState, {
      config,
      news: newsResponse.items,
      misp: mispResponse.items,
      attacks: attackResponse.items,
      countries: attackResponse.countries || [],
      rssMeta: newsResponse,
      mispMeta: mispResponse,
      attackMeta: attackResponse,
      metrics,
      feedStatus,
      health,
      world,
    });
    renderNews(); renderMisp(); renderFeedConfig(); renderAccessConfig(); renderOperationalState(); renderMetrics(); renderHealth(); initMap();
  } catch (error) { toast(`Nepavyko įkelti sistemos duomenų: ${error.message}`, true); }
}

function setupForms() {
  $("#access-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const token = new FormData(event.currentTarget).get("token")?.toString().trim() || "";
    if (!token) { toast("Įveskite administratoriaus tokeną", true); return; }
    sessionStorage.setItem("siem-api-token", token);
    event.currentTarget.reset(); renderAccessConfig(); toast("Tokenas išsaugotas šiai naršyklės sesijai");
  });
  $("#misp-form").addEventListener("submit", async (event) => {
    event.preventDefault(); const form = new FormData(event.currentTarget);
    try {
      const item = await api("/api/misp/feeds", { method: "POST", body: JSON.stringify(Object.fromEntries(form)) });
      appState.config.misp_feeds.unshift(item); event.currentTarget.reset(); renderFeedConfig(); toast("MISP šaltinis pridėtas");
    } catch (error) { toast(error.message, true); }
  });
  $("#rss-form").addEventListener("submit", async (event) => {
    event.preventDefault(); const form = new FormData(event.currentTarget);
    try {
      const item = await api("/api/rss/feeds", { method: "POST", body: JSON.stringify(Object.fromEntries(form)) });
      appState.config.rss_feeds.unshift(item); event.currentTarget.reset(); renderFeedConfig(); toast("RSS kanalas pridėtas");
    } catch (error) { toast(error.message, true); }
  });
  $("#opml-input").addEventListener("change", async (event) => {
    const file = event.target.files[0]; if (!file) return;
    try {
      const result = await api("/api/rss/import-opml", { method: "POST", body: JSON.stringify({ content: await file.text() }) });
      appState.config = await api("/api/config"); renderFeedConfig(); toast(`Importuota RSS kanalų: ${result.imported}`);
    } catch (error) { toast(error.message, true); } finally { event.target.value = ""; }
  });
  $("#ai-key-form").addEventListener("submit", async (event) => {
    event.preventDefault(); const form = new FormData(event.currentTarget); const button = $("#test-ai-key");
    button.disabled = true; button.textContent = "Tikrinama…";
    try {
      const ai = await api("/api/ai/test-key", { method: "POST", body: JSON.stringify({ key_name: form.get("key_name"), api_key: form.get("api_key") }) });
      appState.config.ai = ai; event.currentTarget.elements.api_key.value = ""; renderAiConfig(); toast("Ryšys veikia. Pasirinkite modelį");
    } catch (error) { toast(error.message, true); }
    finally { button.disabled = false; button.textContent = "Patikrinti ryšį"; }
  });
  $("#ai-model-form").addEventListener("submit", async (event) => {
    event.preventDefault(); const model = new FormData(event.currentTarget).get("model");
    try {
      const ai = await api("/api/ai/model", { method: "PUT", body: JSON.stringify({ model }) });
      appState.config.ai = ai; renderAiConfig(); toast("AI modelis pasirinktas");
    } catch (error) { toast(error.message, true); }
  });
  $("#rss-interval-form").addEventListener("submit", async (event) => {
    event.preventDefault(); const minutes = Number(new FormData(event.currentTarget).get("minutes"));
    try {
      const result = await api("/api/settings/rss-interval", { method: "PUT", body: JSON.stringify({ minutes }) });
      appState.config.settings.rss_refresh_minutes = result.minutes; renderRssInterval(); await pollHealth(); toast(`Signalų santrauka bus atnaujinama kas ${result.minutes} min.`);
    }
    catch (error) { toast(error.message, true); }
  });
}

function setupActions() {
  $$("[data-view]").forEach((button) => button.addEventListener("click", () => showView(button.dataset.view)));
  $$("[data-view-target]").forEach((button) => button.addEventListener("click", () => showView(button.dataset.viewTarget)));
  $("#theme-toggle").addEventListener("click", () => setTheme(effectiveTheme() === "dark" ? "light" : "dark"));
  $$("[data-theme-choice]").forEach((button) => button.addEventListener("click", () => setTheme(button.dataset.themeChoice)));
  matchMedia("(prefers-color-scheme: light)").addEventListener("change", () => { if (appState.themeChoice === "system") setTheme("system"); });
  $("#misp-search").addEventListener("input", (event) => {
    const query = event.target.value.trim().toLowerCase();
    $$(".feed-row", $("#misp-feed-list")).forEach((row) => { row.hidden = !row.dataset.search.includes(query); });
  });
  $("#radar-search").addEventListener("input", (event) => { appState.radarQuery = event.target.value.trim().toLowerCase(); renderNews(); });
  $("#radar-severity").addEventListener("change", (event) => { appState.radarSeverity = event.target.value; renderNews(); });
  $("#map-country-filter").addEventListener("change", (event) => {
    appState.countryFilter = event.target.value;
    $("#map-tooltip").hidden = true;
    renderMapSummary();
  });
  $("#clear-token").addEventListener("click", () => { sessionStorage.removeItem("siem-api-token"); renderAccessConfig(); toast("Sesijos tokenas pašalintas"); });
  $("#refresh-all").addEventListener("click", async () => {
    const button = $("#refresh-all"); button.disabled = true; button.textContent = "Atnaujinama…";
    try {
      const result = await api("/api/refresh", { method: "POST" });
      appState.news = result.rss.items; appState.rssMeta = result.rss;
      appState.misp = result.misp.items; appState.mispMeta = result.misp;
      renderNews(); renderMisp(); await Promise.all([reloadOperationalMeta(), reloadMapData()]); toast("Visi šaltiniai atnaujinti");
    } catch (error) { toast(error.message, true); }
    finally { button.disabled = false; button.textContent = "Atnaujinti viską"; }
  });
  $("#refresh-rss").addEventListener("click", async () => {
    const button = $("#refresh-rss"); button.classList.add("loading");
    try { const result = await api("/api/rss/refresh", { method: "POST" }); appState.news = result.items; appState.rssMeta = result; renderNews(); await reloadOperationalMeta(); toast(result.live ? "RSS naujienos atnaujintos" : `RSS būsena: ${result.mode}`); }
    catch (error) { toast(error.message, true); } finally { button.classList.remove("loading"); }
  });
  $("#sync-misp").addEventListener("click", async () => {
    const button = $("#sync-misp"); button.classList.add("loading");
    try { const result = await api("/api/misp/sync", { method: "POST" }); appState.misp = result.items; appState.mispMeta = result; renderMisp(); await Promise.all([reloadOperationalMeta(), reloadMapData()]); toast(result.live ? "MISP indikatoriai ir žemėlapis sinchronizuoti" : `MISP būsena: ${result.mode}`); }
    catch (error) { toast(error.message, true); } finally { button.classList.remove("loading"); }
  });
  $("#pause-map").addEventListener("click", (event) => { appState.paused = !appState.paused; event.currentTarget.textContent = appState.paused ? "▶" : "Ⅱ"; });
}

function initMap() {
  if (appState.mapInitialized) return;
  appState.mapInitialized = true;
  const canvas = $("#attack-map");
  const context = canvas.getContext("2d");
  let frame = 0;
  const resize = () => {
    const rect = canvas.getBoundingClientRect(); const ratio = devicePixelRatio || 1;
    canvas.width = Math.max(1, rect.width * ratio); canvas.height = Math.max(1, rect.height * ratio); context.setTransform(ratio, 0, 0, ratio, 0, 0);
  };
  new ResizeObserver(resize).observe(canvas); resize();
  $$("[data-scope]").forEach((button) => button.addEventListener("click", () => {
    appState.scope = button.dataset.scope; $$("[data-scope]").forEach((item) => item.classList.toggle("active", item === button));
    const labels = { world: ["VISAS PASAULIS", "MISP IP geolokacija"], eu: ["EUROPA", "Geolokuoti Europos IOC"], lt: ["LIETUVA", "Geolokuoti Lietuvos IOC"] };
    $("#map-caption").innerHTML = `<b>${labels[appState.scope][0]}</b><span>${labels[appState.scope][1]}</span>`;
  }));

  const draw = () => {
    if (!appState.paused) frame += .012;
    drawMap(context, canvas.clientWidth, canvas.clientHeight, frame);
    requestAnimationFrame(draw);
  };
  draw();
  let ticker = 0;
  setInterval(() => {
    if (appState.paused || !appState.attacks.length) return;
    const visible = appState.attacks.filter((item) => appState.countryFilter === "all" || item.country_code === appState.countryFilter);
    if (!visible.length) return;
    ticker = (ticker + 1) % visible.length;
    updateTicker(visible[ticker]);
  }, 2700);

  canvas.addEventListener("pointermove", (event) => {
    const rect = canvas.getBoundingClientRect();
    const x = event.clientX - rect.left; const y = event.clientY - rect.top;
    const hit = [...appState.mapHits].reverse().find((item) => Math.hypot(item.x - x, item.y - y) <= item.radius);
    canvas.style.cursor = hit ? "pointer" : "default";
    if (hit) showMapTooltip(hit.item, hit.x, hit.y);
    else if (!$("#map-tooltip").classList.contains("pinned")) $("#map-tooltip").hidden = true;
  });
  canvas.addEventListener("pointerleave", () => {
    if (!$("#map-tooltip").classList.contains("pinned")) $("#map-tooltip").hidden = true;
    canvas.style.cursor = "default";
  });
  canvas.addEventListener("click", () => {
    const tooltip = $("#map-tooltip");
    if (!tooltip.hidden) tooltip.classList.toggle("pinned");
  });
  let keyboardIndex = -1;
  canvas.addEventListener("keydown", (event) => {
    if (!["ArrowRight", "ArrowLeft", "Enter"].includes(event.key) || !appState.mapHits.length) return;
    event.preventDefault();
    keyboardIndex = event.key === "ArrowLeft" ? Math.max(0, keyboardIndex - 1) : (keyboardIndex + 1) % appState.mapHits.length;
    const hit = appState.mapHits[keyboardIndex];
    showMapTooltip(hit.item, hit.x, hit.y);
  });
}

function updateTicker(item) {
  $("#ticker-country").textContent = countryName(item.country_code, item.country);
  $("#ticker-type").textContent = `${item.ip} · ${String(item.severity || "medium").toUpperCase()} · ${item.confidence || 0}%`;
  $("#ticker-time").textContent = item.age || "nenurodyta";
}

function showMapTooltip(item, x, y) {
  const tooltip = $("#map-tooltip");
  const stage = tooltip.parentElement;
  const location = [countryName(item.country_code, item.country), item.city].filter(Boolean).join(" · ");
  tooltip.innerHTML = `<b>${escapeHtml(item.ip)}</b><span>${escapeHtml(location)}</span><small>${escapeHtml(String(item.severity || "medium").toUpperCase())} · patikimumas ${escapeHtml(item.confidence || 0)}%</small><small>${escapeHtml(item.source || "MISP")}</small>`;
  tooltip.hidden = false;
  tooltip.style.left = `${Math.min(Math.max(12, x + 14), Math.max(12, stage.clientWidth - 230))}px`;
  tooltip.style.top = `${Math.min(Math.max(12, y - 24), Math.max(12, stage.clientHeight - 112))}px`;
  updateTicker(item);
}

function countryCenter(code) {
  const feature = appState.world?.features.find((item) => item.properties?.ISO_A2 === code);
  const longitude = Number(feature?.properties?.LABEL_X); const latitude = Number(feature?.properties?.LABEL_Y);
  return Number.isFinite(longitude) && Number.isFinite(latitude) ? [longitude, latitude] : null;
}

function drawMap(ctx, width, height, phase) {
  if (!appState.world || !width || !height) return;
  ctx.clearRect(0, 0, width, height);
  const styles = getComputedStyle(document.documentElement);
  const line = styles.getPropertyValue("--line").trim(); const text = styles.getPropertyValue("--muted").trim(); const accent = styles.getPropertyValue("--accent").trim();
  const bounds = appState.scope === "world" ? [-180, -58, 180, 84] : appState.scope === "eu" ? [-25, 33, 48, 73] : [20.4, 53.7, 27.1, 56.7];
  const margin = appState.scope === "world" ? 24 : 18;
  const project = ([lon, lat]) => [margin + ((lon - bounds[0]) / (bounds[2] - bounds[0])) * (width - margin * 2), margin + ((bounds[3] - lat) / (bounds[3] - bounds[1])) * (height - margin * 2)];

  ctx.save(); ctx.strokeStyle = line; ctx.lineWidth = .45; ctx.globalAlpha = .35;
  const gridStep = appState.scope === "lt" ? 1 : appState.scope === "eu" ? 10 : 30;
  for (let lon = Math.ceil(bounds[0] / gridStep) * gridStep; lon <= bounds[2]; lon += gridStep) { const x = project([lon, bounds[1]])[0]; ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, height); ctx.stroke(); }
  for (let lat = Math.ceil(bounds[1] / gridStep) * gridStep; lat <= bounds[3]; lat += gridStep) { const y = project([bounds[0], lat])[1]; ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(width, y); ctx.stroke(); }
  ctx.restore();

  const colors = { critical: styles.getPropertyValue("--red").trim(), high: styles.getPropertyValue("--orange").trim(), medium: accent, low: styles.getPropertyValue("--cyan").trim() };
  const countryRows = new Map(appState.countries.map((country) => [country.country_code, country]));
  const maxCountryCount = Math.max(1, ...appState.countries.map((country) => country.count || 0));
  ctx.save(); ctx.strokeStyle = text; ctx.lineWidth = .55;
  appState.world.features.forEach((feature) => {
    const geometry = feature.geometry; if (!geometry) return;
    const country = countryRows.get(feature.properties?.ISO_A2);
    const selected = appState.countryFilter === "all" || feature.properties?.ISO_A2 === appState.countryFilter;
    ctx.fillStyle = country && selected ? colors[country.severity] || accent : line;
    ctx.globalAlpha = country && selected ? .16 + .42 * (country.count / maxCountryCount) : .34;
    const polygons = geometry.type === "Polygon" ? [geometry.coordinates] : geometry.coordinates;
    polygons.forEach((polygon) => {
      polygon.forEach((ring) => {
        ctx.beginPath(); let visible = false;
        ring.forEach((coord, index) => { const point = project(coord); if (coord[0] >= bounds[0] - 10 && coord[0] <= bounds[2] + 10 && coord[1] >= bounds[1] - 10 && coord[1] <= bounds[3] + 10) visible = true; index ? ctx.lineTo(...point) : ctx.moveTo(...point); });
        if (visible) { ctx.closePath(); ctx.fill(); ctx.stroke(); }
      });
    });
  });
  ctx.restore();

  appState.mapHits = [];
  appState.attacks.forEach((item, index) => {
    if (appState.countryFilter !== "all" && item.country_code !== appState.countryFilter) return;
    const location = item.location || countryCenter(item.country_code);
    if (!location) return;
    const inView = location[0] >= bounds[0] && location[0] <= bounds[2] && location[1] >= bounds[1] && location[1] <= bounds[3];
    if (!inView) return;
    const base = project(location);
    const jitter = item.location ? 0 : 5;
    const point = [base[0] + Math.sin(index * 12.9898) * jitter, base[1] + Math.cos(index * 78.233) * jitter];
    const color = colors[item.severity] || accent;
    const radius = item.severity === "critical" ? 4.2 : item.severity === "high" ? 3.5 : 3;
    ctx.save();
    ctx.strokeStyle = color; ctx.globalAlpha = .22; ctx.lineWidth = 1;
    ctx.beginPath(); ctx.arc(...point, radius + 4 + Math.sin(phase * 4 + index) * 1.7, 0, Math.PI * 2); ctx.stroke();
    ctx.fillStyle = color; ctx.globalAlpha = .92; ctx.shadowColor = color; ctx.shadowBlur = 10;
    ctx.beginPath(); ctx.arc(...point, radius, 0, Math.PI * 2); ctx.fill();
    ctx.restore();
    appState.mapHits.push({ x: point[0], y: point[1], radius: 10, item });
  });
}

document.addEventListener("DOMContentLoaded", () => {
  setTheme(appState.themeChoice); tickClock(); setInterval(tickClock, 1000);
  renderAccessConfig(); pollHealth(); setInterval(pollHealth, 30000); setInterval(reloadMapData, 30000);
  $("#radar-date").textContent = new Intl.DateTimeFormat("sv-SE").format(new Date());
  setupActions(); setupForms(); loadData();
  const initial = location.hash.replace("#", ""); if (["dashboard", "feeds", "radar", "settings"].includes(initial)) showView(initial);
});
