"use strict";

// Everything that comes out of an email is hostile text. It only reaches the
// page through textContent, and nothing in this file builds HTML from strings.

const $ = (id) => document.getElementById(id);

const state = {
  status: null,       // answer from /api/status
  files: [],          // picked in the upload tab, not analyzed yet
  input: null,        // what the current result came from, kept for re-scoring
  fresh: false,       // true until a newly chosen input has its first result
  results: [],
  selected: null,     // index of the open email in a batch
  sort: { column: "score", descending: true },
  showRawUrls: false,
  request: null,      // AbortController of the request in flight
};

let urlNodes = [];

// which collapsible parts were open before the page is drawn again
let keptOpen = {};

/* helpers */

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = text;
  return node;
}

const ICONS = {
  chevron: "M6 3.5L10.5 8 6 12.5",
  download: "M8 2.5v8M4.8 7.3L8 10.5l3.2-3.2M2.5 13.5h11",
  remove: "M4 4l8 8M12 4l-8 8",
};

function icon(name, className = "") {
  const namespace = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(namespace, "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("class", `icon ${className}`);
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(namespace, "path");
  path.setAttribute("d", ICONS[name]);
  svg.append(path);
  return svg;
}

function add(parent, ...children) {
  parent.append(...children.filter(Boolean));
  return parent;
}

function downloadButton(text, onClick) {
  const node = add(el("button", "button"), icon("download"), el("span", "", text));
  node.type = "button";
  node.addEventListener("click", onClick);
  return node;
}

function plural(count, word) {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}

function defangUrl(url) {
  const [, scheme, host, rest] = url.match(/^([a-z][a-z0-9+.-]*:\/\/)?([^/?#]*)([^]*)$/i);
  return (scheme || "").replace(/^http/i, "hxxp") + host.replaceAll(".", "[.]") + rest;
}

// for sentences that may have a URL somewhere in them
function defangText(text) {
  return text.replace(/\b(?:https?:\/\/|www\.)[^\s'"<>]+/gi, defangUrl);
}

// Remembers the original so the toggle can switch between both forms without
// drawing the whole result again.
function urlText(tag, className, raw, defang) {
  const node = el(tag, className);
  const show = () => { node.textContent = state.showRawUrls ? raw : defang(raw); };
  show();
  urlNodes.push(show);
  return node;
}

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

function download(name, type, text) {
  const link = el("a");
  link.href = URL.createObjectURL(new Blob([text], { type }));
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

function downloadJson(name, data) {
  download(name, "application/json", JSON.stringify(data, null, 2));
}

/* talking to the server */

async function getJson(url, options) {
  let response;
  try {
    response = await fetch(url, options);
  } catch (error) {
    if (error.name === "AbortError") throw error;
    throw new Error("Could not reach the phishnet server. Check that it is still running.");
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `The server answered with status ${response.status}.`);
  return data;
}

function buildForm(input, settings) {
  const form = new FormData();
  if (input.kind === "files") {
    for (const file of input.files) form.append("files", file.blob, file.name);
  } else {
    form.append(input.kind, input.value);
  }
  form.append("weights", JSON.stringify(settings.weights));
  form.append("thresholds", JSON.stringify(settings.thresholds));
  return form;
}

async function runAnalysis(settings) {
  if (state.request) state.request.abort();
  const request = new AbortController();
  state.request = request;

  if (state.fresh) {
    $("analyze").disabled = true;
    $("analyze").textContent = "Analyzing";
    $("output").setAttribute("aria-busy", "true");
    $("live").textContent = "Analyzing";
    renderPlaceholder();
  } else {
    $("rescoring").hidden = false;
  }

  try {
    const data = await getJson("/api/analyze", {
      method: "POST",
      body: buildForm(state.input, settings),
      signal: request.signal,
    });
    state.results = data.results;
    renderResults(!state.fresh);
    announce();
    if (state.fresh) showResultsOnSmallScreens();
    state.fresh = false;
  } catch (error) {
    if (error.name === "AbortError") return;
    if (state.fresh) {
      state.input = null;
      state.results = [];
      state.fresh = false;
      renderFailure(error.message);
    } else {
      $("weights-error").textContent = error.message;
    }
  } finally {
    // an aborted request must not switch off the loading state of the newer one
    if (state.request === request) {
      state.request = null;
      $("analyze").disabled = false;
      $("analyze").textContent = "Analyze";
      $("output").removeAttribute("aria-busy");
      $("rescoring").hidden = true;
    }
  }
}

function announce() {
  if (state.results.length > 1) {
    const { high, medium, low, failed } = countRisks();
    $("live").textContent = `${state.results.length} files: ${high} high, ${medium} medium, ${low} low, ${failed} failed.`;
    return;
  }
  const [first] = state.results;
  $("live").textContent = first.error
    || `${first.file} scored ${first.score.toFixed(1)} out of 100, ${first.risk_label} risk.`;
}

function showResultsOnSmallScreens() {
  if ($("results").getBoundingClientRect().top > window.innerHeight * 0.6) {
    $("results").scrollIntoView();
  }
}

/* one email */

function riskChip(label) {
  return el("span", `risk ${label}`, label.toUpperCase());
}

function sortedSignals(result) {
  const order = state.status.signals.map((signal) => signal.key);
  return [...result.signals].sort((a, b) => order.indexOf(a.key) - order.indexOf(b.key));
}

function renderScoreCard(result) {
  const card = el("section", "panel");

  add(card, add(
    el("div", "card-head"),
    el("h2", "untrusted", result.file),
    downloadButton("Download JSON", () => downloadJson("phishnet-result.json", result)),
  ));

  const score = el("p", "score", result.score.toFixed(1));
  add(score, el("small", "", " / 100"));
  const triggered = triggeredSignals(result).length;
  add(card, add(
    el("div", "score-line"),
    score,
    add(
      el("div", "verdict"),
      riskChip(result.risk_label),
      el("span", "muted", `${triggered} of ${result.signals.length} checks triggered`),
    ),
  ));

  const track = el("div", "track");
  const fill = el("div", `fill ${result.risk_label}`);
  fill.style.width = `${result.score}%`;
  add(track, fill);
  for (const name of ["medium", "high"]) {
    const tick = el("div", "tick");
    tick.style.left = `${result.thresholds[name]}%`;
    add(track, tick);
  }
  add(card, track, add(
    el("div", "scale"),
    el("span", "", "0"),
    el("span", "", `Medium from ${result.thresholds.medium}, high from ${result.thresholds.high}`),
    el("span", "", "100"),
  ));

  add(card, renderSources(result));
  add(card, el("p", "disclaimer", "Weights and cutoffs are starting points, not calibrated against real data."));
  return card;
}

function renderSources(result) {
  const box = el("div", "sources");
  const total = result.signals.reduce((sum, signal) => sum + signal.weight_contribution, 0);
  const stack = el("div", "stack");
  const legend = el("ul", "legend");

  // same 0 to 100 scale as the bar above, unless the points go past 100
  const scale = Math.max(100, total);
  for (const signal of sortedSignals(result)) {
    const points = signal.weight_contribution;
    if (points > 0) {
      const segment = el("div", `segment sig-${signal.key}`);
      segment.style.width = `${(points / scale) * 100}%`;
      segment.title = `${signal.label}: ${points.toFixed(1)} points`;
      add(stack, segment);
    }
    add(legend, add(
      el("li", points > 0 ? "" : "none"),
      el("span", `swatch sig-${signal.key}`),
      el("span", "", signal.label),
      el("span", "mono", points.toFixed(1)),
    ));
  }
  // the legend has the same numbers as text
  stack.setAttribute("aria-hidden", "true");

  add(box, el("h3", "", "Points by signal"), stack, legend);
  if (total > 100) {
    add(box, el("p", "disclaimer", `The signals add up to ${total.toFixed(1)}. The score is capped at 100.`));
  }
  return box;
}

function renderWarnings(result) {
  if (!result.parse_warnings.length) return null;
  const list = el("ul");
  for (const warning of result.parse_warnings) add(list, el("li", "untrusted", warning));
  return add(el("section", "notice"), el("h3", "", "Parse warnings"), list);
}

function renderSummary(result) {
  const list = el("dl", "summary-list");
  const rows = [
    ["From", result.from, "Missing"],
    ["Reply-To", result.reply_to, "Not set"],
    ["Subject", result.subject, "Missing"],
    ["Authentication-Results", result.authentication_results, "No such header"],
  ];
  for (const [name, value, fallback] of rows) {
    const cell = value
      ? urlText("dd", "untrusted" + (name === "Subject" ? "" : " mono"), value, defangText)
      : el("dd", "muted", fallback);
    add(list, el("dt", "", name), cell);
  }
  return add(el("section", "panel"), el("h2", "", "Email summary"), list);
}

function renderSignal(signal, openKey) {
  const top = el("div", "signal-top");
  const meter = el("div", "meter");
  const level = el("div");
  level.style.width = `${signal.severity * 100}%`;
  meter.setAttribute("role", "img");
  meter.setAttribute("aria-label", `Severity ${Math.round(signal.severity * 100)}%`);
  add(meter, level);

  add(
    top,
    el("span", "marker", signal.triggered ? "Triggered" : "Clear"),
    el("h3", "", signal.label),
    meter,
    el("span", "points mono", `+${signal.weight_contribution.toFixed(1)} / ${signal.max_weight}`),
    urlText("p", "one-line untrusted", signal.summary, defangText),
  );

  const className = `signal ${signal.triggered ? "triggered" : "clear"}`;
  if (!signal.details.length) return add(el("div", className), top);

  add(top, icon("chevron", "chevron"));
  const details = collapsible(className, openKey, signal.triggered);
  const list = el("ul", "detail-list mono");
  for (const detail of signal.details) add(list, urlText("li", "untrusted", detail, defangText));
  return add(details, add(el("summary"), top), list);
}

function collapsible(className, openKey, openByDefault) {
  const details = el("details", className);
  details.dataset.openKey = openKey;
  details.open = keptOpen[openKey] ?? openByDefault;
  return details;
}

function renderSignals(result) {
  const panel = el("section", "panel");
  const toggle = el("label", "toggle");
  const box = el("input");
  box.type = "checkbox";
  box.checked = state.showRawUrls;
  box.addEventListener("change", () => {
    state.showRawUrls = box.checked;
    urlNodes.forEach((show) => show());
  });
  add(toggle, box, el("span", "", "Show URLs as written"));

  const list = el("div", "signals");
  for (const signal of sortedSignals(result)) add(list, renderSignal(signal, signal.key));
  return add(panel, add(el("div", "card-head"), el("h2", "", "Signals"), toggle), list);
}

function renderItems(title, items, renderItem) {
  const flagged = items.filter((item) => item.flagged).length;
  const panel = collapsible("panel", title, flagged > 0);
  const count = flagged ? `${items.length}, ${flagged} flagged` : `${items.length}`;
  add(panel, add(
    el("summary", "section-summary"),
    el("h2", "", `${title} (${count})`),
    icon("chevron", "chevron"),
  ));

  if (!items.length) return add(panel, el("p", "muted", "None in this email."));
  const list = el("ul", "items");
  for (const item of items) {
    const row = el("li");
    if (item.flagged) add(row, el("span", "flag", "Flagged"));
    renderItem(row, item);
    if (item.reason) add(row, urlText("p", "item-meta untrusted", item.reason, defangText));
    add(list, row);
  }
  return add(panel, list);
}

function renderLink(row, link) {
  add(row, urlText("p", "mono untrusted", link.href, defangUrl));
  if (!link.display_text) return;
  // link text is often a bare domain, which defangText would leave alone
  const looksLikeUrl = /^\S+\.\S+$/.test(link.display_text);
  const text = add(el("p", "item-meta"), "Shown as: ");
  add(text, urlText("span", "untrusted", link.display_text, looksLikeUrl ? defangUrl : defangText));
  add(row, text);
}

function renderAttachment(row, attachment) {
  add(
    row,
    el("p", "mono untrusted", attachment.filename || "(no file name)"),
    el("p", "item-meta untrusted", `${attachment.content_type}, ${formatSize(attachment.size_bytes)}`),
  );
}

function renderEmail(result) {
  if (result.error) return [errorBox(result.file, result.error)];
  return [
    renderScoreCard(result),
    renderWarnings(result),
    renderSummary(result),
    renderSignals(result),
    renderItems("Links", result.links, renderLink),
    renderItems("Attachments", result.attachments, renderAttachment),
  ].filter(Boolean);
}

/* results area */

function errorBox(title, message) {
  return add(el("section", "panel error-box"), el("h2", "untrusted", title), el("p", "untrusted", message));
}

function renderPlaceholder() {
  const card = el("div", "panel placeholder");
  add(card, el("div", "line short"), el("div", "line tall"), el("div", "line"), el("div", "line"));
  $("output").replaceChildren(card);
}

function renderFailure(message) {
  urlNodes = [];
  $("output").replaceChildren(errorBox("Nothing was analyzed", message));
  $("live").textContent = message;
}

function renderResults(keepOpen) {
  keptOpen = {};
  if (keepOpen) {
    for (const details of $("output").querySelectorAll("details")) {
      keptOpen[details.dataset.openKey] = details.open;
    }
  }
  urlNodes = [];

  if (state.results.length === 1) {
    $("output").replaceChildren(...renderEmail(state.results[0]));
    return;
  }
  const selected = el("div");
  selected.id = "email-result";
  if (state.selected !== null) add(selected, ...renderEmail(state.results[state.selected]));
  $("output").replaceChildren(renderBatch(), selected);
}

/* batch */

const columns = [
  { key: "file", label: "File", value: (result) => result.file.toLowerCase() },
  { key: "from", label: "From", value: (result) => result.from_address },
  { key: "score", label: "Score", value: (result) => result.score, number: true },
  { key: "risk", label: "Risk", value: (result) => result.score },
  { key: "triggered", label: "Triggered", value: (result) => triggeredSignals(result).length, number: true },
];

function triggeredSignals(result) {
  return sortedSignals(result).filter((signal) => signal.triggered);
}

function countRisks() {
  const counts = { high: 0, medium: 0, low: 0, failed: 0 };
  for (const result of state.results) counts[result.error ? "failed" : result.risk_label] += 1;
  return counts;
}

function sortedIndexes() {
  const { value } = columns.find((column) => column.key === state.sort.column);
  const direction = state.sort.descending ? -1 : 1;
  const compare = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
  return state.results.map((_, index) => index).sort((a, b) => {
    const [first, second] = [state.results[a], state.results[b]];
    // failed files have nothing to sort by, so they stay at the bottom
    if (first.error || second.error) return Boolean(first.error) - Boolean(second.error);
    return direction * compare(value(first), value(second));
  });
}

function renderBatch() {
  const panel = el("section", "panel");
  const counts = countRisks();

  add(panel, add(
    el("div", "card-head"),
    el("h2", "", plural(state.results.length, "file")),
    add(
      el("div", "actions"),
      downloadButton("Download JSON (all)", () => downloadJson("phishnet-results.json", state.results)),
      downloadButton("Download CSV", downloadCsv),
    ),
  ));

  const summary = el("ul", "counts");
  for (const label of ["low", "medium", "high"]) {
    add(summary, add(el("li"), el("span", "count", counts[label]), riskChip(label)));
  }
  if (counts.failed) {
    add(summary, add(el("li"), el("span", "count", counts.failed), el("span", "muted", "Not scored")));
  }
  add(panel, summary);

  const table = el("table", "batch");
  const head = el("tr");
  for (const column of columns) {
    const cell = el("th", column.number ? "number" : "");
    cell.scope = "col";
    const sortButton = el("button", "", column.label);
    sortButton.type = "button";
    sortButton.dataset.column = column.key;
    sortButton.addEventListener("click", () => sortBy(column));
    if (state.sort.column === column.key) {
      cell.setAttribute("aria-sort", state.sort.descending ? "descending" : "ascending");
    }
    add(head, add(cell, sortButton));
  }
  const body = el("tbody");
  for (const index of sortedIndexes()) add(body, renderRow(index));
  add(table, add(el("thead"), head), body);

  add(panel, table);
  if (state.selected === null && counts.failed < state.results.length) {
    add(panel, el("p", "muted hint", "Pick a row to see the full result."));
  }
  return panel;
}

function renderRow(index) {
  const result = state.results[index];
  const cell = (label, className, text) => {
    const node = el("td", className, text);
    if (label) node.dataset.label = label;
    return node;
  };

  if (result.error) {
    const message = cell("", "failure untrusted", result.error);
    message.colSpan = columns.length - 1;
    return add(el("tr", "failed"), cell("", "file untrusted", result.file), message);
  }

  const row = el("tr", index === state.selected ? "open" : "");
  // the button is what keyboard users reach, its click bubbles up to the row
  const open = el("button", "", result.file);
  open.type = "button";
  open.setAttribute("aria-expanded", String(index === state.selected));
  row.addEventListener("click", () => openEmail(index));
  return add(
    row,
    add(cell("", "file untrusted"), open),
    cell("From", "mono untrusted", result.from_address || "Missing"),
    cell("Score", "number mono", result.score.toFixed(1)),
    add(cell("Risk", ""), riskChip(result.risk_label)),
    cell("Triggered", "number mono", `${triggeredSignals(result).length} of ${result.signals.length}`),
  );
}

function openEmail(index) {
  state.selected = index;
  renderResults(false);
  const heading = $("email-result").querySelector("h2");
  heading.tabIndex = -1;
  heading.focus({ preventScroll: true });
  $("email-result").scrollIntoView();
}

function sortBy(column) {
  state.sort = {
    column: column.key,
    // numbers are most useful from the top, names from A
    descending: state.sort.column === column.key ? !state.sort.descending : Boolean(column.number) || column.key === "risk",
  };
  renderResults(true);
  $("output").querySelector(`[data-column="${column.key}"]`).focus();
}

function csvCell(value) {
  let text = String(value);
  // a file name such as "=cmd()" would run as a formula in a spreadsheet
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return `"${text.replaceAll('"', '""')}"`;
}

function downloadCsv() {
  const rows = [["file", "score", "risk label", "triggered signals"]];
  for (const index of sortedIndexes()) {
    const result = state.results[index];
    rows.push(result.error
      ? [result.file, "", "error", ""]
      : [result.file, result.score, result.risk_label, triggeredSignals(result).map((signal) => signal.key).join("; ")]);
  }
  // Excel needs the byte order mark to read the file as UTF-8
  download("phishnet-results.csv", "text/csv", "\ufeff" + rows.map((row) => row.map(csvCell).join(",")).join("\r\n") + "\r\n");
}

/* weights panel */

const RESCORE_DELAY_MS = 250;
const SLIDER_MAX = 40;
let rescoreTimer = null;

// every number input in the panel with its default value
const settingInputs = [];

function addSetting(group, key, name, defaultValue, input, marker, slider) {
  settingInputs.push({ group, key, name, defaultValue, input, marker, slider });
  input.addEventListener("input", () => {
    if (slider) moveSlider(slider, input.value);
    onSettingsChanged();
  });
}

function moveSlider(slider, value) {
  slider.value = value;
  // CSS has no way to ask for the slider position, and the track needs it
  slider.style.setProperty("--filled", `${(slider.value / SLIDER_MAX) * 100}%`);
}

function buildWeightsPanel() {
  for (const signal of state.status.signals) {
    const input = el("input");
    Object.assign(input, { type: "number", id: `weight-${signal.key}`, min: 0, max: 100, step: "any" });

    const slider = el("input");
    Object.assign(slider, { type: "range", min: 0, max: SLIDER_MAX, step: 1 });
    slider.setAttribute("aria-label", `${signal.label} slider`);
    slider.addEventListener("input", () => {
      moveSlider(slider, slider.value);
      input.value = slider.value;
      onSettingsChanged();
    });

    const label = el("label", "", signal.label);
    label.htmlFor = input.id;
    const marker = el("span", "changed", "Changed");
    add($("weight-rows"), add(el("div", "weight-row"), add(el("div"), add(label, marker)), input, slider));
    addSetting("weights", signal.key, signal.label, signal.default_weight, input, marker, slider);
  }

  for (const key of ["medium", "high"]) {
    const input = $(`threshold-${key}`);
    addSetting("thresholds", key, `The ${key} threshold`, state.status.default_thresholds[key], input, input.nextElementSibling);
  }
  $("whois-note").hidden = !state.status.whois_installed;
  $("reset-weights").addEventListener("click", () => {
    fillDefaults();
    onSettingsChanged();
  });
  fillDefaults();
  showSettingsState();
}

function fillDefaults() {
  for (const setting of settingInputs) {
    setting.input.value = setting.defaultValue;
    if (setting.slider) moveSlider(setting.slider, setting.defaultValue);
  }
}

function readSettings() {
  const settings = { weights: {}, thresholds: {} };
  for (const { group, key, name, input } of settingInputs) {
    const value = input.valueAsNumber;
    if (!(value >= 0 && value <= 100)) throw new Error(`${name} must be a number from 0 to 100.`);
    settings[group][key] = value;
  }
  if (settings.thresholds.medium >= settings.thresholds.high) {
    throw new Error("The medium threshold must be lower than the high threshold.");
  }
  return settings;
}

function showSettingsState() {
  let total = 0;
  for (const { group, input, marker, defaultValue } of settingInputs) {
    marker.hidden = input.valueAsNumber === defaultValue;
    if (group === "weights") total += input.valueAsNumber || 0;
  }
  total = Number(total.toFixed(2));
  let note = "";
  if (total > 100) note = " The score is capped at 100.";
  if (total < 100) note = ` No email can score above ${total}.`;
  $("weight-total").textContent = `Total is ${total}.${note}`;
}

function onSettingsChanged() {
  showSettingsState();
  clearTimeout(rescoreTimer);
  $("weights-error").textContent = "";
  let settings;
  try {
    settings = readSettings();
  } catch (error) {
    $("weights-error").textContent = error.message;
    return;
  }
  if (state.input) rescoreTimer = setTimeout(() => runAnalysis(settings), RESCORE_DELAY_MS);
}

/* input panel */

const tabs = [...document.querySelectorAll('[role="tab"]')];

function selectTab(tab) {
  for (const other of tabs) {
    const active = other === tab;
    other.setAttribute("aria-selected", String(active));
    other.tabIndex = active ? 0 : -1;
    $(other.getAttribute("aria-controls")).hidden = !active;
  }
  $("input-error").textContent = "";
}

function moveTab(event) {
  const steps = { ArrowRight: 1, ArrowLeft: -1 };
  if (!(event.key in steps)) return;
  const next = tabs[(tabs.indexOf(event.target) + steps[event.key] + tabs.length) % tabs.length];
  selectTab(next);
  next.focus();
}

function setFiles(fileList) {
  state.files = [...fileList];
  $("input-error").textContent = "";
  $("file-list").replaceChildren(...state.files.map((file) => {
    const remove = add(el("button", "icon-button"), icon("remove"));
    remove.type = "button";
    remove.setAttribute("aria-label", `Remove ${file.name}`);
    remove.addEventListener("click", () => {
      setFiles(state.files.filter((other) => other !== file));
      // the button that had focus is gone now
      ($("file-list").querySelector("button") || $("file-input")).focus();
    });
    return add(
      el("li"),
      el("span", "untrusted", file.name),
      el("span", "muted size", formatSize(file.size)),
      remove,
    );
  }));
}

async function readInput() {
  const active = tabs.find((tab) => tab.getAttribute("aria-selected") === "true").id;

  if (active === "tab-paste") {
    const value = $("raw-input").value;
    if (!value.trim()) throw new Error("Paste the raw source of an email first.");
    return { kind: "raw", value };
  }
  if (active === "tab-samples") {
    const value = $("sample-select").value;
    if (!value) throw new Error("There is no sample to analyze.");
    return { kind: "sample", value };
  }

  const { max_files: maxFiles, max_file_bytes: maxBytes } = state.status;
  if (!state.files.length) throw new Error("Choose at least one .eml file first.");
  if (state.files.length > maxFiles) throw new Error(`That is ${state.files.length} files. The limit is ${maxFiles} at a time.`);
  const tooBig = state.files.find((file) => file.size > maxBytes);
  if (tooBig) throw new Error(`${tooBig.name} is larger than ${formatSize(maxBytes)}.`);

  // A File only points at the disk. Copying the bytes means re-scoring still
  // works after the original was moved or deleted.
  try {
    const files = await Promise.all(state.files.map(async (file) => (
      { name: file.name, blob: new Blob([await file.arrayBuffer()]) }
    )));
    return { kind: "files", files };
  } catch {
    throw new Error("The browser could not read one of those files. Choose them again.");
  }
}

async function onAnalyze() {
  $("input-error").textContent = "";
  try {
    if (!state.status) await loadStatus();
    const settings = readSettings();
    state.input = await readInput();
    state.fresh = true;
    state.selected = null;
    clearTimeout(rescoreTimer);
    runAnalysis(settings);
  } catch (error) {
    $("input-error").textContent = error.message;
  }
}

function setUpInput() {
  for (const tab of tabs) {
    tab.addEventListener("click", () => selectTab(tab));
    tab.addEventListener("keydown", moveTab);
  }

  $("file-input").addEventListener("change", (event) => {
    if (event.target.files.length) setFiles(event.target.files);
    // otherwise picking the same file again would not fire a change event
    event.target.value = "";
  });

  const zone = $("dropzone");
  // a file dropped next to the zone would make the browser leave the page
  for (const type of ["dragover", "drop"]) {
    window.addEventListener(type, (event) => event.preventDefault());
  }
  zone.addEventListener("dragover", () => zone.classList.add("dragging"));
  zone.addEventListener("dragleave", () => zone.classList.remove("dragging"));
  zone.addEventListener("drop", (event) => {
    zone.classList.remove("dragging");
    if (event.dataTransfer.files.length) setFiles(event.dataTransfer.files);
  });

  $("sample-select").addEventListener("change", showSampleNote);
  $("analyze").addEventListener("click", onAnalyze);
}

function showSampleNote() {
  const option = $("sample-select").selectedOptions[0];
  $("sample-note").textContent = option ? option.dataset.note : "";
}

/* start */

async function loadStatus() {
  state.status = await getJson("/api/status");
  $("whois-chip").textContent = state.status.whois_installed
    ? "Domain age: live WHOIS"
    : "Domain age: heuristic only";
  $("whois-chip").hidden = false;
  buildWeightsPanel();
  showChecks();
}

function showChecks() {
  $("check-list").replaceChildren(...state.status.signals.map((signal) => add(
    el("li"),
    el("span", `swatch sig-${signal.key}`),
    el("span", "", signal.label),
    el("span", "mono muted", `up to ${signal.default_weight}`),
  )));
  $("check-preview").hidden = false;
}

async function loadSamples() {
  const { samples } = await getJson("/api/samples");
  $("sample-picker").hidden = !samples.length;
  $("no-samples").hidden = samples.length > 0;
  $("sample-select").replaceChildren(...samples.map((sample) => {
    const option = el("option", "", sample.name);
    option.value = sample.name;
    option.dataset.note = sample.note;
    return option;
  }));
  showSampleNote();
}

setUpInput();
Promise.all([loadStatus(), loadSamples()]).catch((error) => {
  $("input-error").textContent = error.message;
});
