"use strict";

// Display choices never select a tenant, authority, billing currency,
// policy or data location. Preserve evidence and approval originals.
function interfaceLanguage(raw) {
  if (typeof raw !== "string" || raw.length > 64) return;
  try {
    const tag = new Intl.Locale(raw);
    const script = tag.maximize().script;
    if (tag.language === "zh" && script === "Hans") return "zh";
    if (tag.language === "en" && script === "Latn") return "en";
  } catch { /* no matching interface */ }
}

function displayZone(raw) {
  if (raw === "UTC") return "UTC";
  if (typeof raw !== "string" || raw.length > 96 || !/^[A-Za-z_+-]+(?:\/[A-Za-z0-9_+-]+)+$/.test(raw)) return "";
  try {
    return new Intl.DateTimeFormat("en", {timeZone: raw}).resolvedOptions().timeZone;
  } catch { return ""; }
}

function displayPreferences(search, languages) {
  const q = new URLSearchParams(search);
  const requested = q.has("lang") ? (q.getAll("lang").length === 1 ? [q.get("lang")] : [""]) : languages;
  const supported = interfaceLanguage(requested[0]);
  // A generic secondary zh preference should not silently change script.
  const traditional = !supported && /^zh(?:-|$)/i.test(requested[0] || "");
  const language = supported || (!traditional && requested.map(interfaceLanguage).find(Boolean)) || "en";
  const zone = q.has("tz") ? q.getAll("tz").length === 1 && displayZone(q.get("tz")) : "UTC";
  return {language, zone: zone || "UTC", languageFallback: !supported, zoneFallback: !zone};
}

const display = displayPreferences(location.search, navigator.languages?.length ? navigator.languages : [navigator.language]);
let localClock;
let deskTheme = "light";
let themeTimer;

function themeControl() {
  const control = byId("theme");
  const dark = deskTheme === "dark";
  document.documentElement.dataset.theme = deskTheme;
  const label = copy("Dark mode", "暗色模式");
  control.replaceChildren(glyph(dark?"sun":"moon"), make("span", dark?copy("Light mode","浅色模式"):label));
  control.title = dark?copy("Switch to light mode","切换到浅色模式"):copy("Switch to dark mode","切换到暗色模式");
  control.setAttribute("aria-label", label);
  control.setAttribute("aria-pressed", String(dark));
  control.onclick = () => {
    clearTimeout(themeTimer);
    document.documentElement.dataset.themeSwitching = "true";
    deskTheme = dark ? "light" : "dark";
    themeControl();
    themeTimer = setTimeout(() => delete document.documentElement.dataset.themeSwitching, 180);
  };
}

function displayTime(value) {
  if (!value || value.startsWith("0001-")) return strings[lang].notRecorded;
  const original = value.replace("T", " ").replace(/Z$/, " UTC");
  if (display.zone === "UTC" || !/(?:Z|[+-]\d{2}:\d{2})$/.test(value)) return original;
  const instant = new Date(value);
  if (!Number.isFinite(instant.valueOf())) return original;
  try {
    localClock ??= new Intl.DateTimeFormat("en", {
      timeZone: display.zone, timeZoneName: "longOffset", calendar: "gregory", numberingSystem: "latn",
      year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit",
      second: "2-digit", hourCycle: "h23"
    });
    const p = Object.fromEntries(localClock.formatToParts(instant).map(part => [part.type,part.value]));
    const offset = p.timeZoneName === "GMT" ? "UTC+00:00" : p.timeZoneName.replace(/^GMT/,"UTC");
    return original + " · " + p.year + "-" + p.month + "-" + p.day + " " + p.hour + ":" +
      p.minute + ":" + p.second + " " + offset + " (" + display.zone + ")";
  } catch { return original; }
}

function saveDisplay() {
  const q = new URLSearchParams({lang: lang === "zh" ? "zh-Hans" : "en"});
  if (display.zone !== "UTC") q.set("tz",display.zone);
  history.replaceState(null,"","/?" + q + location.hash);
}

function restoreDisplay(saved) {
  if (["en","zh"].includes(saved.lang)) {
    lang = saved.lang;
    display.languageFallback = false;
  }
  display.zone = displayZone(saved.zone) || "UTC";
  localClock = undefined;
  saveDisplay();
}

function displayControls() {
  themeControl();
  const control = byId("clock");
  const title = copy("Compare times", "时区对照");
  control.title = title + " · " + display.zone;
  control.setAttribute("aria-label", control.title);
  control.textContent = display.zone === "UTC" ? "UTC" : copy("Time", "时区");
  control.onclick = showClock;
  const note = byId("display-note");
  const messages = [];
  if (display.languageFallback) messages.push(copy(
    "Your preferred language or script is unavailable. Showing English. You can choose Simplified Chinese.",
    "首选语言或文字系统暂未提供。当前显示简体中文，可切换为英语。"));
  if (display.zoneFallback) messages.push(copy(
    "That time zone is unavailable. Showing the original times.", "该时区不可用，已保留原始时间。"));
  note.textContent = messages.join(" ");
  note.hidden = !messages.length;
}

function showClock() {
  if (busy || byId("clock-dialog")) return;
  const dialog = make("dialog", undefined, "clock-dialog");
  dialog.id = "clock-dialog";
  const title = make("h2", copy("Compare times", "时区对照"));
  title.id = "clock-heading";
  dialog.setAttribute("aria-labelledby", title.id);
  const note = make("p",copy(
    "Show local time beside the original timestamp. Evidence, form deadlines and exports keep their original values. Applying a change refreshes this view.",
    "在原始时间旁显示当地时间。证据、表单中的期限和导出保持原值。应用后会刷新当前视图。"));
  const label = make("label",copy("Time zone for comparison", "对照时区"), "filter");
  const input = make("select");
  input.dir = "ltr";
  const device = displayZone(new Intl.DateTimeFormat().resolvedOptions().timeZone);
  const zones = Intl.supportedValuesOf?.("timeZone") || ["America/Los_Angeles","America/New_York","Asia/Kolkata","Asia/Shanghai","Asia/Tokyo","Europe/Berlin","Europe/London","Pacific/Auckland"];
  for (const z of new Set(["UTC",device,display.zone,...zones])) {
    if (!z) continue;
    const option = make("option",z === "UTC" ? copy("Original only", "仅原始时间") :
      z === device ? z + copy(" (device)", "（设备）") : z);
    option.value = z;
    input.append(option);
  }
  input.value = display.zone;
  label.append(input);
  const actions = make("div",undefined,"actions");
  const cancel = button(copy("Cancel","取消"), () => dialog.close());
  const apply = button(copy("Apply","应用"), () => {
    const zone = displayZone(input.value);
    if (!zone) return;
    display.zone = zone;
    display.zoneFallback = false;
    localClock = undefined;
    saveDisplay();
    dialog.close();
    render();
  },true);
  apply.dataset.clockApply = "true";
  actions.append(cancel,apply);
  dialog.append(title,note,label,actions);
  dialog.addEventListener("close", () => dialog.remove(), {once:true});
  document.body.append(dialog);
  dialog.showModal();
}
