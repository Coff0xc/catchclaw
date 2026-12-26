// Node 24 and full ICU. No network or third-party scripts are used.
import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { runInNewContext } from "node:vm";

const source = await readFile(new URL("../go/internal/enterprise/workbench/web/preferences.js", import.meta.url), "utf8");
function page(search = "", languages = ["en"]) {
  let url = "";
  const api = runInNewContext(source + "\n({display, displayTime, displayZone, restoreDisplay, saveDisplay})", {
    URLSearchParams, navigator: {languages}, location: {search, hash: "#cases"},
    strings: {en: {notRecorded: "missing"}}, lang: "en",
    history: {replaceState: (_state,_title,value) => { url = value; }}
  });
  return {...api, url: () => url};
}

test("language selection respects explicit requests, scripts and unsupported tags", () => {
  for (const tag of ["zh","zh-Hans","zh-CN","zh-SG","zh-Hans-HK","ZH-hans"]) {
    const p = page("?lang=" + tag);
    assert.equal(p.display.language,"zh",tag);
    assert.equal(p.display.languageFallback,false);
  }
  for (const tag of ["zh-Hant","zh-TW","zh-HK","zh-Hant-CN","zh-MO","en-Cyrl","not_a_tag","zhx","","de-DE"]) {
    const p = page("?lang=" + tag, ["zh-CN"]);
    assert.equal(p.display.language,"en",tag);
    assert.equal(p.display.languageFallback,true,tag);
  }
  assert.equal(page("?lang=zh&lang=en").display.languageFallback,true);
  assert.equal(page("", ["zh-Hant","zh","en"]).display.language,"en");
  assert.equal(page("", ["fr-FR","zh-Hans"]).display.language,"zh");
  assert.equal(page("", ["en-GB","zh-Hans"]).display.language,"en");
});

test("invalid, duplicated and raw offset zones never replace the original", () => {
  const value = "2026-05-17T17:01:02.123456789Z";
  for (const zone of ["%2B08:00","bad_value","Mars/Office","UTC&tz=Asia/Tokyo",""]) {
    const p = page("?tz=" + zone);
    assert.equal(p.display.zoneFallback,true,zone);
    assert.equal(p.display.zone,"UTC");
    assert.equal(p.displayTime(value),"2026-05-17 17:01:02.123456789 UTC");
  }
  const p = page("?tz=Asia/Tokyo");
  assert.equal(p.displayTime("0001-01-01T00:00:00Z"),"missing");
  assert.equal(p.displayTime("2026-05-17T17:01:02"),"2026-05-17 17:01:02");
  assert.equal(p.displayTime("invalid"),"invalid");
  assert.match(p.displayTime(value),/^2026-05-17 17:01:02\.123456789 UTC · 2026-05-18 02:01:02 UTC\+09:00/);
});

test("repeated hour and non-hour offsets retain precise source", () => {
  const ny = page("?tz=America/New_York");
  assert.equal(ny.displayTime("2026-11-01T05:30:00Z"), "2026-11-01 05:30:00 UTC · 2026-11-01 01:30:00 UTC-04:00 (America/New_York)");
  assert.equal(ny.displayTime("2026-11-01T06:30:00Z"), "2026-11-01 06:30:00 UTC · 2026-11-01 01:30:00 UTC-05:00 (America/New_York)");
  const p = page("?tz=Asia/Kolkata");
  assert.match(p.displayTime("2026-01-01T18:55:00Z"),/2026-01-02 00:25:00 UTC\+05:30/);
  assert.match(p.displayTime("2026-01-01T18:55:00-04:00"),/^2026-01-01 18:55:00-04:00 · 2026-01-02 04:25:00 UTC\+05:30/);
});

test("returning restores only language and a validated zone", () => {
  const p = page("?lang=en&unused=value");
  p.restoreDisplay({lang:"zh",zone:"Asia/Shanghai",proof:"never-copy"});
  assert.equal(p.url(),"/?lang=zh-Hans&tz=Asia%2FShanghai#cases");
  assert.match(p.displayTime("2026-01-01T00:00:00Z"),/UTC\+08:00/);
  p.restoreDisplay({lang:"en",zone:"https://untrusted.invalid"});
  assert.equal(p.url(),"/?lang=en#cases");
  assert.equal(p.displayTime("2026-01-01T00:00:00Z"),"2026-01-01 00:00:00 UTC");
});
