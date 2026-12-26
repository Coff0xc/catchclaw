"use strict";

// Only a single-use, short-lived proof crosses the trip to the issuer.
// Never put a local bearer or provider response into browser storage.
const proofKey = "catchclaw.signin";
let directorySignIn = false;
const identityHeaders = { "X-CatchClaw-Session": "synthetic" };

async function identityPost(op, body, generation) {
  const response = await fetch("/api/identity/" + op, {
    method: "POST", headers: identityHeaders, body, redirect: "error",
    credentials: "omit", signal: sessionRequests.signal
  });
  if (!response.ok) throw new Error("Identity unavailable");
  const result = await response.json();
  requireCurrentAccess(generation);
  return result;
}

function identityForm(p) {
  p.append(make("p", copy(
    "Continue with the organization configured by your administrator. Return in this tab. Refreshing the workspace signs you out locally.",
    "使用管理员配置的企业身份登录，请在同一标签页返回。刷新工作台会退出本机会话。")));
  const enter = button(copy("Sign in with your organization", "使用企业身份登录"), async () => {
    const generation = accessGeneration;
    enter.disabled = true;
    try {
      sessionStorage.removeItem(proofKey);
      const start = await identityPost("start", undefined, generation);
      const target = new URL(start.authorization_url);
      if (target.protocol !== "https:" || target.username || target.password ||
          typeof start.proof !== "string" || !start.proof || start.proof.length > 128) throw new Error();
      sessionStorage.setItem(proofKey, JSON.stringify({ proof: start.proof, lang }));
      location.assign(target.href);
    } catch {
      if (generation === accessGeneration) {
        accessError = true;
        clearAccess();
      }
    }
  }, true);
  enter.dataset.identityAction = "start";
  p.append(enter);
  if (accessError) p.append(make("p", copy(
    "Sign-in is unavailable or your access changed. Allow temporary tab storage, then try again or ask your administrator to check the directory.",
    "登录未完成或访问权限发生变化。请允许临时标签页存储并重试，或联系管理员检查目录授权。"), "notice"));
  return p;
}

function endIdentitySession() {
  if (!accessToken || !directorySignIn) return;
  // A pagehide request may outlive the document. No redirects, cookies,
  // retries, or transfers to the provider. The local session is also timed.
  fetch("/api/identity/logout", {
    method: "POST", keepalive: true, redirect: "error", credentials: "omit",
    headers: { ...identityHeaders, Authorization: "Bearer " + accessToken }
  }).catch(() => {});
}

async function startIdentity() {
  if (location.hash === "#identity-return") {
    const generation = accessGeneration;
    directorySignIn = true;
    history.replaceState(null, "", "/#home");
    try {
      const item = sessionStorage.getItem(proofKey);
      sessionStorage.removeItem(proofKey);
      const saved = JSON.parse(item || "null");
      if (typeof saved?.proof !== "string" || !saved.proof || saved.proof.length > 128) throw new Error();
      if (["zh", "en"].includes(saved.lang)) lang = saved.lang;
      const result = await identityPost("finish", saved.proof, generation);
      if (typeof result.token !== "string" || !result.token.startsWith("ccid_")) throw new Error();
      rotateAccess(result.token);
    } catch {
      if (generation !== accessGeneration) return;
      accessError = true;
    }
  }
  await render();
}
