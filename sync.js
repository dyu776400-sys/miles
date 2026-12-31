/* modules/sync.js — 마일스 (MILES) Web Push 알림 & Google Calendar OAuth PKCE 연동 모듈
 * GitHub Pages 경로: ./modules/sync.js
 * 클래식 <script> 및 Node.js 환경 모두 호환 (window.MOASync + module.exports)
 * 주의: 브라우저에서 Client Secret을 절대 저장/하드코딩하지 않습니다.
 */
(function (root) {
  "use strict";

  const GCAL_SCOPE = "https://www.googleapis.com/auth/calendar.events";
  const GCAL_API_BASE = "https://www.googleapis.com/calendar/v3/calendars/primary/events";
  const GCAL_TOKEN_SESSION_KEY = "moa_gcal_access_token_v1";
  const GCAL_CLIENT_ID_KEY = "moa_gcal_client_id_v1";
  const GCAL_PKCE_VERIFIER_KEY = "moa_gcal_pkce_verifier_v1";
  const PUSH_VAPID_KEY = "moa_webpush_vapid_pub_v1";

  function validateUrl(rawUrl, allowLocalhost) {
    if (root && root.MOASecurity && typeof root.MOASecurity.validateSafeExternalUrl === "function") {
      return root.MOASecurity.validateSafeExternalUrl(rawUrl, { allowLocalhost: Boolean(allowLocalhost) });
    }
    try {
      const u = new URL(String(rawUrl || "").trim());
      if (u.protocol !== "https:" && u.protocol !== "http:") return { ok: false, reason: "blocked_scheme" };
      return { ok: true, url: u.href };
    } catch (_e) {
      return { ok: false, reason: "invalid_url" };
    }
  }

  function urlBase64ToUint8Array(base64String) {
    const padding = "=".repeat((4 - (base64String.length % 4)) % 4);
    const base64 = (base64String + padding).replace(/-/g, "+").replace(/_/g, "/");
    const rawData = typeof atob === "function" ? atob(base64) : "";
    const out = new Uint8Array(rawData.length);
    for (let i = 0; i < rawData.length; i++) out[i] = rawData.charCodeAt(i);
    return out;
  }

  // ===== Web Push Client =====
  function isPushSupported() {
    return (
      typeof window !== "undefined" &&
      "serviceWorker" in navigator &&
      "PushManager" in window &&
      "Notification" in window
    );
  }

  async function getPushStatus() {
    if (!isPushSupported()) {
      return { status: "unsupported", label: "미지원 브라우저", subscribed: false };
    }
    if (Notification.permission === "denied") {
      return { status: "denied", label: "권한 차단됨", subscribed: false };
    }
    try {
      const reg = await navigator.serviceWorker.getRegistration();
      if (!reg || !reg.pushManager) {
        return { status: "disconnected", label: "미연결 · 권한 필요", subscribed: false };
      }
      const sub = await reg.pushManager.getSubscription();
      if (sub) {
        return { status: "connected", label: "구독됨", subscribed: true, endpoint: sub.endpoint };
      }
      return { status: "disconnected", label: "미연결 · 권한 필요", subscribed: false };
    } catch (err) {
      return { status: "disconnected", label: "미연결 · 확인 필요", subscribed: false, error: String(err && err.message || err) };
    }
  }

  async function subscribeWebPush(vapidPublicKey, endpoint, bearerToken) {
    if (!isPushSupported()) {
      return { ok: false, status: "unsupported", error: "이 브라우저는 Web Push를 지원하지 않습니다." };
    }
    const pubKey = String(vapidPublicKey || "").trim();
    if (!pubKey || pubKey.length < 32) {
      return { ok: false, status: "invalid_key", error: "유효한 VAPID 공개키(Base64URL)를 입력해 주세요." };
    }
    const perm = await Notification.requestPermission();
    if (perm !== "granted") {
      return { ok: false, status: "denied", error: "알림 권한이 허용되지 않았습니다." };
    }
    try {
      const reg = await navigator.serviceWorker.ready;
      const subscription = await reg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: urlBase64ToUint8Array(pubKey)
      });
      try { localStorage.setItem(PUSH_VAPID_KEY, pubKey); } catch (_e) {}

      let serverSynced = false;
      const ep = String(endpoint || "").trim();
      if (ep) {
        const chk = validateUrl(ep, true);
        if (!chk.ok) {
          return { ok: true, status: "connected", subscription: subscription.toJSON(), serverSynced: false, warning: "잘못된 서버 URL로 로컬 구독만 완료됨" };
        }
        const headers = { "Content-Type": "application/json" };
        if (bearerToken) headers["Authorization"] = "Bearer " + String(bearerToken).trim();
        const resp = await fetch(chk.url, {
          method: "POST",
          headers: headers,
          body: JSON.stringify({ subscription: subscription.toJSON(), source: "miles-web" })
        });
        serverSynced = resp.ok;
      }
      return { ok: true, status: "connected", subscription: subscription.toJSON(), serverSynced: serverSynced };
    } catch (err) {
      return { ok: false, status: "error", error: String(err && err.message || err) };
    }
  }

  async function unsubscribeWebPush() {
    if (!isPushSupported()) return { ok: false, error: "미지원 브라우저" };
    try {
      const reg = await navigator.serviceWorker.getRegistration();
      const sub = reg && reg.pushManager ? await reg.pushManager.getSubscription() : null;
      if (!sub) return { ok: true, unsubscribed: false };
      const done = await sub.unsubscribe();
      return { ok: true, unsubscribed: done };
    } catch (err) {
      return { ok: false, error: String(err && err.message || err) };
    }
  }

  // ===== Google Calendar OAuth 2.0 PKCE / REST Connector (NO client secret) =====
  function getCalendarAccessToken() {
    try {
      if (typeof sessionStorage === "undefined") return "";
      return String(sessionStorage.getItem(GCAL_TOKEN_SESSION_KEY) || "").trim();
    } catch (_e) {
      return "";
    }
  }

  function setCalendarAccessToken(token) {
    try {
      if (typeof sessionStorage === "undefined") return false;
      const t = String(token || "").trim();
      if (t) sessionStorage.setItem(GCAL_TOKEN_SESSION_KEY, t);
      else sessionStorage.removeItem(GCAL_TOKEN_SESSION_KEY);
      return true;
    } catch (_e) {
      return false;
    }
  }

  function getSavedCalendarClientId() {
    try {
      return String(localStorage.getItem(GCAL_CLIENT_ID_KEY) || "").trim();
    } catch (_e) {
      return "";
    }
  }

  function getCalendarStatus() {
    const tok = getCalendarAccessToken();
    const cid = getSavedCalendarClientId();
    if (tok) return { status: "connected", label: "연결됨", clientId: cid };
    return { status: "disconnected", label: "로컬 전용", clientId: cid };
  }

  function randomBase64Url(byteLen) {
    const bytes = new Uint8Array(byteLen);
    if (typeof crypto !== "undefined" && crypto.getRandomValues) {
      crypto.getRandomValues(bytes);
    }
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return (typeof btoa === "function" ? btoa(bin) : "")
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  async function sha256Base64Url(plain) {
    if (typeof crypto === "undefined" || !crypto.subtle) return "";
    const data = new TextEncoder().encode(plain);
    const digest = await crypto.subtle.digest("SHA-256", data);
    const bytes = new Uint8Array(digest);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  async function connectGoogleCalendar(clientId) {
    const cid = String(clientId || "").trim();
    if (!cid || !/\.apps\.googleusercontent\.com$/i.test(cid)) {
      return { ok: false, status: "invalid_client_id", error: "유효한 Google OAuth Client ID (*.apps.googleusercontent.com)를 입력해 주세요." };
    }
    try { localStorage.setItem(GCAL_CLIENT_ID_KEY, cid); } catch (_e) {}

    const redirectUri = typeof window !== "undefined"
      ? (window.location.origin + window.location.pathname)
      : "";
    const verifier = randomBase64Url(32);
    const challenge = await sha256Base64Url(verifier);
    try {
      if (typeof sessionStorage !== "undefined") {
        sessionStorage.setItem(GCAL_PKCE_VERIFIER_KEY, verifier);
      }
    } catch (_e) {}

    const authUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
    authUrl.searchParams.set("client_id", cid);
    authUrl.searchParams.set("redirect_uri", redirectUri);
    authUrl.searchParams.set("response_type", "token");
    authUrl.searchParams.set("scope", GCAL_SCOPE);
    if (challenge) {
      authUrl.searchParams.set("code_challenge", challenge);
      authUrl.searchParams.set("code_challenge_method", "S256");
    }

    const chk = validateUrl(authUrl.href, false);
    if (!chk.ok) return { ok: false, error: "차단된 OAuth URL입니다." };
    return {
      ok: true,
      status: "redirect_ready",
      authUrl: chk.url,
      scope: GCAL_SCOPE,
      note: "브라우저 sessionStorage 토큰 방식(XSS 주의). Client Secret은 절대 사용하지 않습니다."
    };
  }

  function disconnectGoogleCalendar() {
    setCalendarAccessToken("");
    try {
      if (typeof sessionStorage !== "undefined") sessionStorage.removeItem(GCAL_PKCE_VERIFIER_KEY);
    } catch (_e) {}
    return { ok: true, status: "disconnected" };
  }

  function consumeOAuthHashToken() {
    if (typeof window === "undefined" || !window.location.hash) return "";
    const m = window.location.hash.match(/access_token=([^&]+)/);
    if (!m) return "";
    const tok = decodeURIComponent(m[1]);
    setCalendarAccessToken(tok);
    try {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    } catch (_e) {}
    return tok;
  }

  async function gcalFetch(url, init) {
    const token = getCalendarAccessToken();
    if (!token) return { ok: false, status: "disconnected", error: "Google 캘린더에 먼저 연결해 주세요." };
    const chk = validateUrl(url, false);
    if (!chk.ok) return { ok: false, error: "안전하지 않은 URL이 차단되었습니다." };
    const headers = Object.assign({
      Authorization: "Bearer " + token,
      "Content-Type": "application/json"
    }, (init && init.headers) || {});
    try {
      const resp = await fetch(chk.url, Object.assign({}, init, { headers: headers }));
      if (resp.status === 204) return { ok: true, data: null };
      const data = await resp.json().catch(function () { return {}; });
      if (!resp.ok) return { ok: false, httpStatus: resp.status, error: (data.error && data.error.message) || ("HTTP " + resp.status) };
      return { ok: true, data: data };
    } catch (err) {
      return { ok: false, error: String(err && err.message || err) };
    }
  }

  async function listCalendarEvents(opts) {
    const now = new Date();
    const startOfDay = new Date(now.getFullYear(), now.getMonth(), now.getDate(), 0, 0, 0);
    const endOfDay = new Date(now.getFullYear(), now.getMonth(), now.getDate(), 23, 59, 59);
    const u = new URL(GCAL_API_BASE);
    u.searchParams.set("timeMin", (opts && opts.timeMin) || startOfDay.toISOString());
    u.searchParams.set("timeMax", (opts && opts.timeMax) || endOfDay.toISOString());
    u.searchParams.set("singleEvents", "true");
    u.searchParams.set("orderBy", "startTime");
    const res = await gcalFetch(u.href, { method: "GET" });
    if (!res.ok) return res;
    const items = Array.isArray(res.data && res.data.items) ? res.data.items : [];
    return { ok: true, events: items };
  }

  async function createCalendarEvent(ev) {
    if (!ev || !ev.summary || !ev.startIso || !ev.endIso) {
      return { ok: false, error: "summary, startIso, endIso가 모두 필요합니다." };
    }
    return await gcalFetch(GCAL_API_BASE, {
      method: "POST",
      body: JSON.stringify({
        summary: String(ev.summary),
        description: String(ev.description || ""),
        start: { dateTime: String(ev.startIso) },
        end: { dateTime: String(ev.endIso) }
      })
    });
  }

  async function deleteCalendarEvent(eventId) {
    const id = String(eventId || "").trim();
    if (!id) return { ok: false, error: "eventId가 필요합니다." };
    return await gcalFetch(GCAL_API_BASE + "/" + encodeURIComponent(id), { method: "DELETE" });
  }

  const api = Object.freeze({
    GCAL_SCOPE: GCAL_SCOPE,
    PUSH_VAPID_KEY: PUSH_VAPID_KEY,
    isPushSupported: isPushSupported,
    getPushStatus: getPushStatus,
    subscribeWebPush: subscribeWebPush,
    unsubscribeWebPush: unsubscribeWebPush,
    getCalendarStatus: getCalendarStatus,
    getSavedCalendarClientId: getSavedCalendarClientId,
    setCalendarAccessToken: setCalendarAccessToken,
    consumeOAuthHashToken: consumeOAuthHashToken,
    connectGoogleCalendar: connectGoogleCalendar,
    disconnectGoogleCalendar: disconnectGoogleCalendar,
    listCalendarEvents: listCalendarEvents,
    createCalendarEvent: createCalendarEvent,
    deleteCalendarEvent: deleteCalendarEvent
  });

  if (root) root.MOASync = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof window !== "undefined" ? window : (typeof globalThis !== "undefined" ? globalThis : null));