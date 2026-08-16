/* ============================================================
   PARAS — real backend build.
   - Google Drive (OAuth) as the only storage backend
   - AES-256-GCM vault, key wrapped separately per partner's own
     password (PBKDF2, 250k iterations) so either password unlocks
     the same shared master key
   - Mistral API for the companion, key embedded (static-site tradeoff,
     as agreed) — PASTE YOUR KEY at MISTRAL_API_KEY below
   - Photos: encrypted individually, stored as separate Drive files
   - Location: separate small encrypted Drive file, polled every 30s
   - SOS: untouched from before — pure GPS + native SMS, no Drive
   ============================================================ */

// ============ CONFIG — fill these in ============
const GOOGLE_CLIENT_ID = "309440384030-dd54gbr23640nj3psset7b2m55jd1m53.apps.googleusercontent.com";
const MISTRAL_API_KEY = "awP22cuKXPUtycubMrJ0O4MquR2MBH5D";
const DRIVE_SCOPE = "https://www.googleapis.com/auth/drive";
const VAULT_FILENAME = "paras-vault.enc.json";
const LOCATION_FILENAME = "paras-location.enc.json";
const FOLDER_NAME = "Lotus Vault";

let accessToken = null;
let masterKey = null;       // CryptoKey, once unlocked
let vaultFileId = null;
let locationFileId = null;
let vaultFolderId = null;
let currentUser = "you";    // "you" | "her" — whichever password unlocked it

// ============ CRYPTO HELPERS ============
const enc = new TextEncoder();
const dec = new TextDecoder();

function b64(buf){ return btoa(String.fromCharCode(...new Uint8Array(buf))); }
function unb64(str){ return Uint8Array.from(atob(str), c => c.charCodeAt(0)).buffer; }
function randomBytes(n){ return crypto.getRandomValues(new Uint8Array(n)); }

async function deriveKeyFromPassword(password, saltB64){
  const salt = new Uint8Array(unb64(saltB64));
  const baseKey = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 250000, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function generateMasterKeyRaw(){
  return randomBytes(32);
}

async function importMasterKey(rawBytes){
  return crypto.subtle.importKey("raw", rawBytes, "AES-GCM", true, ["encrypt", "decrypt"]);
}

async function wrapMasterKey(rawMasterKeyBytes, passKey){
  const iv = randomBytes(12);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, passKey, rawMasterKeyBytes);
  return { iv: b64(iv), data: b64(ciphertext) };
}

async function unwrapMasterKey(wrapped, passKey){
  const iv = new Uint8Array(unb64(wrapped.iv));
  return crypto.subtle.decrypt({ name: "AES-GCM", iv }, passKey, unb64(wrapped.data));
}

async function encryptJSON(obj, key){
  const iv = randomBytes(12);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(JSON.stringify(obj)));
  return { iv: b64(iv), data: b64(ciphertext) };
}

async function decryptJSON(payload, key){
  const iv = new Uint8Array(unb64(payload.iv));
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, unb64(payload.data));
  return JSON.parse(dec.decode(plain));
}

async function encryptBytes(arrayBuffer, key){
  const iv = randomBytes(12);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, arrayBuffer);
  return { iv: b64(iv), bytes: ciphertext };
}

async function decryptBytes(iv_b64, ciphertextBuf, key){
  const iv = new Uint8Array(unb64(iv_b64));
  return crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertextBuf);
}

// ============ GOOGLE DRIVE HELPERS ============
function driveHeaders(extra = {}){
  return { Authorization: `Bearer ${accessToken}`, ...extra };
}

async function driveFindFolder(name){
  const q = encodeURIComponent(`name='${name}' and mimeType='application/vnd.google-apps.folder' and trashed=false`);
  const res = await fetch(`https://www.googleapis.com/drive/v3/files?q=${q}&fields=files(id,name)`, {
    headers: driveHeaders()
  });
  const json = await res.json();
  return (json.files && json.files[0]) ? json.files[0].id : null;
}

async function driveCreateFolder(name){
  const res = await fetch("https://www.googleapis.com/drive/v3/files", {
    method: "POST",
    headers: driveHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ name, mimeType: "application/vnd.google-apps.folder" })
  });
  const json = await res.json();
  return json.id;
}

async function driveShareFolder(folderId, email){
  await fetch(`https://www.googleapis.com/drive/v3/files/${folderId}/permissions?sendNotificationEmail=true`, {
    method: "POST",
    headers: driveHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ role: "writer", type: "user", emailAddress: email })
  });
}

async function driveFindFile(name, folderId){
  const q = encodeURIComponent(`name='${name}' and '${folderId}' in parents and trashed=false`);
  const res = await fetch(`https://www.googleapis.com/drive/v3/files?q=${q}&fields=files(id,name)`, {
    headers: driveHeaders()
  });
  const json = await res.json();
  return (json.files && json.files[0]) ? json.files[0].id : null;
}

async function driveCreateJSONFile(name, jsonObj, folderId){
  const boundary = "parasBoundary";
  const metadata = { name, mimeType: "application/json", parents: folderId ? [folderId] : undefined };
  const body =
    `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${JSON.stringify(metadata)}\r\n` +
    `--${boundary}\r\nContent-Type: application/json\r\n\r\n${JSON.stringify(jsonObj)}\r\n--${boundary}--`;
  const res = await fetch("https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart", {
    method: "POST",
    headers: driveHeaders({ "Content-Type": `multipart/related; boundary=${boundary}` }),
    body
  });
  const json = await res.json();
  return json.id;
}

async function driveUpdateJSONFile(fileId, jsonObj){
  await fetch(`https://www.googleapis.com/upload/drive/v3/files/${fileId}?uploadType=media`, {
    method: "PATCH",
    headers: driveHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify(jsonObj)
  });
}

async function driveGetJSONFile(fileId){
  const res = await fetch(`https://www.googleapis.com/drive/v3/files/${fileId}?alt=media`, {
    headers: driveHeaders()
  });
  return res.json();
}

async function driveUploadBinary(name, arrayBuffer, folderId){
  const res = await fetch("https://www.googleapis.com/upload/drive/v3/files?uploadType=media", {
    method: "POST",
    headers: driveHeaders({ "Content-Type": "application/octet-stream" }),
    body: arrayBuffer
  });
  const created = await res.json();
  await fetch(`https://www.googleapis.com/drive/v3/files/${created.id}`, {
    method: "PATCH",
    headers: driveHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ name, addParents: folderId })
  });
  return created.id;
}

async function driveGetBinary(fileId){
  const res = await fetch(`https://www.googleapis.com/drive/v3/files/${fileId}?alt=media`, {
    headers: driveHeaders()
  });
  return res.arrayBuffer();
}

// ============ VAULT STATE ============
let vault = { counters: [], paras: [], journal: [], photos: [], messages: [] };

let saveTimer = null;
function scheduleSave(){
  clearTimeout(saveTimer);
  saveTimer = setTimeout(saveVaultToDrive, 600);
}
let lastSyncedAt = null;
async function saveVaultToDrive(){
  const payload = await encryptJSON(vault, masterKey);
  const current = await driveGetJSONFile(vaultFileId);
  current.data = payload;
  await driveUpdateJSONFile(vaultFileId, current);
  lastSyncedAt = new Date();
  updateStorageScreen();
}

// ============ AUTH FLOW ============
const stepGoogle = document.getElementById("lock-step-google");
const stepSetup = document.getElementById("lock-step-setup");
const stepLogin = document.getElementById("lock-step-login");
const lockError = document.getElementById("lock-error");
const googleStatus = document.getElementById("google-status");

function showError(msg){ lockError.textContent = msg; lockError.hidden = false; }

let tokenClient;
let nativeGoogleAuth = null;

function isNativeAndroid(){
  return !!(window.Capacitor && window.Capacitor.isNativePlatform && window.Capacitor.isNativePlatform());
}

function initGoogleAuth(){
  if (isNativeAndroid()) {
    nativeGoogleAuth = window.Capacitor?.Plugins?.GoogleAuth || null;
    if (!nativeGoogleAuth) {
      console.error("GoogleAuth native plugin is not available.");
      showError("Google sign-in is not installed in this APK. Rebuild the Android project after syncing.");
    }
    return;
  }

  // Browser/PWA path: keep the existing Google Identity Services flow.
  tokenClient = google.accounts.oauth2.initTokenClient({
    client_id: GOOGLE_CLIENT_ID,
    scope: DRIVE_SCOPE,
    callback: async (resp) => {
      if (resp.error) { showError("Google sign-in failed. Try again."); return; }
      accessToken = resp.access_token;
      await afterSignIn();
    }
  });
}

document.getElementById("google-signin-btn").addEventListener("click", async () => {
  googleStatus.hidden = false;
  googleStatus.textContent = "Opening Google sign-in...";

  if (isNativeAndroid()) {
    if (!nativeGoogleAuth) {
      nativeGoogleAuth = window.Capacitor?.Plugins?.GoogleAuth || null;
    }
    if (!nativeGoogleAuth) {
      showError("Native Google Sign-In is unavailable in this APK.");
      return;
    }

    try {
      // First sign-in uses Google's native Drive Picker so the user chooses
      // exactly which folder Lotus may use. Subsequent sign-ins reuse the
      // saved folder and only refresh the Drive token.
      const cachedFolderId = localStorage.getItem("paras_folder_id");
      const result = await nativeGoogleAuth.authorizeDrive({
        pickFolder: !cachedFolderId
      });
      accessToken = result.accessToken;

      if (result.pickedFolderId) {
        vaultFolderId = result.pickedFolderId;
        localStorage.setItem("paras_folder_id", vaultFolderId);
      }

      await afterSignIn();
    } catch (e) {
      console.error("Native Google authorization failed:", e);
      showError(e?.message || "Google sign-in failed or was cancelled.");
      googleStatus.textContent = "Google sign-in cancelled or failed.";
    }
    return;
  }

  tokenClient.requestAccessToken();
});

const GOOGLE_API_KEY = "AIzaSyDiz3X9VHUluEMqj1o2ET71qe1Lu7BH520";
let pickerLoaded = false;
if (window.gapi) gapi.load("picker", () => { pickerLoaded = true; });

function openFolderPicker(){
  return new Promise((resolve) => {
    if (!pickerLoaded || GOOGLE_API_KEY === "PASTE_YOUR_PICKER_API_KEY_HERE") {
      resolve(null); // caller falls back to the typed-name flow
      return;
    }
    const view = new google.picker.DocsView(google.picker.ViewId.FOLDERS)
      .setSelectFolderEnabled(true)
      .setIncludeFolders(true)
      .setMimeTypes("application/vnd.google-apps.folder");
    const picker = new google.picker.PickerBuilder()
      .addView(view)
      .setOAuthToken(accessToken)
      .setDeveloperKey(GOOGLE_API_KEY)
      .setCallback((data) => {
        if (data.action === google.picker.Action.PICKED) {
          resolve(data.docs[0].id);
        } else if (data.action === google.picker.Action.CANCEL) {
          resolve(undefined); // user explicitly cancelled — don't fall back
        }
      })
      .build();
    picker.setVisible(true);
  });
}

function extractFolderIdFromInput(raw){
  const idFromLink = raw.match(/folders\/([a-zA-Z0-9_-]{10,})/);
  if (idFromLink) return idFromLink[1];
  // A bare ID pasted directly (no slashes, no spaces, reasonably long)
  if (/^[a-zA-Z0-9_-]{15,}$/.test(raw)) return raw;
  return null;
}

async function resolveFolder(input){
  const trimmed = input.trim();
  const maybeId = extractFolderIdFromInput(trimmed);
  if (maybeId) {
    try {
      const res = await fetch(`https://www.googleapis.com/drive/v3/files/${maybeId}?fields=id,name,mimeType`, {
        headers: driveHeaders()
      });
      if (res.ok) {
        const meta = await res.json();
        if (meta.mimeType === "application/vnd.google-apps.folder") return meta.id;
      }
    } catch {}
    alert("Couldn't find that folder by link/ID — treating it as a folder name instead.");
  }
  // Treat as a plain folder name — find it, or create it if it doesn't exist yet.
  let id = await driveFindFolder(trimmed);
  if (!id) id = await driveCreateFolder(trimmed);
  return id;
}

async function afterSignIn(){
  googleStatus.textContent = "Checking your vault...";

  const cachedFolderId = localStorage.getItem("paras_folder_id");
  if (cachedFolderId) {
    vaultFolderId = cachedFolderId;
  } else if (isNativeAndroid() && vaultFolderId) {
    // Native Google Picker already selected and authorized this folder.
    localStorage.setItem("paras_folder_id", vaultFolderId);
  } else {
    const pickedId = await openFolderPicker();
    if (pickedId === undefined) {
      googleStatus.textContent = "Folder selection cancelled.";
      stepGoogle.hidden = false;
      return;
    }
    if (pickedId) {
      vaultFolderId = pickedId;
    } else {
      const input = prompt(
        "Name the shared folder (or paste its Google Drive link/ID) — both of you should enter the exact same thing:",
        FOLDER_NAME
      ) || FOLDER_NAME;
      vaultFolderId = await resolveFolder(input);
    }
    localStorage.setItem("paras_folder_id", vaultFolderId);
  }

  // Under the native drive.file scope, search/list queries only reliably
  // surface files opened via the picker in THIS session — even files the
  // app created earlier can drop out of search results. Direct-by-ID
  // lookups don't have that problem, so try the cached file ID first
  // before falling back to a search.
  const cachedVaultFileId = localStorage.getItem("paras_vault_file_id");
  if (cachedVaultFileId) {
    try {
      const check = await fetch(`https://www.googleapis.com/drive/v3/files/${cachedVaultFileId}?fields=id,trashed`, {
        headers: driveHeaders()
      });
      if (check.ok) {
        const meta = await check.json();
        if (!meta.trashed) vaultFileId = cachedVaultFileId;
      }
    } catch {}
  }
  if (!vaultFileId) {
    vaultFileId = await driveFindFile(VAULT_FILENAME, vaultFolderId);
  }
  if (vaultFileId) localStorage.setItem("paras_vault_file_id", vaultFileId);

  stepGoogle.hidden = true;
  if (!vaultFileId) stepSetup.hidden = false;
  else stepLogin.hidden = false;
}

// ---- Setup (first run)
document.getElementById("setup-submit").addEventListener("click", async () => {
  const passYou = document.getElementById("setup-pass-you").value;
  const passHer = document.getElementById("setup-pass-her").value;
  if (!passYou || !passHer) { showError("Both passwords are needed."); return; }

  const saltYou = b64(randomBytes(16));
  const saltHer = b64(randomBytes(16));
  const keyYou = await deriveKeyFromPassword(passYou, saltYou);
  const keyHer = await deriveKeyFromPassword(passHer, saltHer);

  const masterRaw = await generateMasterKeyRaw();
  const wrappedYou = await wrapMasterKey(masterRaw, keyYou);
  const wrappedHer = await wrapMasterKey(masterRaw, keyHer);

  masterKey = await importMasterKey(masterRaw);
  currentUser = "you";

  const emptyVaultEncrypted = await encryptJSON({ counters: [], paras: [], journal: [], photos: [], messages: [] }, masterKey);
  const fileContents = {
    version: 1,
    keySetup: { saltYou, saltHer, wrappedYou, wrappedHer },
    data: emptyVaultEncrypted
  };
  vaultFileId = await driveCreateJSONFile(VAULT_FILENAME, fileContents, vaultFolderId);
  localStorage.setItem("paras_vault_file_id", vaultFileId);
  vault = { counters: [], paras: [], journal: [], photos: [], messages: [] };

  const herEmail = prompt("Her Google account email — she'll get access to this same shared folder:");
  if (herEmail) {
    try {
      await driveShareFolder(vaultFolderId, herEmail.trim());
    } catch (e) {
      alert("Vault created, but sharing the folder failed — you can share the \"Paras Vault\" folder manually from Google Drive.");
    }
  }

  enterApp();
});

// ---- Login (returning)
let loginWho = "you";
document.querySelectorAll("#login-who-toggle .author-pill").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#login-who-toggle .author-pill").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    loginWho = btn.dataset.who;
  });
});

document.getElementById("login-submit").addEventListener("click", async () => {
  const password = document.getElementById("login-pass-input").value;
  if (!password) { showError("Enter your password."); return; }
  try {
    const fileRaw = await driveGetJSONFile(vaultFileId);
    const { keySetup } = fileRaw;
    const salt = loginWho === "you" ? keySetup.saltYou : keySetup.saltHer;
    const wrapped = loginWho === "you" ? keySetup.wrappedYou : keySetup.wrappedHer;
    const passKey = await deriveKeyFromPassword(password, salt);
    const masterRaw = await unwrapMasterKey(wrapped, passKey);
    masterKey = await importMasterKey(masterRaw);
    currentUser = loginWho;
    vault = await decryptJSON(fileRaw.data, masterKey);
    normalizeVaultDates(vault);
    enterApp();
  } catch (e) {
    showError("Wrong password.");
  }
});

function normalizeVaultDates(v){
  v.counters.forEach(c => c.start = new Date(c.start));
  v.paras.forEach(p => p.date = new Date(p.date));
  v.journal.forEach(j => j.date = new Date(j.date));
  v.messages = v.messages || [];
  v.messages.forEach(m => m.date = new Date(m.date));
  v.photos = v.photos || [];
  v.photos.forEach(p => p.date = new Date(p.date));
  return v;
}

// Pulls the latest vault from Drive and re-renders everything — this is
// what makes her edits show up on your screen (and vice versa) without
// either of you needing to reload the app. Runs automatically every 30s.
async function syncFromDrive(){
  try {
    const fileRaw = await driveGetJSONFile(vaultFileId);
    const fresh = normalizeVaultDates(await decryptJSON(fileRaw.data, masterKey));
    vault = fresh;
    renderCounters(); tickCounters();
    renderParas(); renderJournal(); renderTimeline(); renderAlbum();
    lastSyncedAt = new Date();
    updateStorageScreen();
  } catch (e) {
    // Quiet failure — a missed sync isn't worth interrupting the person over;
    // it'll just try again on the next cycle.
  }
}

function enterApp(){
  document.getElementById("screen-lock").style.display = "none";
  document.getElementById("app-shell").hidden = false;
  initApp();
}

// ============ NAV ============
const screens = {
  home: document.getElementById("screen-home"),
  memories: document.getElementById("screen-memories"),
  journal: document.getElementById("screen-journal"),
  paras: document.getElementById("screen-paras"),
  album: document.getElementById("screen-album"),
  companion: document.getElementById("screen-companion"),
  text: document.getElementById("screen-text"),
  location: document.getElementById("screen-location"),
  more: document.getElementById("screen-more"),
  storage: document.getElementById("screen-storage"),
  "sos-settings": document.getElementById("screen-sos-settings"),
  about: document.getElementById("screen-about"),
  "counters-manage": document.getElementById("screen-counters-manage"),
};
const titles = {
  home: "Home", memories: "Memories", journal: "Journal", paras: "Paras",
  album: "Album", companion: "Companion", text: "Text", location: "Location", more: "More", storage: "Storage & sync", "sos-settings": "SOS contact", about: "About", "counters-manage": "Counters",
};
function navigateTo(name){
  Object.values(screens).forEach(s => s && s.classList.remove("active"));
  screens[name].classList.add("active");
  document.getElementById("topbar-title").textContent = titles[name];
  document.querySelectorAll(".tab").forEach(t => t.classList.toggle("active", t.dataset.nav === name));
  screens[name].scrollTop = 0;
}
document.querySelectorAll("[data-nav]").forEach(btn => btn.addEventListener("click", () => navigateTo(btn.dataset.nav)));

// ============ COUNTERS ============
function formatElapsed(start){
  const now = new Date();
  let years = now.getFullYear() - start.getFullYear();
  let months = now.getMonth() - start.getMonth();
  let days = now.getDate() - start.getDate();
  if (days < 0) {
    months--;
    const prevMonthLastDay = new Date(now.getFullYear(), now.getMonth(), 0).getDate();
    days += prevMonthLastDay;
  }
  if (months < 0) { years--; months += 12; }

  const totalSeconds = Math.max(0, Math.floor((now - start) / 1000));
  return {
    years, months, days,
    hours: Math.floor((totalSeconds % 86400) / 3600),
    minutes: Math.floor((totalSeconds % 3600) / 60),
    seconds: totalSeconds % 60
  };
}
function renderCounters(){
  const scroll = document.getElementById("counter-scroll");
  scroll.innerHTML = "";
  vault.counters.forEach(c => {
    const el = document.createElement("div");
    el.className = "counter-card";
    el.dataset.id = c.id;
    el.innerHTML = `<p class="counter-label">${escapeHtml(c.label)}</p>
      <p class="counter-value"><span class="yy">0</span><span class="unit">y</span> <span class="mo">0</span><span class="unit">m</span> <span class="dd">0</span><span class="unit">d</span></p>
      <p class="counter-since"><span class="hh">00</span>:<span class="mm">00</span>:<span class="counter-seconds ss">00</span></p>`;
    scroll.appendChild(el);
  });
}
function tickCounters(){
  vault.counters.forEach(c => {
    const card = document.querySelector(`.counter-card[data-id="${c.id}"]`);
    if (!card) return;
    const { years, months, days, hours, minutes, seconds } = formatElapsed(c.start);
    card.querySelector(".yy").textContent = years;
    card.querySelector(".mo").textContent = months;
    card.querySelector(".dd").textContent = days;
    card.querySelector(".hh").textContent = String(hours).padStart(2, "0");
    card.querySelector(".mm").textContent = String(minutes).padStart(2, "0");
    card.querySelector(".ss").textContent = String(seconds).padStart(2, "0");
  });
}
function addNewCounter(){
  const label = prompt('What\'s this counter for? (e.g. "Since our trip")');
  if (!label) return;
  const dateStr = prompt("Start date (YYYY-MM-DD):", new Date().toISOString().slice(0, 10));
  if (!dateStr) return;
  const start = new Date(dateStr + "T00:00:00");
  if (isNaN(start.getTime())) { alert("That date didn't parse — try YYYY-MM-DD."); return; }
  vault.counters.push({ id: Date.now(), label, start });
  renderCounters(); tickCounters(); renderCountersManageList(); scheduleSave();
}
document.getElementById("add-counter-btn").addEventListener("click", addNewCounter);
document.getElementById("counters-add-btn").addEventListener("click", addNewCounter);

function renderCountersManageList(){
  const list = document.getElementById("counters-manage-list");
  if (!list) return;
  list.innerHTML = "";
  if (!vault.counters.length) {
    list.innerHTML = `<p style="color:var(--soft-text-dim); font-size:13px;">No counters yet.</p>`;
    return;
  }
  vault.counters.forEach(c => {
    const card = document.createElement("div");
    card.className = "entry-card";
    card.innerHTML = `
      <p style="margin:0 0 4px; font-weight:600;">${escapeHtml(c.label)}</p>
      <span class="entry-meta">Since ${c.start.toLocaleDateString()}</span>
      <div style="display:flex; gap:8px; margin-top:10px;">
        <button class="ghost-btn small" data-edit="${c.id}">Edit</button>
        <button class="ghost-btn small" data-delete="${c.id}" style="color:var(--danger); border-color:var(--danger);">Delete</button>
      </div>`;
    list.appendChild(card);
  });

  list.querySelectorAll("[data-edit]").forEach(btn => {
    btn.addEventListener("click", () => {
      const id = Number(btn.dataset.edit);
      const c = vault.counters.find(x => x.id === id);
      if (!c) return;
      const newLabel = prompt("Label:", c.label);
      if (newLabel === null) return;
      const newDateStr = prompt("Start date (YYYY-MM-DD):", c.start.toISOString().slice(0, 10));
      if (newDateStr === null) return;
      const newStart = new Date(newDateStr + "T00:00:00");
      if (isNaN(newStart.getTime())) { alert("That date didn't parse — try YYYY-MM-DD."); return; }
      c.label = newLabel || c.label;
      c.start = newStart;
      renderCounters(); tickCounters(); renderCountersManageList(); scheduleSave();
    });
  });
  list.querySelectorAll("[data-delete]").forEach(btn => {
    btn.addEventListener("click", () => {
      const id = Number(btn.dataset.delete);
      const c = vault.counters.find(x => x.id === id);
      if (!c) return;
      if (!confirm(`Delete "${c.label}"? This can't be undone.`)) return;
      vault.counters = vault.counters.filter(x => x.id !== id);
      renderCounters(); tickCounters(); renderCountersManageList(); scheduleSave();
    });
  });
}

// ============ PARAS ============
function renderParas(){
  const list = document.getElementById("paras-list");
  list.innerHTML = "";
  [...vault.paras].sort((a, b) => b.date - a.date).forEach(p => {
    const card = document.createElement("div");
    card.className = "entry-card";
    card.innerHTML = `<p>${escapeHtml(p.text)}</p><span class="entry-meta">${p.author === "you" ? "You" : "Her"} · ${formatDate(p.date)}</span>`;
    list.appendChild(card);
  });
  renderParasPreview();
}
function renderParasPreview(){
  const preview = document.getElementById("home-paras-preview");
  preview.innerHTML = "";
  [...vault.paras].sort((a, b) => b.date - a.date).slice(0, 1).forEach(p => {
    const mini = document.createElement("div");
    mini.className = "mini-para";
    mini.innerHTML = `${escapeHtml(p.text)}<span class="meta">${p.author === "you" ? "You" : "Her"} · ${formatDate(p.date)}</span>`;
    preview.appendChild(mini);
  });
}
let selectedParaAuthor = "you";
document.querySelectorAll("#para-author-toggle .author-pill").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#para-author-toggle .author-pill").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    selectedParaAuthor = btn.dataset.author;
  });
});
document.getElementById("para-save").addEventListener("click", () => {
  const input = document.getElementById("para-input");
  const text = input.value.trim();
  if (!text) return;
  vault.paras.push({ id: Date.now(), author: selectedParaAuthor, text, date: new Date() });
  input.value = "";
  renderParas(); renderTimeline(); scheduleSave();
});

// ============ JOURNAL (entries can have an attached photo) ============
function renderJournal(){
  const list = document.getElementById("journal-list");
  list.innerHTML = "";
  [...vault.journal].sort((a, b) => b.date - a.date).forEach(j => { // newest first
    const card = document.createElement("div");
    card.className = "entry-card";
    const photoHtml = j.photoId
      ? `<div class="journal-photo" style="width:100%; height:160px; border-radius:10px; background:var(--ink-2); margin-bottom:8px;"></div>`
      : "";
    card.innerHTML = `${photoHtml}${j.text ? `<p>${escapeHtml(j.text)}</p>` : ""}<span class="entry-meta">${j.author === "you" ? "You" : "Her"} · ${formatDate(j.date)}</span>`;
    list.appendChild(card);
    if (j.photoId) {
      const photoMeta = vault.photos.find(p => p.id === j.photoId);
      if (photoMeta) decryptAndShowPhoto(photoMeta, card.querySelector(".journal-photo"));
    }
  });
}

let selectedJournalAuthor = "you";
let journalAttachedPhotoFile = null;

document.querySelectorAll("#journal-author-toggle .author-pill").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#journal-author-toggle .author-pill").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    selectedJournalAuthor = btn.dataset.author;
  });
});

const journalPhotoInput = document.createElement("input");
journalPhotoInput.type = "file";
journalPhotoInput.accept = "image/*";
journalPhotoInput.hidden = true;
document.body.appendChild(journalPhotoInput);

document.getElementById("journal-attach-photo-btn").addEventListener("click", () => journalPhotoInput.click());
journalPhotoInput.addEventListener("change", () => {
  const file = journalPhotoInput.files[0];
  if (!file) return;
  journalAttachedPhotoFile = file;
  document.getElementById("journal-photo-preview-img").src = URL.createObjectURL(file);
  document.getElementById("journal-photo-preview").style.display = "block";
});
document.getElementById("journal-photo-remove").addEventListener("click", () => {
  journalAttachedPhotoFile = null;
  document.getElementById("journal-photo-preview").style.display = "none";
  journalPhotoInput.value = "";
});

document.getElementById("journal-save").addEventListener("click", async () => {
  const input = document.getElementById("journal-input");
  const text = input.value.trim();
  if (!text && !journalAttachedPhotoFile) return;

  let photoId = null;
  if (journalAttachedPhotoFile) {
    const buf = await journalAttachedPhotoFile.arrayBuffer();
    const { iv, bytes } = await encryptBytes(buf, masterKey);
    const fileId = await driveUploadBinary(`paras-photo-${Date.now()}.enc`, bytes, vaultFolderId);
    photoId = Date.now();
    vault.photos.push({ id: photoId, fileId, iv, mime: journalAttachedPhotoFile.type, date: new Date() });
  }

  vault.journal.push({ id: Date.now(), author: selectedJournalAuthor, text, date: new Date(), photoId });
  input.value = "";
  journalAttachedPhotoFile = null;
  document.getElementById("journal-photo-preview").style.display = "none";
  journalPhotoInput.value = "";

  renderJournal(); renderTimeline(); renderAlbum(); scheduleSave();
});

// ============ MEMORIES TIMELINE ============
let memoriesSortOrder = "new"; // "new" | "old"
document.querySelectorAll("#memories-sort-toggle .author-pill").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#memories-sort-toggle .author-pill").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    memoriesSortOrder = btn.dataset.sort;
    renderTimeline();
  });
});

function renderTimeline(){
  const timeline = document.getElementById("thread-timeline");
  const combined = [
    ...vault.paras.map(p => ({ kind: "Para", text: p.text, date: p.date, author: p.author })),
    ...vault.journal.map(j => ({ kind: "Journal", text: j.text, date: j.date, author: j.author })),
    ...vault.photos.map(p => ({ kind: "Photo", photo: p, date: p.date })),
  ].sort((a, b) => memoriesSortOrder === "old" ? a.date - b.date : b.date - a.date);
  timeline.innerHTML = "";
  combined.forEach(item => {
    const entry = document.createElement("div");
    entry.className = "thread-entry";
    if (item.kind === "Photo") {
      entry.innerHTML = `<p class="thread-date">${formatDate(item.date)}</p>
        <div class="thread-card type-photo"><span class="thread-kind" style="margin:10px 0 0 12px; display:block;">Photo</span>
        <div class="thread-photo" style="width:100%; height:180px; background:var(--plum);"></div></div>`;
      timeline.appendChild(entry);
      decryptAndShowPhoto(item.photo, entry.querySelector(".thread-photo"));
    } else {
      entry.innerHTML = `<p class="thread-date">${formatDate(item.date)}</p>
        <div class="thread-card"><span class="thread-kind">${item.kind} · ${item.author === "you" ? "You" : "Her"}</span>
        <div>${escapeHtml(item.text)}</div></div>`;
      timeline.appendChild(entry);
    }
  });
  const homePreview = document.getElementById("home-memory-preview");
  if (combined.length) {
    const latest = combined[0];
    if (latest.kind === "Photo") {
      homePreview.innerHTML = `<span class="thread-kind">Photo · ${formatDate(latest.date)}</span>`;
    } else {
      homePreview.innerHTML = `<span class="thread-kind">${latest.kind} · ${formatDate(latest.date)}</span><div>${escapeHtml(latest.text)}</div>`;
    }
  } else {
    homePreview.innerHTML = `<p style="color:var(--soft-text-dim); font-size:13px;">Nothing yet — write your first para or journal entry.</p>`;
  }
}

// ============ PHOTOS ============
function renderAlbum(){
  const grid = document.getElementById("album-grid");
  grid.innerHTML = "";
  vault.photos.forEach(p => {
    const cell = document.createElement("div");
    cell.className = "album-cell";
    cell.textContent = "Loading...";
    grid.appendChild(cell);
    decryptAndShowPhoto(p, cell);
  });
}
async function decryptAndShowPhoto(photoMeta, cell){
  try {
    const ciphertext = await driveGetBinary(photoMeta.fileId);
    const plainBuf = await decryptBytes(photoMeta.iv, ciphertext, masterKey);
    const blob = new Blob([plainBuf], { type: photoMeta.mime || "image/jpeg" });
    const url = URL.createObjectURL(blob);
    cell.innerHTML = "";
    cell.style.backgroundImage = `url(${url})`;
    cell.style.backgroundSize = "cover";
    cell.style.backgroundPosition = "center";
  } catch {
    cell.textContent = "Couldn't load";
  }
}

const albumFileInput = document.createElement("input");
albumFileInput.type = "file";
albumFileInput.accept = "image/*";
albumFileInput.hidden = true;
document.body.appendChild(albumFileInput);

document.getElementById("album-add-btn").addEventListener("click", () => albumFileInput.click());
albumFileInput.addEventListener("change", async () => {
  const file = albumFileInput.files[0];
  if (!file) return;
  const buf = await file.arrayBuffer();
  const { iv, bytes } = await encryptBytes(buf, masterKey);
  const fileId = await driveUploadBinary(`paras-photo-${Date.now()}.enc`, bytes, vaultFolderId);
  vault.photos.push({ id: Date.now(), fileId, iv, mime: file.type, date: new Date() });
  scheduleSave();
  renderAlbum();
  renderTimeline();
  renderJournal();
  albumFileInput.value = "";
});

// ============ TEXT (between the two of you, synced via vault) ============
const textLog = document.getElementById("text-log");
const textInput = document.getElementById("text-input");

function renderMessages(){
  textLog.innerHTML = "";
  [...vault.messages].sort((a, b) => a.date - b.date).forEach(m => {
    const bubble = document.createElement("div");
    bubble.className = `chat-bubble ${m.author === currentUser ? "chat-bubble--user" : "chat-bubble--ai"}`;
    bubble.textContent = m.text;
    textLog.appendChild(bubble);
  });
  textLog.scrollTop = textLog.scrollHeight;
}

document.getElementById("text-send").addEventListener("click", sendTextMessage);
textInput.addEventListener("keydown", (e) => { if (e.key === "Enter") sendTextMessage(); });

function sendTextMessage(){
  const text = textInput.value.trim();
  if (!text) return;
  vault.messages.push({ id: Date.now(), author: currentUser, text, date: new Date() });
  textInput.value = "";
  renderMessages();
  scheduleSave();
}

// Poll Drive periodically so new messages from her show up without a reload.
async function pollForNewMessages(){
  try {
    const fileRaw = await driveGetJSONFile(vaultFileId);
    const remote = await decryptJSON(fileRaw.data, masterKey);
    if ((remote.messages || []).length !== vault.messages.length) {
      vault.messages = (remote.messages || []).map(m => ({ ...m, date: new Date(m.date) }));
      renderMessages();
    }
  } catch (e) { /* stay quiet — next poll will retry */ }
}

// ============ CHANGE PASSWORD ============
document.getElementById("change-password-item").addEventListener("click", async () => {
  const currentPass = prompt("Enter your current password to confirm it's you:");
  if (!currentPass) return;

  const fileRaw = await driveGetJSONFile(vaultFileId);
  const { keySetup } = fileRaw;
  const saltField = currentUser === "you" ? "saltYou" : "saltHer";
  const wrappedField = currentUser === "you" ? "wrappedYou" : "wrappedHer";

  let rawMaster;
  try {
    const currentKey = await deriveKeyFromPassword(currentPass, keySetup[saltField]);
    rawMaster = await unwrapMasterKey(keySetup[wrappedField], currentKey);
  } catch {
    alert("That's not your current password.");
    return;
  }

  const newPass = prompt("Enter a new password:");
  if (!newPass) return;
  const confirmPass = prompt("Type the new password again to confirm:");
  if (newPass !== confirmPass) { alert("Those didn't match — nothing was changed."); return; }

  const newSalt = b64(randomBytes(16));
  const newKey = await deriveKeyFromPassword(newPass, newSalt);
  const newWrapped = await wrapMasterKey(rawMaster, newKey);

  keySetup[saltField] = newSalt;
  keySetup[wrappedField] = newWrapped;
  await driveUpdateJSONFile(vaultFileId, fileRaw);

  alert("Password changed. Use the new one next time you log in — this doesn't affect her password.");
});

// ============ SOS PUSH (Firebase Cloud Messaging — receiving side) ============
const FIREBASE_CONFIG = {
  apiKey: "AIzaSyCI4H1qskSd0xgvRjeQrQq4Lv5x4YShEsU",
  authDomain: "hush-500411.firebaseapp.com",
  projectId: "hush-500411",
  storageBucket: "hush-500411.firebasestorage.app",
  messagingSenderId: "309440384030",
  appId: "1:309440384030:web:ed13264cb29bd56018b20f"
};
const FIREBASE_VAPID_KEY = "BHDo5UVQxT-UsWVnY0p8b1OOjYycsum3S98OQW7zkGbuZsmVLyAl2MgRPNuJ0T_GpwALTOs83M3hfyo2YxmPbac";
// Once we have a Cloudflare Worker to sign v1 send requests, its URL goes here.
const SOS_PUSH_RELAY_URL = "https://paras-sos-relay.negishaurya208.workers.dev";

let fcmToken = null;

async function setupPushNotifications(){
  const isNative = window.Capacitor && window.Capacitor.isNativePlatform && window.Capacitor.isNativePlatform();
  if (isNative) return setupNativePush();
  return setupWebPush();
}

// Real .apk build — uses Capacitor's native PushNotifications plugin,
// which talks to Android's actual FCM system service. This is the
// reliable path; Android's WebView doesn't support the browser Push API
// the web version below relies on.
async function setupNativePush(){
  try {
    const PN = window.Capacitor.Plugins.PushNotifications;
    const perm = await PN.requestPermissions();
    if (perm.receive !== "granted") return;
    await PN.register();

    PN.addListener("registration", async (token) => {
      const fileRaw = await driveGetJSONFile(vaultFileId);
      fileRaw.pushTokens = fileRaw.pushTokens || {};
      fileRaw.pushTokens[currentUser] = token.value;
      await driveUpdateJSONFile(vaultFileId, fileRaw);
    });

    PN.addListener("registrationError", (err) => {
      console.warn("Native push registration failed:", err);
    });

    // Foreground push arrives while the app is open — the same 5-min
    // persistent behavior is handled on the notification-tray side by
    // Android itself once it's a background push; this just alerts you
    // immediately if you're already looking at the app.
    PN.addListener("pushNotificationReceived", (notification) => {
      alert(`🆘 ${notification.title || "SOS"}\n${notification.body || ""}`);
    });
  } catch (e) {
    console.warn("Native push setup failed:", e);
  }
}

// Regular browser / installed PWA — uses Firebase's web SDK + service worker.
async function setupWebPush(){
  if (FIREBASE_CONFIG.apiKey === "PASTE_YOUR_FIREBASE_CONFIG_HERE") return; // not configured yet
  try {
    firebase.initializeApp(FIREBASE_CONFIG);
    const messaging = firebase.messaging();
    await navigator.serviceWorker.register("/firebase-messaging-sw.js");

    const permission = await Notification.requestPermission();
    if (permission !== "granted") return;

    fcmToken = await messaging.getToken({ vapidKey: FIREBASE_VAPID_KEY });

    // Save this device's push token into the shared vault (plaintext —
    // it's just a device address, not sensitive content) so your partner's
    // SOS can find it.
    const fileRaw = await driveGetJSONFile(vaultFileId);
    fileRaw.pushTokens = fileRaw.pushTokens || {};
    fileRaw.pushTokens[currentUser] = fcmToken;
    await driveUpdateJSONFile(vaultFileId, fileRaw);

    // Foreground messages (app open right now) — show + play a real
    // custom alert tone directly, since background pushes can't control audio.
    // Generated with the Web Audio API instead of an mp3 file, so there's
    // nothing that can go missing — three sharp urgent beeps.
    function playSosTone(){
      const ctx = new (window.AudioContext || window.webkitAudioContext)();
      [0, 0.35, 0.7].forEach((delay) => {
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = "square";
        osc.frequency.value = 880;
        gain.gain.setValueAtTime(0.3, ctx.currentTime + delay);
        gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + delay + 0.25);
        osc.connect(gain).connect(ctx.destination);
        osc.start(ctx.currentTime + delay);
        osc.stop(ctx.currentTime + delay + 0.25);
      });
    }
    messaging.onMessage((payload) => {
      playSosTone();
      alert(`🆘 ${payload.data?.title || "SOS"}\n${payload.data?.body || ""}`);
    });
  } catch (e) {
    console.warn("Push setup failed:", e);
  }
}

async function sendSosPush(message){
  if (SOS_PUSH_RELAY_URL === "PASTE_YOUR_WORKER_URL_HERE") return; // relay not deployed yet
  try {
    const fileRaw = await driveGetJSONFile(vaultFileId);
    const partnerKey = currentUser === "you" ? "her" : "you";
    const partnerToken = fileRaw.pushTokens && fileRaw.pushTokens[partnerKey];
    if (!partnerToken) return;
    await fetch(SOS_PUSH_RELAY_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: partnerToken, title: "🆘 SOS from Lotus", body: message })
    });
  } catch (e) {
    console.warn("SOS push relay failed:", e);
  }
}

// ============ COMPANION (Mistral) ============
const chatLog = document.getElementById("chat-log");
const chatInput = document.getElementById("chat-input");
let companionHistory = []; // { role: "user"|"assistant", content } — this session only
function addChatBubble(text, who){
  const bubble = document.createElement("div");
  bubble.className = `chat-bubble chat-bubble--${who}`;
  bubble.textContent = text;
  chatLog.appendChild(bubble);
  chatLog.scrollTop = chatLog.scrollHeight;
}
document.getElementById("chat-send").addEventListener("click", sendChat);
chatInput.addEventListener("keydown", (e) => { if (e.key === "Enter") sendChat(); });

async function sendChat(){
  const text = chatInput.value.trim();
  if (!text) return;
  addChatBubble(text, "user");
  chatInput.value = "";

  // Only real journal text entries are used as memory — no paras, no photos,
  // nothing else in the vault. If an entry has no text (photo-only), skip it.
  const journalTexts = vault.journal.filter(j => j.text && j.text.trim());

  // Stay on-topic: prefer entries that actually share words with what's being
  // asked, instead of always dumping the most recent entries regardless of
  // relevance. Falls back to recent ones only if nothing matches at all.
  const queryWords = text.toLowerCase().split(/\W+/).filter(w => w.length > 3);
  const scored = journalTexts.map(j => {
    const lower = j.text.toLowerCase();
    const score = queryWords.reduce((n, w) => n + (lower.includes(w) ? 1 : 0), 0);
    return { j, score };
  });
  const relevant = scored.filter(s => s.score > 0).sort((a, b) => b.score - a.score).slice(0, 5);
  const pool = relevant.length
    ? relevant.map(s => s.j)
    : [...journalTexts].sort((a, b) => b.date - a.date).slice(0, 5);

  // Anonymized before it ever reaches the API — no real names, no exact
  // timestamps, just generic speaker tags relative to who's asking right now.
  const memoryLines = pool
    .map(j => `- ${j.author === currentUser ? "Speaker" : "Partner"}: ${j.text}`)
    .join("\n");

  const systemPrompt =
    "You are a warm, emotionally present companion inside a private two-person journal app. The two people are only ever called " +
    "\"Speaker\" (whoever is talking to you right now) and \"Partner\" (the other person) — never invent or use any other name.\n\n" +
    "How to respond:\n" +
    "- If the Speaker shares a feeling (sad, low, upset, just had a fight) without asking something specific, respond warmly and ask what's going on before offering advice or memories. Don't dump information unprompted — be present with them first, like a person would.\n" +
    "- If there's an active fight or conflict between the Speaker and Partner, actively help them work through it: ask what happened from the Speaker's side, help them see the Partner's likely perspective too, suggest calm and fair ways to talk it out, and encourage them to actually go talk to each other rather than staying stuck. Be a real mediator, not just a comforting voice — the goal is helping them resolve it, not just soothing one side.\n" +
    "- For personal facts about their specific relationship (a date, a place, \"when did X happen\", \"what did I say about Y\"), only answer using what's explicitly written in the journal excerpts below. If it isn't there, say plainly and honestly that you don't have that saved — never invent a personal date, location, or detail, even a plausible-sounding one.\n" +
    "- For general questions, advice, or knowledge that isn't a personal fact about their relationship (relationship advice in general, how to apologize well, communication tips, general motivational thoughts), you may use your own general knowledge freely — you're not limited to the journal for this. The journal is only the source of truth for personal/specific facts, not for general helpfulness.\n" +
    "- If the Speaker wants comfort or motivation (e.g. after a fight, feeling unloved, feeling low), first check the excerpts below for something genuinely relevant to reference. If something fits, bring it up warmly and specifically. If nothing relevant is saved, don't force a fake memory — give honest, warm encouragement or general motivational support using your own judgment instead.\n" +
    "- Never fabricate specific personal dates, places, or events that aren't in the journal excerpts, under any circumstance.\n" +
    "- Keep replies short, specific, and genuinely warm rather than generic or clinical.\n\n" +
    "Journal excerpts:\n" + (memoryLines || "(none saved yet)");

  try {
    companionHistory.push({ role: "user", content: text });
    // Keep the last 10 turns so the request doesn't grow forever — plenty
    // for it to remember what you two were just talking about.
    if (companionHistory.length > 20) companionHistory = companionHistory.slice(-20);

    const res = await fetch("https://api.mistral.ai/v1/chat/completions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${MISTRAL_API_KEY}`
      },
      body: JSON.stringify({
        model: "mistral-small-latest",
        temperature: 0.4,
        messages: [
          { role: "system", content: systemPrompt },
          ...companionHistory
        ]
      })
    });
    const json = await res.json();
    const reply = json.choices?.[0]?.message?.content || "Couldn't reach the companion right now — try again in a moment.";
    companionHistory.push({ role: "assistant", content: reply });
    addChatBubble(reply, "ai");
  } catch (e) {
    addChatBubble("Something went wrong reaching the companion. Check your connection and try again.", "ai");
  }
}

// ============ LIVE LOCATION (30s, via Drive) ============
let locationWatchTimer = null;
let yourNextUpdateAt = null; // timestamp (ms) of your next scheduled push
let herNextCheckAt = null;   // timestamp (ms) of our next check of her data

async function ensureLocationFile(){
  if (locationFileId) return locationFileId;
  locationFileId = await driveFindFile(LOCATION_FILENAME, vaultFolderId);
  if (!locationFileId) locationFileId = await driveCreateJSONFile(LOCATION_FILENAME, { you: null, her: null }, vaultFolderId);
  return locationFileId;
}

function getPositionAsync(options){
  return new Promise((resolve, reject) => {
    navigator.geolocation.getCurrentPosition(resolve, reject, options);
  });
}

// Tries a precise GPS fix first; falls back to a coarser WiFi/IP-based
// fix if that times out or fails — desktop browsers especially have no
// real GPS chip, so the high-accuracy request alone often fails there.
async function getPositionWithFallback(){
  try {
    return await getPositionAsync({ enableHighAccuracy: true, timeout: 12000 });
  } catch {
    return await getPositionAsync({ enableHighAccuracy: false, timeout: 15000, maximumAge: 60000 });
  }
}

function showMyLocationOnCard(lat, lng){
  const card = document.getElementById("your-location-card");
  const dot = card.querySelector(".location-status-dot");
  const empty = card.querySelector(".location-empty");
  dot.classList.remove("location-status-dot--off");
  empty.innerHTML = `${lat.toFixed(6)}, ${lng.toFixed(6)}<br>
    <a href="https://maps.google.com/?q=${lat},${lng}" target="_blank" style="color:var(--gold)">Open in Google Maps →</a>`;
}

async function pushMyLocation(){
  if (!navigator.geolocation) return;
  try {
    const pos = await getPositionWithFallback();
    await ensureLocationFile();
    const current = await driveGetJSONFile(locationFileId);
    const payload = await encryptJSON(
      { lat: pos.coords.latitude, lng: pos.coords.longitude, ts: Date.now() },
      masterKey
    );
    current[currentUser] = payload;
    await driveUpdateJSONFile(locationFileId, current);
    showMyLocationOnCard(pos.coords.latitude, pos.coords.longitude);
    yourNextUpdateAt = Date.now() + 30000;
  } catch (err) {
    alert("Couldn't get your location — check that location permission is allowed for this site.");
    throw err;
  }
}

async function pollPartnerLocation(){
  await ensureLocationFile();
  const current = await driveGetJSONFile(locationFileId);
  const partnerKey = currentUser === "you" ? "her" : "you";
  const card = document.getElementById("her-location-card");
  const dot = card.querySelector(".location-status-dot");
  const empty = card.querySelector(".location-empty");
  herNextCheckAt = Date.now() + 30000;
  if (!current[partnerKey]) {
    empty.textContent = "Not sharing right now.";
    dot.classList.add("location-status-dot--off");
    return;
  }
  try {
    const loc = await decryptJSON(current[partnerKey], masterKey);
    const ageSec = Math.floor((Date.now() - loc.ts) / 1000);
    dot.classList.remove("location-status-dot--off");
    empty.innerHTML = `${loc.lat.toFixed(6)}, ${loc.lng.toFixed(6)} · last updated ${ageSec}s ago<br>
      <a href="https://maps.google.com/?q=${loc.lat},${loc.lng}" target="_blank" style="color:var(--gold)">Open in Google Maps →</a>`;
  } catch {
    empty.textContent = "Couldn't decrypt her location.";
  }
}

// Real per-second countdowns for both cards, ticking down to the next
// scheduled push (yours) / next scheduled check (hers) — not a static label.
function tickLocationCountdowns(){
  const yourEl = document.getElementById("your-location-countdown");
  if (yourNextUpdateAt) {
    const secs = Math.max(0, Math.ceil((yourNextUpdateAt - Date.now()) / 1000));
    yourEl.style.display = "block";
    yourEl.textContent = `Next update in ${secs}s`;
  } else {
    yourEl.style.display = "none";
  }

  const herEl = document.getElementById("her-location-countdown");
  if (herNextCheckAt) {
    const secs = Math.max(0, Math.ceil((herNextCheckAt - Date.now()) / 1000));
    herEl.style.display = "block";
    herEl.textContent = `Rechecking in ${secs}s`;
  } else {
    herEl.style.display = "none";
  }
}
setInterval(tickLocationCountdowns, 1000);

document.getElementById("share-location-btn").addEventListener("click", async (e) => {
  const btn = e.target;
  if (locationWatchTimer) return; // already sharing — no way to turn it off
  if (!navigator.geolocation) { alert("This browser can't access GPS."); return; }

  btn.textContent = "Getting location...";
  try {
    await pushMyLocation();
    locationWatchTimer = setInterval(pushMyLocation, 30000);
    btn.textContent = "Sharing ✓";
    btn.disabled = true;
  } catch {
    btn.textContent = "Share with her";
  }
});

document.getElementById("request-location-btn").addEventListener("click", () => {
  alert('Since there\'s no push relay, let her know directly (text/call) to tap "Share with her" on her end — the app will then update every 30s automatically once she does.');
});

let partnerPollTimer = null;
function startPartnerPolling(){
  pollPartnerLocation();
  partnerPollTimer = setInterval(pollPartnerLocation, 30000);
}

// ============ SOS (unchanged: pure GPS + native SMS, no Drive) ============
const sosBtn = document.getElementById("sos-btn");
const sosOverlay = document.getElementById("sos-overlay");
const sosDismiss = document.getElementById("sos-dismiss");
const sosOverlayText = document.querySelector(".sos-overlay-text");
const sosOverlaySub = document.querySelector(".sos-overlay-sub");
const HOLD_MS = 3000;
let holdTimer = null;

function getPartnerNumber(){
  let num = localStorage.getItem("paras_sos_number");
  if (!num) {
    num = prompt("Her phone number, for SOS texts only (stored on this device only, never synced):");
    if (num) localStorage.setItem("paras_sos_number", num.trim());
  }
  return num ? num.trim() : null;
}

function updateSosSettingsScreen(){
  const el = document.getElementById("sos-number-display");
  if (!el) return;
  const num = localStorage.getItem("paras_sos_number");
  el.textContent = num || "Not set yet.";
}
document.getElementById("sos-number-edit-btn").addEventListener("click", () => {
  const current = localStorage.getItem("paras_sos_number") || "";
  const num = prompt("Her phone number, for SOS texts only (stored on this device only, never synced):", current);
  if (num === null) return;
  if (num.trim()) localStorage.setItem("paras_sos_number", num.trim());
  else localStorage.removeItem("paras_sos_number");
  updateSosSettingsScreen();
});
document.getElementById("sos-number-test-btn").addEventListener("click", () => {
  const number = getPartnerNumber();
  if (!number) return;
  const message = "This is a test message from Lotus — checking the SOS number works. No emergency, just testing.";
  window.location.href = `sms:${number}?body=${encodeURIComponent(message)}`;
});

function startHold(){ sosBtn.classList.add("holding"); holdTimer = setTimeout(triggerSOS, HOLD_MS); }
function cancelHold(){ sosBtn.classList.remove("holding"); clearTimeout(holdTimer); }
function triggerSOS(){
  sosBtn.classList.remove("holding");
  const number = getPartnerNumber();
  if (!number) { alert("Add her number first so SOS knows where to send the text."); return; }
  if (!navigator.geolocation) { alert("This browser can't access GPS."); return; }
  sosOverlayText.textContent = "Getting your location...";
  sosOverlaySub.textContent = "Hold on.";
  sosOverlay.hidden = false;
  navigator.geolocation.getCurrentPosition(
    async (pos) => {
      const { latitude, longitude } = pos.coords;
      const time = new Date().toLocaleString();
      const mapsLink = `https://maps.google.com/?q=${latitude},${longitude}`;
      const message = `\uD83C\uDD98 SOS from Lotus\nLocation: ${latitude.toFixed(6)}, ${longitude.toFixed(6)}\nTime: ${time}\nMap: ${mapsLink}`;
      sosOverlayText.textContent = "Location found.";
      sendSosPush(message); // fire-and-forget push, alongside the SMS below

      // In the .apk build, send silently via the native plugin — no tap needed.
      // In a regular browser/PWA, fall back to the SMS-compose link (requires a tap).
      const isNative = window.Capacitor && window.Capacitor.isNativePlatform && window.Capacitor.isNativePlatform();
      if (isNative) {
        try {
          await window.Capacitor.Plugins.SosSms.send({ number, text: message });
          sosOverlaySub.textContent = "Sent automatically — no tap needed.";
        } catch (e) {
          sosOverlaySub.textContent = "Auto-send failed, opening messages instead.";
          window.location.href = `sms:${number}?body=${encodeURIComponent(message)}`;
        }
      } else {
        sosOverlaySub.textContent = "Opening messages — send it now.";
        window.location.href = `sms:${number}?body=${encodeURIComponent(message)}`;
      }
    },
    (err) => {
      sosOverlayText.textContent = "Couldn't get your location.";
      sosOverlaySub.textContent = err.message;
    },
    { enableHighAccuracy: true, timeout: 10000 }
  );
}
sosBtn.addEventListener("pointerdown", startHold);
sosBtn.addEventListener("pointerup", cancelHold);
sosBtn.addEventListener("pointerleave", cancelHold);
sosDismiss.addEventListener("click", () => { sosOverlay.hidden = true; });

// ============ HELPERS ============
function escapeHtml(str){ const d = document.createElement("div"); d.textContent = str; return d.innerHTML; }
function formatDate(d){
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric" }) +
    " · " + d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

// ============ STORAGE & SYNC SCREEN ============
function updateStorageScreen(){
  const folderEl = document.getElementById("storage-folder-name");
  if (folderEl) folderEl.textContent = vaultFolderId ? `Connected (folder ID ends in …${vaultFolderId.slice(-6)})` : "—";
  const statusEl = document.getElementById("storage-sync-status");
  if (statusEl) {
    statusEl.textContent = lastSyncedAt
      ? `Last synced at ${lastSyncedAt.toLocaleTimeString()}`
      : "Not synced yet this session.";
  }
}
document.getElementById("storage-sync-now-btn").addEventListener("click", async () => {
  const btn = document.getElementById("storage-sync-now-btn");
  btn.textContent = "Syncing...";
  try {
    await saveVaultToDrive();
    btn.textContent = "Sync now";
  } catch {
    btn.textContent = "Sync now";
    alert("Sync failed — check your connection.");
  }
});
document.getElementById("storage-choose-folder-btn").addEventListener("click", async () => {
  const pickedId = await openFolderPicker();
  let newFolderId = pickedId;
  if (pickedId === undefined) return; // cancelled
  if (!pickedId) {
    const input = prompt("Name the folder to switch to (or paste its Drive link/ID):", FOLDER_NAME);
    if (!input) return;
    newFolderId = await resolveFolder(input);
  }
  vaultFolderId = newFolderId;
  localStorage.setItem("paras_folder_id", vaultFolderId);
  vaultFileId = await driveFindFile(VAULT_FILENAME, vaultFolderId);
  if (!vaultFileId) {
    alert("No vault found in that folder yet — you'll need to set one up there, or switch back.");
    return;
  }
  alert("Switched. Re-syncing from the new folder now.");
  await syncFromDrive();
  updateStorageScreen();
});

// ============ INIT ============
function initApp(){
  renderCounters(); tickCounters(); setInterval(tickCounters, 1000);
  renderCountersManageList();
  renderParas(); renderJournal(); renderTimeline(); renderAlbum();
  renderMessages(); setInterval(pollForNewMessages, 15000);
  setInterval(syncFromDrive, 30000);
  startPartnerPolling();
  updateStorageScreen();
  updateSosSettingsScreen();
  setupPushNotifications();
}

window.addEventListener("load", initGoogleAuth);
