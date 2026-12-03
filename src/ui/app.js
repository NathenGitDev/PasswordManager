import { createVault, unlockVault, saveVault, vaultExists } from "../vault/vault-service.js";
import { generatePassword } from "../vault/password-generator.js";

let session = null;
let idleTimer = null;
let activityListeners = null;
let appRoot = null;
let pageLifecycleInstalled = false;
let gateAttempt = 0;
let renderGeneration = 0;

const IDLE_LOCK_MS = 5 * 60 * 1000;
const HIDDEN_LOCK_MS = 60 * 1000;

function el(tag, attrs = {}, text = "") {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === "className") node.className = value;
    else node.setAttribute(key, value);
  }
  if (text) node.textContent = text;
  return node;
}

function message(target, text, error = false) {
  target.textContent = text;
  target.className = error ? "message error" : "message";
}

function scrubDom(root) {
  if (!root) return;
  for (const field of root.querySelectorAll("input, textarea")) field.value = "";
}

function clearSession() {
  if (idleTimer !== null) window.clearTimeout(idleTimer);
  idleTimer = null;

  if (activityListeners) {
    document.removeEventListener("pointerdown", activityListeners.activity);
    document.removeEventListener("keydown", activityListeners.activity);
    document.removeEventListener("input", activityListeners.activity);
    document.removeEventListener("touchstart", activityListeners.activity);
    document.removeEventListener("visibilitychange", activityListeners.visibility);
    activityListeners = null;
  }

  if (session?.vault?.entries) {
    for (const entry of session.vault.entries) {
      entry.password = "";
      entry.username = "";
      entry.site = "";
    }
    session.vault.entries.length = 0;
  }
  if (session) session.key = null;
  session = null;
}

function lockVault(root, repaint = true) {
  gateAttempt += 1;
  scrubDom(root);
  clearSession();
  root.replaceChildren();
  if (repaint) renderApp(root);
}

function persistSession(activeSession) {
  const operation = activeSession.writeQueue.then(() => {
    if (session !== activeSession) throw new Error("The vault was locked before the save completed.");
    return saveVault(activeSession.key, activeSession.vault, activeSession.revision).then(revision => {
      if (session === activeSession) activeSession.revision = revision;
      return revision;
    });
  });
  activeSession.writeQueue = operation.catch(() => {});
  return operation;
}

function startAutoLock(root) {
  const schedule = (delay = IDLE_LOCK_MS) => {
    if (idleTimer !== null) window.clearTimeout(idleTimer);
    idleTimer = window.setTimeout(() => {
      if (session) lockVault(root);
    }, delay);
  };

  const activity = () => schedule();
  const visibility = () => {
    if (document.visibilityState === "hidden") schedule(HIDDEN_LOCK_MS);
    else schedule();
  };

  activityListeners = { activity, visibility };
  document.addEventListener("pointerdown", activity, { passive: true });
  document.addEventListener("keydown", activity);
  document.addEventListener("input", activity);
  document.addEventListener("touchstart", activity, { passive: true });
  document.addEventListener("visibilitychange", visibility);
  schedule();
}

function renderGate(root, exists) {
  root.replaceChildren();
  const panel = el("section", { className: "panel gate" });
  panel.append(
    el("div", { className: "brand-mark" }, "N"),
    el("p", { className: "eyebrow" }, "PRIVATE BY DESIGN"),
    el("h1", {}, exists ? "Unlock your vault" : "Create your vault"),
    el("p", { className: "muted" }, exists
      ? "Enter your master password to decrypt your local vault."
      : "Your vault is encrypted locally. Your master password is never saved.")
  );

  const form = el("form", { className: "stack" });
  const input = el("input", {
    id: "master-password",
    type: "password",
    autocomplete: exists ? "current-password" : "new-password",
    minlength: "12",
    maxlength: "1024",
    required: "",
    placeholder: "At least 12 characters"
  });
  form.append(el("label", { for: "master-password" }, "Master password"), input);

  const submit = el("button", { className: "button primary", type: "submit" },
    exists ? "Unlock vault" : "Create encrypted vault");
  const status = el("p", { className: "message", role: "status" });
  form.append(submit, status);

  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (submit.disabled) return;
    submit.disabled = true;
    const attempt = ++gateAttempt;
    const masterPassword = input.value;
    input.value = "";
    message(status, exists ? "Decrypting vault…" : "Creating encrypted vault…");

    try {
      const openedSession = exists
        ? await unlockVault(masterPassword)
        : await createVault(masterPassword);

      if (attempt !== gateAttempt || appRoot !== root) {
        for (const entry of openedSession.vault.entries) entry.password = "";
        openedSession.vault.entries.length = 0;
        openedSession.key = null;
        return;
      }

      openedSession.writeQueue = Promise.resolve();
      session = openedSession;
      renderVault(root);
    } catch (err) {
      if (attempt !== gateAttempt || appRoot !== root) return;
      message(status, err.message || "Could not unlock the vault.", true);
      input.focus();
    } finally {
      if (attempt === gateAttempt) submit.disabled = false;
    }
  });

  panel.append(form);
  root.append(panel);
  input.focus();
}

function renderVault(root) {
  root.replaceChildren();
  const activeSession = session;
  const shell = el("section", { className: "vault-shell" });
  const header = el("header", { className: "topbar" });
  const brand = el("div", { className: "identity" });
  brand.append(el("div", { className: "brand-mark small" }, "N"),
    el("strong", {}, "NorthVault"));

  const lock = el("button", { className: "button quiet", type: "button" }, "Lock now");
  lock.addEventListener("click", () => lockVault(root));
  header.append(brand, lock);

  const intro = el("div", { className: "vault-intro" });
  intro.append(
    el("p", { className: "eyebrow" }, "YOUR PRIVATE SPACE"),
    el("h1", {}, "Password vault"),
    el("p", { className: "muted" }, "Local encrypted storage · Auto-lock enabled")
  );

  const toolbar = el("div", { className: "toolbar" });
  const search = el("input", {
    type: "search",
    placeholder: "Search saved logins",
    "aria-label": "Search saved logins"
  });
  const add = el("button", { className: "button primary", type: "button" }, "Add login");
  toolbar.append(search, add);

  const status = el("p", { className: "message", role: "status" });
  const empty = el("div", { className: "empty-state" });
  const emptyHeading = el("h2", {}, "Your vault is ready");
  const emptyDescription = el("p", { className: "muted" }, "Add your first login to get started.");
  empty.append(el("div", { className: "empty-icon" }, "✦"), emptyHeading, emptyDescription);
  const list = el("div", { className: "entry-list" });

  const form = el("form", { className: "entry-form panel", hidden: "" });
  const site = el("input", { id: "entry-site", name: "site", required: "", maxlength: "2048", placeholder: "Website or app" });
  const username = el("input", {
    id: "entry-username", name: "username", required: "", maxlength: "1024", placeholder: "Username or email", autocomplete: "username"
  });
  const password = el("input", {
    id: "entry-password", name: "password", type: "password", required: "", maxlength: "4096", placeholder: "Password", autocomplete: "new-password"
  });
  const revealPassword = el("button", { className: "button quiet", type: "button", "aria-pressed": "false" }, "Show password");
  revealPassword.addEventListener("click", () => {
    const revealing = password.type === "password";
    password.type = revealing ? "text" : "password";
    revealPassword.textContent = revealing ? "Hide password" : "Show password";
    revealPassword.setAttribute("aria-pressed", String(revealing));
  });
  const generate = el("button", { className: "button quiet", type: "button" }, "Generate password");
  generate.addEventListener("click", () => { password.value = generatePassword(); });
  const save = el("button", { className: "button primary", type: "submit" }, "Save encrypted login");
  const cancel = el("button", { className: "button quiet", type: "button" }, "Cancel");
  cancel.addEventListener("click", () => {
    form.reset();
    password.type = "password";
    revealPassword.textContent = "Show password";
    revealPassword.setAttribute("aria-pressed", "false");
    form.hidden = true;
  });

  form.append(
    el("h2", {}, "New login"),
    el("label", { for: "entry-site" }, "Website or app"), site,
    el("label", { for: "entry-username" }, "Username or email"), username,
    el("label", { for: "entry-password" }, "Password"), password, revealPassword,
    generate, save, cancel
  );

  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (session !== activeSession || save.disabled || activeSession.pendingWrite) return;
    activeSession.pendingWrite = true;
    save.disabled = true;
    const entry = {
      id: crypto.randomUUID(),
      site: site.value.trim(),
      username: username.value.trim(),
      password: password.value,
      createdAt: new Date().toISOString()
    };
    activeSession.vault.entries.push(entry);

    try {
      await persistSession(activeSession);
      if (session !== activeSession) return;
      form.reset();
      password.type = "password";
      revealPassword.textContent = "Show password";
      revealPassword.setAttribute("aria-pressed", "false");
      form.hidden = true;
      drawEntries();
      message(status, "Login saved in the encrypted vault.");
    } catch (err) {
      if (session !== activeSession) return;
      activeSession.vault.entries = activeSession.vault.entries.filter(item => item.id !== entry.id);
      message(status, err.message || "Could not save the login.", true);
    } finally {
      activeSession.pendingWrite = false;
      if (session === activeSession) save.disabled = false;
    }
  });

  function drawEntries() {
    if (session !== activeSession) return;
    list.replaceChildren();
    const query = search.value.trim().toLowerCase();
    const entries = activeSession.vault.entries.filter(item =>
      item.site.toLowerCase().includes(query) ||
      item.username.toLowerCase().includes(query)
    );
    empty.hidden = entries.length > 0;
    if (activeSession.vault.entries.length > 0 && entries.length === 0) {
      emptyHeading.textContent = "No matching logins";
      emptyDescription.textContent = "Try a different search term.";
    } else {
      emptyHeading.textContent = "Your vault is ready";
      emptyDescription.textContent = "Add your first login to get started.";
    }

    for (const entry of entries) {
      const card = el("article", { className: "entry-card" });
      const details = el("div", { className: "entry-details" });
      details.append(
        el("strong", {}, entry.site),
        el("span", { className: "muted" }, entry.username)
      );

      const actions = el("div", { className: "entry-actions" });
      const copy = el("button", { className: "button quiet", type: "button" }, "Copy password");
      copy.addEventListener("click", async () => {
        if (session !== activeSession || !entry.password) return;
        try {
          await navigator.clipboard.writeText(entry.password);
          if (session !== activeSession) return;
          copy.textContent = "Copied";
          window.setTimeout(() => {
            if (session === activeSession) copy.textContent = "Copy password";
          }, 1500);
        } catch {
          if (session === activeSession) message(status, "Clipboard access was denied by the browser.", true);
        }
      });

      const remove = el("button", { className: "button danger", type: "button" }, "Delete");
      remove.addEventListener("click", async () => {
        if (session !== activeSession || activeSession.pendingWrite || !window.confirm("Delete the saved login for " + entry.site + "?")) return;
        activeSession.pendingWrite = true;
        const previous = activeSession.vault.entries;
        activeSession.vault.entries = previous.filter(item => item.id !== entry.id);
        remove.disabled = true;
        try {
          await persistSession(activeSession);
          if (session !== activeSession) return;
          entry.password = "";
          drawEntries();
        } catch (err) {
          if (session !== activeSession) return;
          activeSession.vault.entries = previous;
          message(status, err.message || "Could not delete the login.", true);
          remove.disabled = false;
        } finally {
          activeSession.pendingWrite = false;
          if (session !== activeSession) entry.password = "";
        }
      });

      actions.append(copy, remove);
      card.append(details, actions);
      list.append(card);
    }
  }

  add.addEventListener("click", () => {
    if (session !== activeSession || activeSession.pendingWrite) return;
    form.hidden = false;
    site.focus();
  });
  search.addEventListener("input", drawEntries);
  shell.append(header, intro, toolbar, form, status, empty, list);
  root.append(shell);
  startAutoLock(root);
  drawEntries();
}

export async function renderApp(root) {
  appRoot = root;
  const generation = ++renderGeneration;

  if (!pageLifecycleInstalled) {
    window.addEventListener("pageshow", event => {
      if (event.persisted && appRoot) renderApp(appRoot);
    });
    window.addEventListener("pagehide", () => {
      gateAttempt += 1;
      if (session && appRoot) lockVault(appRoot, false);
      else scrubDom(appRoot);
    });
    pageLifecycleInstalled = true;
  }

  try {
    if (session) return renderVault(root);
    const exists = await vaultExists();
    if (generation !== renderGeneration || appRoot !== root) return;
    renderGate(root, exists);
  } catch {
    if (generation !== renderGeneration || appRoot !== root) return;
    root.replaceChildren(el("p", { className: "message error" },
      "Could not initialize encrypted local storage."));
  }
}
