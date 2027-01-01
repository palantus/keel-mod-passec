const elementName = "passec-buckets-page";

import api from "../../system/api.mjs";
import { userPermissions } from "../../system/user.mjs";
import "../../components/action-bar.mjs";
import "../../components/action-bar-item.mjs";
import "../../components/action-bar-menu.mjs";
import "../../components/data-table.mjs";
import { state, goto, setPageTitle, stylesheets } from "../../system/core.mjs";
import { confirmDialog, promptDialog, showDialog } from "../../components/dialog.mjs";
import { createKeyVerifier } from "../../libs/passec/key-verifier.mjs";
import { enrollLegacyBucketKeyVerifier } from "../../libs/passec/key-enrollment.mjs";
import { readCachedBucketKey, writeCachedBucketKey } from "../../libs/passec/key-cache.mjs";
import { buildTagEditEvents } from "../../libs/passec/bulk-actions.mjs";
import { decryptEventLedger, encryptEvent, replayPasswordRows, unlockEventLedger } from "../../libs/passec/event-ledger.mjs";
import {
  importEncryptedBackupAndRefresh,
  MAX_ENCRYPTED_BACKUP_BYTES,
  parseEncryptedBackup,
} from "../../libs/passec/backup-import.mjs";

const template = document.createElement("template");
template.innerHTML = `
  <style>
    :host{display:block;color:var(--text-primary)}
    .hidden{display:none!important}
    main{margin:0 10px 10px}
    data-table>table{width:100%}
    button{min-height:30px;padding:4px 9px;border:1px solid var(--border-subtle);border-radius:var(--radius-sm);color:var(--text-secondary);background:rgba(255,255,255,.035);font:inherit;cursor:pointer}
    button:hover{color:var(--text-primary);background:rgba(255,255,255,.075)}
    button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--focus-ring);outline-offset:2px}
    .bucket-open,.password-title{padding:0;border:0;color:var(--link);background:none;text-align:left}
    #password-controls{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:10px 0}
    #tag{min-width:180px;min-height:34px;padding:4px 8px;border:1px solid var(--border-subtle);border-radius:var(--radius-sm);color:var(--text-primary);background:var(--surface,#15191c)}
    #search{width:min(340px,100%);margin:0}
    #unlock-key-label{white-space:nowrap}
    #entry-tags-label{white-space:nowrap}
    .row-select,#select-all-passwords{width:18px;height:18px;min-height:0;margin:0}
    #bulk-actions{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:10px 0}
    #unlock-cache-option{display:flex;align-items:center;gap:8px;margin-top:12px}
    #unlock-cache-option label{display:inline;margin:0}
    #unlock-cache-option input{flex:0 0 auto;width:18px;height:18px;min-height:0;margin:0;padding:0}
    .notice{padding:10px 12px;border:1px solid var(--border-subtle);border-radius:var(--radius-sm);color:var(--text-secondary)}
    .actions{white-space:nowrap}
    .tag{margin:2px;padding:2px 7px;border-radius:20px}
    dialog-component label{display:block;margin:10px 0 4px}
    dialog-component input{box-sizing:border-box;width:100%;min-height:36px;padding:6px 8px}
    #history{max-height:180px;overflow:auto;margin-top:12px}
    #history table{font-size:.9em}
  </style>
  <action-bar>
    <action-bar-item id="back" class="hidden">Back to buckets</action-bar-item>
    <action-bar-item id="create">New bucket</action-bar-item>
    <action-bar-item id="unlock" class="hidden">Unlock</action-bar-item>
    <action-bar-item id="lock" class="hidden">Lock</action-bar-item>
    <action-bar-item id="add" class="hidden">Add password</action-bar-item>
    <action-bar-item id="multi-select" class="hidden">Multi select</action-bar-item>
    <action-bar-item id="options-menu" class="hidden">
      <action-bar-menu label="Options">
        <button id="enroll" class="hidden" type="button">Set key check</button>
        <button id="export" class="hidden" type="button">Export JSON</button>
        <button id="export-encrypted" class="hidden" type="button">Export encrypted backup</button>
        <button id="import-encrypted" class="hidden" type="button">Import encrypted backup</button>
      </action-bar-menu>
    </action-bar-item>
  </action-bar>
  <input id="import-file" class="hidden" type="file" accept=".json,application/json" aria-label="Select encrypted PassSec backup">
  <main>
    <section id="bucket-view">
      <data-table><table id="buckets-table"><thead><tr><th>Bucket</th><th>Actions</th></tr></thead><tbody id="buckets"></tbody></table></data-table>
      <p id="bucket-status" class="notice" role="status" hidden></p>
    </section>
    <section id="password-view" class="hidden">
      <div id="password-controls">
        <label for="tag">Filter by tag</label><select id="tag"><option value="">All tags</option></select>
        <label for="search">Search</label><input id="search" autocomplete="off" type="search" placeholder="Search passwords">
      </div>
      <div id="bulk-actions" class="hidden" role="group" aria-label="Selected password actions">
        <span id="selection-count" aria-live="polite">0 selected</span>
        <button type="button" data-bulk-action="delete" disabled>Delete selected</button>
        <button type="button" data-bulk-action="add-tag" disabled>Tag selected</button>
        <button type="button" data-bulk-action="remove-tag" disabled>Untag selected</button>
      </div>
      <div id="status" class="notice" role="status">Unlock this bucket to view its contents.</div>
      <div id="legacy-notice" class="notice hidden"></div>
      <data-table><table id="passwords-table"><thead><tr><th id="selection-heading" class="hidden"><input id="select-all-passwords" type="checkbox" aria-label="Select all visible passwords"></th><th>Title</th><th>Username</th><th>Tags</th><th>Actions</th></tr></thead><tbody id="passwords"></tbody></table></data-table>
    </section>
  </main>
  <dialog-component title="Create password bucket" id="create-dialog">
    <label for="new-title">Bucket title</label><input id="new-title" autocomplete="off">
    <label for="new-key">Decryption password</label><input id="new-key" type="password" autocomplete="new-password">
    <label for="new-key-confirm">Confirm decryption password</label><input id="new-key-confirm" type="password" autocomplete="new-password">
    <p>A salted verifier is stored for wrong-key checks. The password itself is never sent to the server.</p>
  </dialog-component>
  <dialog-component title="Unlock password bucket" id="unlock-dialog">
    <label id="unlock-key-label" for="unlock-key">Decryption password</label><input id="unlock-key" type="password" autocomplete="current-password">
    <div id="unlock-cache-option">
      <input id="unlock-cache-key" type="checkbox">
      <label for="unlock-cache-key" title="Store this decryption password in this browser's localStorage for automatic unlocking. It is not encrypted at rest.">Cache key</label>
    </div>
  </dialog-component>
  <dialog-component title="Password entry" id="entry-dialog">
    <label for="entry-title">Title</label><input id="entry-title">
    <label for="entry-username">Username</label><input id="entry-username" autocomplete="off">
    <label for="entry-password">Password</label><input id="entry-password" autocomplete="new-password">
    <label id="entry-tags-label" for="entry-tags">Tags (comma separated)</label><input id="entry-tags">
    <div id="history" class="hidden"><p>Password history</p><table><tbody id="history-rows"></tbody></table></div>
  </dialog-component>
`;

class Element extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({ mode: "open" }).adoptedStyleSheets = [stylesheets.global, stylesheets.searchresults];
    this.shadowRoot.append(template.content.cloneNode(true));
    this.routeBucketId = /^\/passwords\/([^/]+)$/.exec(state().path || "")?.[1] || null;
    try { this.routeBucketId = this.routeBucketId && decodeURIComponent(this.routeBucketId); } catch {}
    this.key = null;
    this.cacheLookupDone = false;
    this.partialUnlock = false;
    this.events = null;
    this.rows = [];
    this.bucket = null;
    this.canEdit = false;
    this.selectionMode = false;
    this.selectedIds = new Set();
    this.visibleRowIds = [];
    this.bulkBusy = false;
    this.buckets = [];
    this.refresh = this.refresh.bind(this);
    this.shadowRoot.getElementById("create").addEventListener("click", () => this.createBucket());
    this.shadowRoot.getElementById("back").addEventListener("click", () => goto("/passwords"));
    this.shadowRoot.getElementById("unlock").addEventListener("click", () => this.unlock());
    this.shadowRoot.getElementById("lock").addEventListener("click", () => this.lock());
    this.shadowRoot.getElementById("enroll").addEventListener("click", () => this.enrollVerifier());
    this.shadowRoot.getElementById("add").addEventListener("click", () => this.editEntry());
    this.shadowRoot.getElementById("multi-select").addEventListener("click", () => this.toggleSelectionMode());
    this.shadowRoot.getElementById("export").addEventListener("click", () => this.exportDecrypted());
    this.shadowRoot.getElementById("export-encrypted").addEventListener("click", () => this.exportEncrypted());
    this.shadowRoot.getElementById("import-encrypted").addEventListener("click", () => this.shadowRoot.getElementById("import-file").click());
    this.shadowRoot.getElementById("import-file").addEventListener("change", event => {
      const file = event.target.files?.[0];
      event.target.value = "";
      if (file) void this.importEncryptedFile(file);
    });
    this.shadowRoot.getElementById("search").addEventListener("input", () => this.renderRows());
    this.shadowRoot.getElementById("tag").addEventListener("change", () => this.renderRows());
    this.shadowRoot.getElementById("select-all-passwords").addEventListener("change", event => this.selectionChanged(event));
    this.shadowRoot.getElementById("buckets").addEventListener("click", event => this.bucketClicked(event));
    this.shadowRoot.getElementById("passwords").addEventListener("click", event => this.passwordClicked(event));
    this.shadowRoot.getElementById("passwords").addEventListener("change", event => this.selectionChanged(event));
    this.shadowRoot.getElementById("bulk-actions").addEventListener("click", event => {
      const action = event.target.closest("[data-bulk-action]")?.dataset.bulkAction;
      if (action) void this.applyBulkAction(action);
    });
    this.updateMode();
  }

  updateMode() {
    const inBucket = !!this.routeBucketId;
    this.shadowRoot.getElementById("bucket-view").classList.toggle("hidden", inBucket);
    this.shadowRoot.getElementById("password-view").classList.toggle("hidden", !inBucket);
    this.shadowRoot.getElementById("back").classList.toggle("hidden", !inBucket);
    this.shadowRoot.getElementById("create").classList.toggle("hidden", inBucket || !this.canEdit);
    this.shadowRoot.getElementById("unlock").classList.toggle("hidden", !inBucket || !!this.key);
    this.shadowRoot.getElementById("lock").classList.toggle("hidden", !inBucket || !this.key);
    this.shadowRoot.getElementById("add").classList.toggle("hidden", !inBucket || !this.key || !this.canEdit || this.partialUnlock);
    const canMultiSelect = inBucket && !!this.key && this.canEdit && !this.partialUnlock;
    if (!canMultiSelect) {
      this.selectionMode = false;
      this.selectedIds.clear();
    }
    const multiSelect = this.shadowRoot.getElementById("multi-select");
    multiSelect.classList.toggle("hidden", !canMultiSelect);
    multiSelect.textContent = this.selectionMode ? "Done selecting" : "Multi select";
    this.shadowRoot.getElementById("selection-heading").classList.toggle("hidden", !this.selectionMode);
    this.shadowRoot.getElementById("bulk-actions").classList.toggle("hidden", !this.selectionMode);
    this.updateSelectionUI();
    this.shadowRoot.getElementById("enroll").classList.toggle("hidden", !inBucket || !this.key || !this.canEdit || !this.bucket || !!this.bucket.keyVerifier || this.partialUnlock);
    this.shadowRoot.getElementById("export").classList.toggle("hidden", !inBucket || !this.key || this.partialUnlock);
    this.shadowRoot.getElementById("export-encrypted").classList.toggle("hidden", !inBucket || !this.canEdit);
    this.shadowRoot.getElementById("import-encrypted").classList.toggle("hidden", inBucket || !this.canEdit);
    const showOptions = inBucket ? !!(this.key || this.canEdit) : this.canEdit;
    this.shadowRoot.getElementById("options-menu").classList.toggle("hidden", !showOptions);
  }

  async connectedCallback() {
    setPageTitle(this.routeBucketId ? "Password bucket" : "Password buckets");
    try {
      const permissions = await userPermissions();
      this.canEdit = permissions.includes("passec.edit");
    } catch { this.canEdit = false; }
    this.updateMode();
    await this.refresh();
    this.syncTimer = setInterval(() => this.syncEvents(), 30_000);
    window.addEventListener("focus", this.refresh);
  }

  disconnectedCallback() {
    clearInterval(this.syncTimer);
    window.removeEventListener("focus", this.refresh);
    this.lock();
  }

  async refresh() {
    try {
      this.buckets = await api.get("passec/buckets") || [];
      if (!this.routeBucketId) {
        this.renderBuckets();
        const status = this.shadowRoot.getElementById("bucket-status");
        status.hidden = this.buckets.length !== 0;
        status.textContent = "No password buckets yet.";
        return true;
      }
      const bucket = this.buckets.find(item => String(item.id) === String(this.routeBucketId));
      if (!bucket) throw new Error("Bucket not found or unavailable.");
      this.bucket = await api.get(`passec/buckets/${encodeURIComponent(this.routeBucketId)}`);
      if (!this.bucket) throw new Error("Bucket not found or unavailable.");
      setPageTitle(this.bucket.title || "Password bucket");
      this.events = Array.isArray(this.bucket.items) ? this.bucket.items : [];
      if (this.key) await this.unlockWithKey(this.key);
      else if (!this.cacheLookupDone) {
        this.cacheLookupDone = true;
        const cachedKey = readCachedBucketKey(localStorage, this.bucket.id);
        if (cachedKey) {
          try {
            await this.unlockWithKey(cachedKey);
          } catch {
            writeCachedBucketKey(localStorage, this.bucket.id, null);
            this.showStatus("The cached key did not unlock this bucket. Enter it again.");
          }
        }
      }
      return true;
    } catch (error) {
      const message = error?.message || "Unable to load password data.";
      if (this.routeBucketId) this.showStatus(message);
      else {
        const status = this.shadowRoot.getElementById("bucket-status");
        status.hidden = false;
        status.textContent = message;
      }
      return false;
    }
  }

  renderBuckets() {
    const body = this.shadowRoot.getElementById("buckets");
    body.replaceChildren();
    for (const bucket of [...this.buckets].sort((a,b) => String(a.title).localeCompare(String(b.title)))) {
      const row = document.createElement("tr");
      const title = document.createElement("td");
      const open = document.createElement("button");
      open.type = "button"; open.className = "bucket-open"; open.dataset.open = "";
      open.textContent = bucket.title || "Untitled bucket";
      title.append(open);
      const actions = document.createElement("td");
      if (this.canEdit) {
        const rename = document.createElement("button");
        rename.type = "button"; rename.dataset.rename = ""; rename.textContent = "Rename";
        actions.append(rename);
        const remove = document.createElement("button");
        remove.type = "button"; remove.dataset.delete = ""; remove.textContent = "Delete";
        actions.append(remove);
      }
      row.dataset.id = bucket.id;
      row.append(title, actions);
      body.append(row);
    }
  }

  async bucketClicked(event) {
    const row = event.target.closest("tr[data-id]");
    if (!row) return;
    const id = row.dataset.id;
    const bucket = this.buckets.find(item => String(item.id) === id);
    if (event.target.closest("[data-rename]")) {
      const title = await promptDialog("Enter a new bucket title", bucket?.title || "", { title: "Rename bucket" });
      if (title?.trim()) {
        await api.patch(`passec/buckets/${encodeURIComponent(id)}`, { title: title.trim() });
        await this.refresh();
      }
      return;
    }
    if (event.target.closest("[data-delete]")) {
      if (await confirmDialog("Delete this password bucket and all its encrypted events?")) {
        await api.del(`passec/buckets/${encodeURIComponent(id)}`);
        writeCachedBucketKey(localStorage, id, null);
        await this.refresh();
      }
      return;
    }
    goto(`/passwords/${encodeURIComponent(id)}`);
  }

  createBucket() {
    const dialog = this.shadowRoot.getElementById("create-dialog");
    const title = this.shadowRoot.getElementById("new-title");
    const key = this.shadowRoot.getElementById("new-key");
    const confirm = this.shadowRoot.getElementById("new-key-confirm");
    showDialog(dialog, {
      show: () => { title.value = ""; key.value = ""; confirm.value = ""; title.focus(); },
      values: () => ({ title: title.value.trim(), key: key.value, confirm: confirm.value }),
      validate: value => !value.title ? "Enter a bucket title." : !value.key ? "Enter a decryption password." : value.key !== value.confirm ? "The decryption passwords do not match." : true,
      ok: async value => {
        const keyVerifier = await createKeyVerifier(value.key);
        const bucket = await api.post("passec/buckets", { title: value.title, keyVerifier });
        key.value = ""; confirm.value = "";
        if (bucket?.id === undefined) throw new Error("Bucket creation did not return an ID.");
        goto(`/passwords/${encodeURIComponent(bucket.id)}`);
      },
      close: () => { key.value = ""; confirm.value = ""; },
    });
  }

  unlock() {
    if (!this.bucket) return;
    const dialog = this.shadowRoot.getElementById("unlock-dialog");
    const input = this.shadowRoot.getElementById("unlock-key");
    const cacheKey = this.shadowRoot.getElementById("unlock-cache-key");
    showDialog(dialog, {
      show: () => {
        const cachedKey = readCachedBucketKey(localStorage, this.bucket.id);
        input.value = cachedKey || "";
        cacheKey.checked = !!cachedKey;
        input.focus();
      },
      values: () => ({ key: input.value, cacheKey: cacheKey.checked }),
      validate: value => value.key ? true : "Enter the bucket decryption password.",
      ok: async value => {
        await this.unlockWithKey(value.key);
        writeCachedBucketKey(localStorage, this.bucket.id, value.cacheKey ? value.key : null);
        input.value = "";
      },
      close: () => { input.value = ""; },
    });
  }

  async unlockWithKey(key) {
    const { events: decoded, legacy, partial, skippedCount } = await unlockEventLedger(this.events, key, this.bucket.keyVerifier);
    this.cacheLookupDone = true;
    this.key = key;
    this.partialUnlock = partial;
    this.events = decoded;
    this.rows = replayPasswordRows(decoded);
    const notice = this.shadowRoot.getElementById("legacy-notice");
    notice.classList.toggle("hidden", !legacy && !partial);
    notice.textContent = partial
      ? `Partial legacy unlock: ${skippedCount} event${skippedCount === 1 ? " was" : "s were"} ignored because this key could not decrypt it. This bucket is read-only; export the encrypted backup before making any changes.`
      : legacy
        ? (decoded.length ? "Legacy bucket: the full event history decrypted, but this bucket has no saved key check." : "Legacy bucket: it is empty, so this key cannot be verified against old data. You may set a key check for future unlocks.")
        : "";
    this.showStatus(this.rows.length ? "" : decoded.length ? "No passwords are currently stored." : "This bucket is empty.");
    this.updateMode();
    this.renderRows();
    if (partial) this.showStatus(`Partial legacy unlock: ${skippedCount} event${skippedCount === 1 ? " was" : "s were"} ignored. This bucket is read-only.`);
  }

  lock() {
    this.key = null;
    this.partialUnlock = false;
    this.rows = [];
    this.selectionMode = false;
    this.selectedIds.clear();
    this.visibleRowIds = [];
    this.events = (this.events || []).map(({ id, timestamp, content }) => ({ id, timestamp, content }));
    this.shadowRoot.getElementById("passwords").replaceChildren();
    this.shadowRoot.getElementById("legacy-notice").classList.add("hidden");
    this.shadowRoot.getElementById("enroll").classList.add("hidden");
    this.updateMode();
    this.showStatus("Unlock this bucket to view its contents.");
  }

  async enrollVerifier() {
    if (this.partialUnlock) return;
    const enrolled = await enrollLegacyBucketKeyVerifier({
      bucket: this.bucket,
      events: this.events,
      key: this.key,
      confirm: message => confirmDialog(message, { title: "Set bucket key check" }),
      createVerifier: createKeyVerifier,
      saveVerifier: (id, keyVerifier) => api.post(
        `passec/buckets/${encodeURIComponent(id)}/key-verifier`,
        { keyVerifier },
      ),
    });
    if (!enrolled) return;
    this.shadowRoot.getElementById("enroll").classList.add("hidden");
    this.shadowRoot.getElementById("legacy-notice").classList.add("hidden");
  }

  async syncEvents() {
    if (!this.key || !this.bucket) return;
    try {
      const lastId = this.events.reduce((max, entry) => Math.max(max, Number(entry.id) || 0), 0);
      const updates = await api.get(`passec/buckets/${encodeURIComponent(this.bucket.id)}/entries/since/${lastId}`);
      if (!Array.isArray(updates) || updates.length === 0) return;
      const decrypted = decryptEventLedger(updates, this.key);
      this.events.push(...decrypted);
      this.rows = replayPasswordRows(this.events);
      this.renderRows();
    } catch { this.showStatus("New bucket changes could not be decrypted. The view was not updated."); }
  }

  async saveEvent(event) {
    if (this.partialUnlock) throw new Error("Partial legacy bucket is read-only.");
    const encrypted = encryptEvent(event, this.key);
    const lastKnownId = this.events.reduce((max, entry) => Math.max(max, Number(entry.id) || 0), 0) || null;
    const response = await api.post(`passec/buckets/${encodeURIComponent(this.bucket.id)}/entries`, { content: encrypted, lastKnownId });
    if (!Array.isArray(response)) throw new Error("The encrypted entry was not saved.");
    const decoded = decryptEventLedger(response, this.key);
    this.events.push(...decoded);
    this.rows = replayPasswordRows(this.events);
    if (event.type === "del") this.selectedIds.delete(String(event.id));
    this.renderRows();
  }

  editEntry(row = null) {
    if (!this.key || !this.canEdit || this.partialUnlock) return;
    const dialog = this.shadowRoot.getElementById("entry-dialog");
    const title = this.shadowRoot.getElementById("entry-title");
    const username = this.shadowRoot.getElementById("entry-username");
    const password = this.shadowRoot.getElementById("entry-password");
    const tags = this.shadowRoot.getElementById("entry-tags");
    const history = this.shadowRoot.getElementById("history");
    const historyRows = this.shadowRoot.getElementById("history-rows");
    const id = row?.id || crypto.randomUUID();
    title.value = row?.title || ""; username.value = row?.username || ""; password.value = row?.password || "";
    tags.value = (row?.tags || []).join(", ");
    history.classList.toggle("hidden", !row);
    historyRows.replaceChildren();
    if (row) {
      const versions = this.events.filter(event => event.decrypted?.id === row.id && event.decrypted?.password).reverse();
      for (const event of versions) {
        const tr = document.createElement("tr");
        const value = document.createElement("td"); value.textContent = event.decrypted.password;
        const date = document.createElement("td"); date.textContent = String(event.timestamp || "").slice(0, 10);
        tr.append(value, date); historyRows.append(tr);
      }
    }
    showDialog(dialog, {
      title: row ? "Edit password" : "New password",
      show: () => title.focus(),
      values: () => ({ title: title.value.trim(), username: username.value, password: password.value, tags: tags.value.split(",").map(tag => tag.trim()).filter(Boolean) }),
      validate: value => value.password ? true : "Enter a password value.",
      ok: async value => {
        if (!row) {
          await this.saveEvent({ type: "new", id, ...value });
          return;
        }
        const changed = { type: "edit", id };
        for (const field of ["title", "username", "password", "tags"]) {
          if (JSON.stringify(value[field]) !== JSON.stringify(row[field] || (field === "tags" ? [] : ""))) changed[field] = value[field];
        }
        if (Object.keys(changed).length > 2) await this.saveEvent(changed);
      },
      close: () => { password.value = ""; },
    });
  }

  async passwordClicked(event) {
    const rowElement = event.target.closest("tr[data-id]");
    if (!rowElement) return;
    const row = this.rows.find(item => item.id === rowElement.dataset.id);
    if (!row) return;
    if (event.target.closest("[data-edit]")) {
      this.editEntry(row);
    } else if (event.target.closest("[data-delete]")) {
      if (await confirmDialog("Delete this password entry?")) {
        await this.saveEvent({ type: "del", id: row.id });
      }
    } else if (event.target.closest("[data-copy-password]")) {
      await navigator.clipboard.writeText(row.password);
      this.showStatus("Password copied to clipboard.");
    } else if (event.target.closest("[data-copy-user]")) {
      await navigator.clipboard.writeText(row.username || "");
      this.showStatus("Username copied to clipboard.");
    }
  }

  toggleSelectionMode() {
    if (!this.key || !this.canEdit || this.bulkBusy) return;
    this.selectionMode = !this.selectionMode;
    if (!this.selectionMode) this.selectedIds.clear();
    this.updateMode();
    this.renderRows();
  }

  selectionChanged(event) {
    if (!this.selectionMode) return;
    if (event.target.id === "select-all-passwords") {
      for (const id of this.visibleRowIds) {
        if (event.target.checked) this.selectedIds.add(id);
        else this.selectedIds.delete(id);
      }
    } else if (event.target.matches("[data-select-password]")) {
      const id = event.target.closest("tr[data-id]")?.dataset.id;
      if (id) {
        if (event.target.checked) this.selectedIds.add(id);
        else this.selectedIds.delete(id);
      }
    } else return;
    this.updateSelectionUI();
  }

  updateSelectionUI() {
    const selectAll = this.shadowRoot.getElementById("select-all-passwords");
    const visibleCount = this.visibleRowIds.length;
    const selectedVisible = this.visibleRowIds.filter(id => this.selectedIds.has(id)).length;
    selectAll.checked = visibleCount > 0 && selectedVisible === visibleCount;
    selectAll.indeterminate = selectedVisible > 0 && selectedVisible < visibleCount;
    selectAll.disabled = this.bulkBusy;
    for (const checkbox of this.shadowRoot.querySelectorAll("[data-select-password]")) checkbox.disabled = this.bulkBusy;
    const selectedCount = this.selectedIds.size;
    this.shadowRoot.getElementById("selection-count").textContent = `${selectedCount} selected`;
    for (const button of this.shadowRoot.querySelectorAll("[data-bulk-action]")) {
      button.disabled = selectedCount === 0 || this.bulkBusy;
    }
  }

  async applyBulkAction(action) {
    if (!this.key || !this.canEdit || this.partialUnlock || this.bulkBusy || this.selectedIds.size === 0) return;
    const selectedRows = this.rows.filter(row => this.selectedIds.has(String(row.id)));
    if (!selectedRows.length) return;

    let events;
    if (action === "delete") {
      const confirmed = await confirmDialog(`Delete ${selectedRows.length} selected password ${selectedRows.length === 1 ? "entry" : "entries"}?`);
      if (!confirmed) return;
      events = selectedRows.map(row => ({ type: "del", id: row.id }));
    } else if (action === "add-tag" || action === "remove-tag") {
      const adding = action === "add-tag";
      const tag = await promptDialog(
        adding ? "Enter the tag to add" : "Enter the tag to remove",
        "",
        { title: adding ? "Tag selected passwords" : "Untag selected passwords", validate: value => value.trim() ? true : "Enter a tag." },
      );
      if (tag === null) return;
      events = buildTagEditEvents(selectedRows, this.selectedIds, tag, adding ? "add" : "remove");
      if (!events.length) {
        this.showStatus("No selected passwords needed that tag change.");
        return;
      }
    } else return;

    this.bulkBusy = true;
    this.updateSelectionUI();
    let completed = 0;
    try {
      for (const event of events) {
        await this.saveEvent(event);
        completed += 1;
      }
      this.showStatus(action === "delete"
        ? `Deleted ${completed} password ${completed === 1 ? "entry" : "entries"}.`
        : `${action === "add-tag" ? "Tagged" : "Removed the tag from"} ${completed} password ${completed === 1 ? "entry" : "entries"}.`);
    } catch {
      this.showStatus(`Updated ${completed} of ${events.length} selected entries. The remaining selection is available to retry.`);
    } finally {
      this.bulkBusy = false;
      this.updateSelectionUI();
    }
  }

  renderRows() {
    const search = this.shadowRoot.getElementById("search").value.trim().toLowerCase();
    const selectedTag = this.shadowRoot.getElementById("tag").value;
    const body = this.shadowRoot.getElementById("passwords");
    body.replaceChildren();
    const currentIds = new Set(this.rows.map(row => String(row.id)));
    for (const id of this.selectedIds) if (!currentIds.has(id)) this.selectedIds.delete(id);
    const tags = [...new Set(this.rows.flatMap(row => row.tags || []))].sort((a,b) => a.localeCompare(b));
    const select = this.shadowRoot.getElementById("tag");
    const old = select.value;
    select.replaceChildren(new Option("All tags", ""), ...tags.map(tag => new Option(tag, tag)));
    select.value = tags.includes(old) ? old : "";
    const terms = search.split(/\s+/).filter(Boolean);
    const visible = [...this.rows].filter(row => {
      if (select.value && !(row.tags || []).includes(select.value)) return false;
      const text = `${row.title} ${row.username} ${row.password} ${(row.tags || []).join(" ")}`.toLowerCase();
      return terms.every(term => text.includes(term));
    }).sort((a,b) => String(a.title).localeCompare(String(b.title)));
    this.visibleRowIds = visible.map(row => String(row.id));
    for (const item of visible) {
      const tr = document.createElement("tr"); tr.dataset.id = item.id;
      if (this.selectionMode) {
        const selection = document.createElement("td");
        const checkbox = document.createElement("input"); checkbox.type = "checkbox"; checkbox.className = "row-select"; checkbox.dataset.selectPassword = ""; checkbox.setAttribute("aria-label", `Select ${item.title || "password"}`); checkbox.checked = this.selectedIds.has(String(item.id));
        selection.append(checkbox); tr.append(selection);
      }
      const title = document.createElement("td");
      if (this.partialUnlock) {
        title.textContent = item.title || "N/A";
      } else {
        const edit = document.createElement("button"); edit.type = "button"; edit.dataset.edit = ""; edit.className = "password-title"; edit.textContent = item.title || "N/A"; title.append(edit);
      }
      const user = document.createElement("td"); user.textContent = item.username || "";
      const tagCell = document.createElement("td"); tagCell.textContent = (item.tags || []).join(", ");
      const actions = document.createElement("td"); actions.className = "actions";
      const copyPassword = document.createElement("button"); copyPassword.type = "button"; copyPassword.dataset.copyPassword = ""; copyPassword.textContent = "Copy password"; actions.append(copyPassword);
      const copyUser = document.createElement("button"); copyUser.type = "button"; copyUser.dataset.copyUser = ""; copyUser.textContent = "Copy username"; actions.append(copyUser);
      if (this.canEdit && !this.partialUnlock) { const remove = document.createElement("button"); remove.type = "button"; remove.dataset.delete = ""; remove.textContent = "Delete"; actions.append(remove); }
      tr.append(title, user, tagCell, actions); body.append(tr);
    }
    this.updateSelectionUI();
    this.showStatus(this.rows.length ? visible.length ? "" : "No passwords match the current search." : "No passwords are currently stored.");
  }

  showStatus(message) {
    const status = this.shadowRoot.getElementById("status");
    status.textContent = message;
    status.classList.toggle("hidden", !message);
  }

  downloadJson(value, filename) {
    const blob = new Blob([JSON.stringify(value, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a"); link.href = url; link.download = filename;
    link.click(); URL.revokeObjectURL(url);
  }

  async exportDecrypted() {
    if (!(await confirmDialog("This downloads decrypted password data as a plain JSON file. Store it securely and delete it when no longer needed."))) return;
    this.downloadJson(this.rows, "passwords.json");
  }

  exportEncrypted() {
    if (!this.bucket) return;
    const backup = {
      id: this.bucket.id,
      title: this.bucket.title,
      ...(this.bucket.keyVerifier ? { keyVerifier: this.bucket.keyVerifier } : {}),
      items: (this.events || []).map(({ id, timestamp, content }) => ({ id, timestamp, content })),
    };
    this.downloadJson(backup, "passwords-encrypted.json");
  }

  async importEncryptedFile(file) {
    if (!this.canEdit) return;
    const status = this.shadowRoot.getElementById("bucket-status");
    const button = this.shadowRoot.getElementById("import-encrypted");
    button.disabled = true;
    status.hidden = false;
    status.textContent = "Reading encrypted backup…";
    try {
      if (file.size > MAX_ENCRYPTED_BACKUP_BYTES) {
        throw new TypeError("Encrypted backup file is empty or too large");
      }
      const text = await file.text();
      const buckets = parseEncryptedBackup(text);
      if (!(await confirmDialog(`Import ${buckets.length} encrypted bucket${buckets.length === 1 ? "" : "s"}? Their existing bucket keys will still be required to unlock them.`))) {
        status.hidden = true;
        return;
      }
      status.textContent = "Importing encrypted backup…";
      const { count, refreshed } = await importEncryptedBackupAndRefresh(
        text,
        api,
        () => this.refresh(),
      );
      status.hidden = false;
      status.textContent = refreshed
        ? `Imported ${count} encrypted bucket${count === 1 ? "" : "s"}.`
        : `Imported ${count} encrypted bucket${count === 1 ? "" : "s"}, but the list could not be refreshed. Reload before retrying.`;
    } catch (error) {
      status.hidden = false;
      status.textContent = error instanceof TypeError
        ? error.message
        : "Import could not be confirmed. Refresh the bucket list before retrying.";
    } finally {
      button.disabled = false;
    }
  }
}

window.customElements.define(elementName, Element);
export { Element, elementName as name };
