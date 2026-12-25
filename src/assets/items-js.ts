export const ITEMS_JS = `(function () {
  "use strict";

  var cryptoApi = window.AgentGateCrypto;

  var unlockSection = document.getElementById("unlock-section");
  var unlockForm = document.getElementById("unlock-form");
  var passInput = document.getElementById("passphrase");
  var unlockBtn = document.getElementById("unlock-submit");
  var unlockStatus = document.getElementById("unlock-status");

  var itemsSection = document.getElementById("items-section");
  var ksBadge = document.getElementById("ks-badge");
  var ksToggleBtn = document.getElementById("ks-toggle-btn");
  var opsStatus = document.getElementById("ops-status");
  var collectionSelect = document.getElementById("collection-select");
  var tagFilterInput = document.getElementById("tag-filter-input");
  var applyFilterBtn = document.getElementById("apply-filter-btn");
  var searchInput = document.getElementById("search-input");
  var itemsContainer = document.getElementById("items-container");
  var loadOlderBtn = document.getElementById("load-older-btn");

  // Closure RAM only (no cookies, no Web Storage).
  var sessionToken = null;
  var privateKey = null;
  var agentsEnabled = true;
  var loadedItems = [];
  var nextBefore = null;
  var confirmDeleteId = null;

  function setBanner(el, text, kind) {
    el.textContent = text;
    el.className = "banner " + kind;
    el.classList.remove("hidden");
  }

  function clearChildren(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function promptReunlock(message) {
    sessionToken = null;
    privateKey = null;
    passInput.value = "";
    unlockBtn.disabled = false;
    setBanner(unlockStatus, message, "banner-warn");
    itemsSection.classList.add("hidden");
    unlockSection.classList.remove("hidden");
  }

  function formatBytes(n) {
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
    return (n / 1048576).toFixed(2) + " MB";
  }

  function renderKillSwitch() {
    if (agentsEnabled) {
      ksBadge.textContent = "Agents: ENABLED";
      ksBadge.className = "badge badge-ok";
      ksToggleBtn.textContent = "Disable Agents (Kill Switch)";
      ksToggleBtn.className = "danger";
    } else {
      ksBadge.textContent = "Agents: DISABLED (Kill Switch Active)";
      ksBadge.className = "badge badge-danger";
      ksToggleBtn.textContent = "Re-enable Agents";
      ksToggleBtn.className = "primary";
    }
  }

  function getFilteredItems() {
    var q = (searchInput.value || "").trim().toLowerCase();
    if (!q) return loadedItems;
    return loadedItems.filter(function (item) {
      var s = item.summary;
      if ((s.subject || "").toLowerCase().indexOf(q) !== -1) return true;
      if ((s.forwarded_from || "").toLowerCase().indexOf(q) !== -1) return true;
      if ((s.from || "").toLowerCase().indexOf(q) !== -1) return true;
      var atts = s.attachments || [];
      for (var i = 0; i < atts.length; i++) {
        if ((atts[i].filename || "").toLowerCase().indexOf(q) !== -1) return true;
      }
      return false;
    });
  }

  async function deleteItem(item, btn) {
    if (confirmDeleteId !== item.id) {
      confirmDeleteId = item.id;
      renderItems();
      return;
    }
    if (!sessionToken) {
      promptReunlock("Session expired — unlock again to delete items.");
      return;
    }

    btn.disabled = true;
    setBanner(opsStatus, "Deleting item and attachment blobs...", "banner-warn");
    try {
      var res = await fetch("/api/items/" + encodeURIComponent(item.id), {
        method: "DELETE",
        headers: { Authorization: "Bearer " + sessionToken }
      });
      if (res.status === 401) {
        promptReunlock("Session expired — unlock again to continue.");
        return;
      }
      var data = await res.json().catch(function () { return {}; });
      if (!res.ok) {
        var msg = data.error || ("Delete failed (HTTP " + res.status + ")");
        if (data.traceId) msg += " [traceId: " + data.traceId + "]";
        setBanner(opsStatus, msg, "banner-err");
        btn.disabled = false;
        return;
      }

      confirmDeleteId = null;
      loadedItems = loadedItems.filter(function (it) { return it.id !== item.id; });
      setBanner(opsStatus, "Deleted item and attachment blobs.", "banner-ok");
      renderItems();
    } catch (err) {
      setBanner(opsStatus, "Network error: " + (err && err.message ? err.message : "unknown"), "banner-err");
      btn.disabled = false;
    }
  }

  function renderItems() {
    clearChildren(itemsContainer);
    renderKillSwitch();
    var visible = getFilteredItems();

    if (visible.length === 0) {
      var empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = loadedItems.length === 0
        ? "No items found."
        : "No loaded items match your search filter.";
      itemsContainer.appendChild(empty);
    }

    visible.forEach(function (item) {
      var row = document.createElement("div");
      row.className = "item-row";

      var head = document.createElement("div");
      head.className = "item-head";

      var main = document.createElement("div");
      main.className = "item-main";

      var subj = document.createElement("div");
      subj.className = "item-subject";
      subj.textContent = item.summary.subject || "(no subject)";

      var meta = document.createElement("div");
      meta.className = "item-meta";
      var senderLabel = item.summary.forwarded_from || item.summary.from || "";
      var dateLabel = item.summary.date ? item.summary.date.slice(0, 10) : "";
      meta.textContent = [senderLabel, dateLabel].filter(Boolean).join(" · ");

      main.appendChild(subj);
      main.appendChild(meta);

      var atts = item.summary.attachments || [];
      if (atts.length > 0) {
        var attLine = document.createElement("div");
        attLine.className = "item-meta";
        attLine.textContent = atts
          .map(function (a) { return a.filename + " (" + formatBytes(a.size) + ")"; })
          .join(", ");
        main.appendChild(attLine);
      }

      var badges = document.createElement("div");
      badges.className = "badges";
      var colBadge = document.createElement("span");
      colBadge.className = "badge " + (item.collection === "vault" ? "badge-vault" : "badge-inbox");
      colBadge.textContent = item.collection;
      badges.appendChild(colBadge);

      (item.tags || []).forEach(function (t) {
        var b = document.createElement("span");
        b.className = "badge";
        b.textContent = t;
        badges.appendChild(b);
      });
      main.appendChild(badges);

      var actions = document.createElement("div");
      actions.className = "item-actions";

      var delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = confirmDeleteId === item.id ? "small danger" : "small";
      delBtn.textContent = confirmDeleteId === item.id ? "Confirm delete" : "Delete";
      delBtn.addEventListener("click", function () {
        deleteItem(item, delBtn);
      });
      actions.appendChild(delBtn);

      if (confirmDeleteId === item.id) {
        var cancelBtn = document.createElement("button");
        cancelBtn.type = "button";
        cancelBtn.className = "small";
        cancelBtn.textContent = "Cancel";
        cancelBtn.addEventListener("click", function () {
          confirmDeleteId = null;
          renderItems();
        });
        actions.appendChild(cancelBtn);
      }

      head.appendChild(main);
      head.appendChild(actions);
      row.appendChild(head);
      itemsContainer.appendChild(row);
    });

    if (nextBefore) {
      loadOlderBtn.classList.remove("hidden");
    } else {
      loadOlderBtn.classList.add("hidden");
    }
  }

  async function fetchItemsPage(append) {
    if (!sessionToken || !privateKey) return;
    var qs = [];
    var col = collectionSelect.value;
    if (col === "inbox" || col === "vault") {
      qs.push("collection=" + encodeURIComponent(col));
    }
    var tag = (tagFilterInput.value || "").trim().toLowerCase();
    if (tag) {
      qs.push("tag=" + encodeURIComponent(tag));
    }
    if (append && nextBefore) {
      qs.push("before=" + encodeURIComponent(nextBefore));
    }
    var url = "/api/items" + (qs.length ? "?" + qs.join("&") : "");

    var res = await fetch(url, {
      headers: { Authorization: "Bearer " + sessionToken }
    });
    if (res.status === 401) {
      promptReunlock("Session expired — unlock again to continue.");
      return;
    }
    var data = await res.json().catch(function () { return {}; });
    if (!res.ok) {
      setBanner(opsStatus, data.error || ("Failed to load items (HTTP " + res.status + ")"), "banner-err");
      itemsSection.classList.remove("hidden");
      return;
    }

    agentsEnabled = Boolean(data.agentsEnabled);
    if (!append) {
      loadedItems = [];
      confirmDeleteId = null;
    }

    var existingIds = new Set(loadedItems.map(function (it) { return it.id; }));
    for (var i = 0; i < data.items.length; i++) {
      var raw = data.items[i];
      if (existingIds.has(raw.id)) continue;
      if (raw.collection === "inbox") {
        loadedItems.push({
          id: raw.id,
          collection: "inbox",
          tags: raw.tags || [],
          created_at: raw.created_at,
          summary: raw.metadata
        });
      } else {
        var keyRaw = null;
        try {
          keyRaw = await cryptoApi.unwrapItemKey(privateKey, raw.wrappedKey);
          var summary = await cryptoApi.decryptVaultSummary(keyRaw, raw.id, raw.summary);
          loadedItems.push({
            id: raw.id,
            collection: "vault",
            tags: raw.tags || [],
            created_at: raw.created_at,
            summary: summary
          });
        } catch (err) {
          loadedItems.push({
            id: raw.id,
            collection: "vault",
            tags: raw.tags || [],
            created_at: raw.created_at,
            decryptError: true,
            summary: {
              subject: "[Decryption failed — summary corrupted]",
              from: "",
              forwarded_from: null,
              date: "",
              attachments: []
            }
          });
        } finally {
          if (keyRaw) keyRaw.fill(0);
        }
      }
    }

    nextBefore = data.next_before || null;
    unlockSection.classList.add("hidden");
    itemsSection.classList.remove("hidden");
    renderItems();
  }

  ksToggleBtn.addEventListener("click", async function () {
    if (!sessionToken) {
      promptReunlock("Session expired — unlock again to toggle the Kill Switch.");
      return;
    }
    var target = !agentsEnabled;
    ksToggleBtn.disabled = true;
    try {
      var res = await fetch("/api/agents-enabled", {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer " + sessionToken
        },
        body: JSON.stringify({ enabled: target })
      });
      if (res.status === 401) {
        promptReunlock("Session expired — unlock again to toggle the Kill Switch.");
        return;
      }
      var data = await res.json().catch(function () { return {}; });
      if (!res.ok) {
        setBanner(opsStatus, data.error || "Failed to update Kill Switch.", "banner-err");
        return;
      }
      agentsEnabled = Boolean(data.enabled);
      setBanner(
        opsStatus,
        agentsEnabled
          ? "Agents re-enabled."
          : "Kill Switch active: all MCP, download URLs, and waiting requests are blocked/wiped.",
        agentsEnabled ? "banner-ok" : "banner-warn"
      );
      renderKillSwitch();
    } catch (err) {
      setBanner(opsStatus, "Network error: " + (err && err.message ? err.message : "unknown"), "banner-err");
    } finally {
      ksToggleBtn.disabled = false;
    }
  });

  unlockForm.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var passphrase = passInput.value || "";
    if (!passphrase) {
      setBanner(unlockStatus, "Enter your vault passphrase.", "banner-err");
      return;
    }
    unlockBtn.disabled = true;
    setBanner(unlockStatus, "Unlocking vault (600,000 PBKDF2 iterations)...", "banner-warn");

    var authKeyBytes = null;
    try {
      var kdfRes = await fetch("/api/auth/kdf");
      if (!kdfRes.ok) {
        var kdfErr = await kdfRes.json().catch(function () { return {}; });
        setBanner(unlockStatus, kdfErr.error || "Vault is not configured.", "banner-err");
        unlockBtn.disabled = false;
        return;
      }
      var kdfParams = await kdfRes.json();
      var derived = await cryptoApi.deriveFromPassphrase(passphrase, kdfParams);
      authKeyBytes = derived.authKey;

      var verifyRes = await fetch("/api/auth/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ authKey: cryptoApi.toBase64Url(authKeyBytes) })
      });
      var verifyData = await verifyRes.json().catch(function () { return {}; });
      if (!verifyRes.ok) {
        setBanner(unlockStatus, verifyData.error || "Unlock failed.", "banner-err");
        unlockBtn.disabled = false;
        return;
      }

      sessionToken = verifyData.sessionToken;
      privateKey = await cryptoApi.unwrapVaultPrivateKey(
        derived.wrapKey,
        verifyData.wrapped_private_key_json
      );
      passInput.value = "";
      unlockStatus.classList.add("hidden");
      opsStatus.classList.add("hidden");
      await fetchItemsPage(false);
    } catch (err) {
      setBanner(unlockStatus, "Unlock error: " + (err && err.message ? err.message : "unknown"), "banner-err");
      unlockBtn.disabled = false;
    } finally {
      if (authKeyBytes) authKeyBytes.fill(0);
    }
  });

  collectionSelect.addEventListener("change", function () { fetchItemsPage(false); });
  applyFilterBtn.addEventListener("click", function () { fetchItemsPage(false); });
  searchInput.addEventListener("input", renderItems);
  loadOlderBtn.addEventListener("click", function () { fetchItemsPage(true); });
})();
`;
