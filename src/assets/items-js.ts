export const ITEMS_JS = `(function () {
  "use strict";

  var cryptoApi = window.AgentGateCrypto;

  var unlockSection = document.getElementById("unlock-section");
  var unlockForm = document.getElementById("unlock-form");
  var passInput = document.getElementById("passphrase");
  var unlockBtn = document.getElementById("unlock-submit");
  var unlockStatus = document.getElementById("unlock-status");

  var itemsSection = document.getElementById("items-section");
  var searchInput = document.getElementById("search-input");
  var collectionSeg = document.getElementById("collection-seg");
  var yearSelect = document.getElementById("year-select");
  var sortToggleBtn = document.getElementById("sort-toggle-btn");
  var refreshBtn = document.getElementById("refresh-btn");
  var importBtn = document.getElementById("import-btn");
  var loadAllBtn = document.getElementById("load-all-btn");
  var lockBtn = document.getElementById("lock-btn");
  var tagChips = document.getElementById("tag-chips");
  var loadProgress = document.getElementById("load-progress");
  var loadProgressLabel = document.getElementById("load-progress-label");
  var loadProgressFill = document.getElementById("load-progress-fill");
  var loadCancelBtn = document.getElementById("load-cancel-btn");
  var opsStatus = document.getElementById("ops-status");

  var itemsContainer = document.getElementById("items-container");
  var loadOlderBtn = document.getElementById("load-older-btn");
  var inspectorContent = document.getElementById("inspector-content");
  var mobileBackBtn = document.getElementById("mobile-back-btn");

  var ksToggleBtn = document.getElementById("ks-toggle-btn");
  var ksLabel = document.getElementById("ks-label");
  var bulkBar = document.getElementById("bulk-bar");
  var bulkCount = document.getElementById("bulk-count");
  var bulkTagInput = document.getElementById("bulk-tag-input");
  var bulkAddBtn = document.getElementById("bulk-add-btn");
  var bulkRemBtn = document.getElementById("bulk-rem-btn");
  var bulkDelBtn = document.getElementById("bulk-del-btn");
  var bulkClearBtn = document.getElementById("bulk-clear-btn");
  var shortcutHints = document.getElementById("shortcut-hints");

  var editModalScrim = document.getElementById("edit-modal-scrim");
  var editForm = document.getElementById("edit-form");
  var editModalSubtitle = document.getElementById("edit-modal-subtitle");
  var editStatus = document.getElementById("edit-status");
  var editTagsInput = document.getElementById("edit-tags-input");
  var editDateInput = document.getElementById("edit-date-input");
  var editDateNote = document.getElementById("edit-date-note");
  var editCancelBtn = document.getElementById("edit-cancel-btn");
  var editSaveBtn = document.getElementById("edit-save-btn");

  var importModalScrim = document.getElementById("import-modal-scrim");
  var importStatus = document.getElementById("import-status");
  var importColSeg = document.getElementById("import-col-seg");
  var importTagsInput = document.getElementById("import-tags-input");
  var importDropzone = document.getElementById("import-dropzone");
  var importFilesBtn = document.getElementById("import-files-btn");
  var importFolderBtn = document.getElementById("import-folder-btn");
  var importFilesInput = document.getElementById("import-files-input");
  var importFolderInput = document.getElementById("import-folder-input");
  var importQueueSummary = document.getElementById("import-queue-summary");
  var importProgressWrap = document.getElementById("import-progress-wrap");
  var importProgressLabel = document.getElementById("import-progress-label");
  var importProgressFill = document.getElementById("import-progress-fill");
  var importReauthPanel = document.getElementById("import-reauth-panel");
  var importReauthForm = document.getElementById("import-reauth-form");
  var importReauthPass = document.getElementById("import-reauth-pass");
  var importReauthBtn = document.getElementById("import-reauth-btn");
  var importFailuresEl = document.getElementById("import-failures");
  var importCloseBtn = document.getElementById("import-close-btn");
  var importStartBtn = document.getElementById("import-start-btn");

  // Closure RAM only (no cookies, no Web Storage, never caches raw Item Keys).
  var sessionToken = null;
  var privateKey = null;
  var agentsEnabled = true;
  var loadedItems = [];
  var previewCache = new Map();
  var selectedIds = new Set();
  var activeId = null;
  var nextBefore = null;
  var allLoaded = false;
  var loadingAll = false;
  var refreshing = false;
  var cancelLoadAll = false;

  var activeCollection = "";
  var activeTag = "";
  var activeYear = "";
  var sortMode = "orig";
  var tagsSummary = {
    inbox: { total: 0, tags: Object.create(null) },
    vault: { total: 0, tags: Object.create(null) }
  };

  var confirmDeleteId = null;
  var confirmBulkDelete = false;
  var editingItemId = null;
  var editDateDirty = false;
  var inspectorTimer = null;
  var inspectorAbort = null;
  var mobileInspectorOpen = false;

  var maxImportRawBytes = 15728640;
  var TAG_RE = /^[a-z0-9-]{1,32}$/;
  var importCollection = "inbox";
  var importQueue = [];
  var importIgnoredCount = 0;
  var importIndex = 0;
  var importImportedCount = 0;
  var importDuplicateCount = 0;
  var importFailedCount = 0;
  var importRunning = false;
  var importCancelled = false;
  var importPausedForAuth = false;
  var importReauthBusy = false;
  var importAbort = null;
  var importRefreshNeeded = false;

  function setBanner(el, text, kind) {
    el.textContent = text;
    el.className = el.id === "ops-status"
      ? "banner rc-inline-status " + kind
      : "banner " + kind;
    el.classList.remove("hidden");
  }

  function hideBanner(el) {
    el.classList.add("hidden");
    el.textContent = "";
  }

  function clearChildren(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function formatBytes(n) {
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
    return (n / 1048576).toFixed(2) + " MB";
  }

  function getUtcIsoDate(item) {
    if (item.summary && item.summary.forwarded_date) {
      return String(item.summary.forwarded_date).slice(0, 10);
    }
    if (item.summary && item.summary.date) {
      return String(item.summary.date).slice(0, 10);
    }
    return new Date(item.created_at).toISOString().slice(0, 10);
  }

  function getOriginalIsoForSort(item) {
    if (item.summary && item.summary.forwarded_date) {
      return String(item.summary.forwarded_date);
    }
    if (item.summary && item.summary.date) {
      return String(item.summary.date);
    }
    return new Date(item.created_at).toISOString();
  }

  function getIngestedIsoDate(item) {
    return new Date(item.created_at).toISOString().slice(0, 10);
  }

  function hasParsedForwardedDate(item) {
    return Boolean(item.summary && item.summary.forwarded_date);
  }

  function normalizeTagsSummary(raw) {
    function copyMap(obj) {
      var m = Object.create(null);
      if (obj && typeof obj === "object") {
        Object.keys(obj).forEach(function (k) {
          m[k] = Number(obj[k]) || 0;
        });
      }
      return m;
    }
    if (!raw || typeof raw !== "object") return;
    tagsSummary = {
      inbox: {
        total: raw.inbox ? Number(raw.inbox.total) || 0 : 0,
        tags: copyMap(raw.inbox && raw.inbox.tags)
      },
      vault: {
        total: raw.vault ? Number(raw.vault.total) || 0 : 0,
        tags: copyMap(raw.vault && raw.vault.tags)
      }
    };
  }

  function cancelPendingInspector() {
    if (inspectorTimer !== null) {
      clearTimeout(inspectorTimer);
      inspectorTimer = null;
    }
    if (inspectorAbort) {
      inspectorAbort.abort();
      inspectorAbort = null;
    }
  }

  function lockAndWipe() {
    cancelLoadAll = true;
    cancelPendingInspector();
    if (importAbort) {
      importAbort.abort();
      importAbort = null;
    }
    importRunning = false;
    importCancelled = true;
    importPausedForAuth = false;
    importReauthBusy = false;
    refreshing = false;
    refreshBtn.disabled = false;
    refreshBtn.textContent = "Refresh";
    importQueue = [];
    importIgnoredCount = 0;
    importIndex = 0;
    importImportedCount = 0;
    importDuplicateCount = 0;
    importFailedCount = 0;
    importRefreshNeeded = false;
    importReauthPass.value = "";
    clearChildren(importFailuresEl);
    importFailuresEl.classList.add("hidden");
    importReauthPanel.classList.add("hidden");
    importProgressWrap.classList.add("hidden");
    importModalScrim.classList.add("hidden");
    syncImportControls();
    sessionToken = null;
    privateKey = null;
    loadedItems = [];
    previewCache.clear();
    selectedIds.clear();
    activeId = null;
    nextBefore = null;
    allLoaded = false;
    confirmDeleteId = null;
    confirmBulkDelete = false;
    editingItemId = null;
    mobileInspectorOpen = false;
    passInput.value = "";
    searchInput.value = "";
    clearChildren(itemsContainer);
    clearChildren(tagChips);
    clearChildren(inspectorContent);
    inspectorContent.className = "rc-insp-empty";
    inspectorContent.textContent = "Select an item to inspect";
    editModalScrim.classList.add("hidden");
    loadProgress.classList.add("hidden");
    itemsSection.classList.remove("mobile-inspector-open");
    itemsSection.classList.add("hidden");
    hideBanner(opsStatus);
    hideBanner(unlockStatus);
    unlockBtn.disabled = false;
    unlockSection.classList.remove("hidden");
  }

  function promptReunlock(message) {
    cancelPendingInspector();
    sessionToken = null;
    privateKey = null;
    passInput.value = "";
    unlockBtn.disabled = false;
    editModalScrim.classList.add("hidden");
    itemsSection.classList.add("hidden");
    setBanner(unlockStatus, message, "banner-warn");
    unlockSection.classList.remove("hidden");
  }

  function getTotalCountForActiveCollection() {
    if (activeCollection === "inbox") return tagsSummary.inbox.total;
    if (activeCollection === "vault") return tagsSummary.vault.total;
    return tagsSummary.inbox.total + tagsSummary.vault.total;
  }

  function renderKillSwitch() {
    if (agentsEnabled) {
      ksToggleBtn.className = "rc-ks-btn rc-ks-on";
      ksLabel.textContent = "Agents ON";
    } else {
      ksToggleBtn.className = "rc-ks-btn rc-ks-off";
      ksLabel.textContent = "Kill Switch ACTIVE";
    }
  }

  function renderCollectionSeg() {
    var btns = collectionSeg.querySelectorAll("button");
    for (var i = 0; i < btns.length; i++) {
      var val = btns[i].getAttribute("data-col") || "";
      if (val === activeCollection) btns[i].classList.add("active");
      else btns[i].classList.remove("active");
    }
  }

  function renderTagChips() {
    clearChildren(tagChips);
    var combined = new Map();
    if (activeCollection !== "vault") {
      Object.keys(tagsSummary.inbox.tags).forEach(function (t) {
        combined.set(t, (combined.get(t) || 0) + tagsSummary.inbox.tags[t]);
      });
    }
    if (activeCollection !== "inbox") {
      Object.keys(tagsSummary.vault.tags).forEach(function (t) {
        combined.set(t, (combined.get(t) || 0) + tagsSummary.vault.tags[t]);
      });
    }

    var allChip = document.createElement("button");
    allChip.type = "button";
    allChip.className = "rc-chip" + (activeTag === "" ? " active" : "");
    allChip.appendChild(document.createTextNode("All "));
    var allCnt = document.createElement("span");
    allCnt.className = "rc-mono";
    allCnt.textContent = String(getTotalCountForActiveCollection());
    allChip.appendChild(allCnt);
    allChip.addEventListener("click", function () {
      activeTag = "";
      onFacetChange();
    });
    tagChips.appendChild(allChip);

    var keys = [];
    combined.forEach(function (_v, k) { keys.push(k); });
    keys.sort();
    keys.forEach(function (tag) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "rc-chip" + (activeTag === tag ? " active" : "");
      btn.appendChild(document.createTextNode("#" + tag + " "));
      var cnt = document.createElement("span");
      cnt.className = "rc-mono";
      cnt.textContent = String(combined.get(tag));
      btn.appendChild(cnt);
      btn.addEventListener("click", function () {
        activeTag = activeTag === tag ? "" : tag;
        onFacetChange();
      });
      tagChips.appendChild(btn);
    });
  }

  function renderYearOptions() {
    var years = new Set();
    loadedItems.forEach(function (it) {
      var y = getUtcIsoDate(it).slice(0, 4);
      if (/^\d{4}$/.test(y)) years.add(y);
    });
    var sorted = [];
    years.forEach(function (y) { sorted.push(y); });
    sorted.sort(function (a, b) { return b.localeCompare(a); });

    clearChildren(yearSelect);
    var allOpt = document.createElement("option");
    allOpt.value = "";
    allOpt.textContent = "All yrs";
    yearSelect.appendChild(allOpt);
    sorted.forEach(function (y) {
      var opt = document.createElement("option");
      opt.value = y;
      opt.textContent = y;
      yearSelect.appendChild(opt);
    });
    if (activeYear && years.has(activeYear)) yearSelect.value = activeYear;
    else {
      activeYear = "";
      yearSelect.value = "";
    }
  }

  function getFilteredItems() {
    var q = (searchInput.value || "").trim().toLowerCase();
    var out = loadedItems.filter(function (item) {
      if (activeCollection && item.collection !== activeCollection) return false;
      if (activeTag && (item.tags || []).indexOf(activeTag) === -1) return false;
      if (activeYear && getUtcIsoDate(item).slice(0, 4) !== activeYear) return false;
      if (!q) return true;
      var s = item.summary || {};
      if ((s.subject || "").toLowerCase().indexOf(q) !== -1) return true;
      if ((s.forwarded_from || "").toLowerCase().indexOf(q) !== -1) return true;
      if ((s.from || "").toLowerCase().indexOf(q) !== -1) return true;
      var tags = item.tags || [];
      for (var ti = 0; ti < tags.length; ti++) {
        if (tags[ti].indexOf(q) !== -1 || ("#" + tags[ti]).indexOf(q) !== -1) return true;
      }
      var atts = s.attachments || [];
      for (var i = 0; i < atts.length; i++) {
        if ((atts[i].filename || "").toLowerCase().indexOf(q) !== -1) return true;
      }
      return false;
    });

    out.sort(function (a, b) {
      if (sortMode === "orig") {
        return getOriginalIsoForSort(b).localeCompare(getOriginalIsoForSort(a));
      }
      return b.created_at - a.created_at;
    });
    return out;
  }

  function renderLoadAllButton() {
    var total = tagsSummary.inbox.total + tagsSummary.vault.total;
    if (allLoaded) {
      loadAllBtn.textContent = "All loaded (" + loadedItems.length + ")";
      loadAllBtn.disabled = true;
    } else if (loadingAll) {
      loadAllBtn.textContent = "Loading…";
      loadAllBtn.disabled = true;
    } else {
      loadAllBtn.textContent = total > 0 ? "Load all (" + total + ")" : "Load all";
      loadAllBtn.disabled = false;
    }
  }

  function renderBottomBar() {
    renderKillSwitch();
    if (selectedIds.size > 0) {
      bulkCount.textContent = selectedIds.size + " selected";
      bulkDelBtn.textContent = confirmBulkDelete
        ? "Confirm delete (" + selectedIds.size + ")"
        : "Delete (" + selectedIds.size + ")";
      bulkBar.classList.remove("hidden");
      shortcutHints.classList.add("hidden");
    } else {
      confirmBulkDelete = false;
      bulkBar.classList.add("hidden");
      shortcutHints.classList.remove("hidden");
    }
  }

  function findItemById(id) {
    for (var i = 0; i < loadedItems.length; i++) {
      if (loadedItems[i].id === id) return loadedItems[i];
    }
    return null;
  }

  function renderInspector(item, previewState) {
    clearChildren(inspectorContent);
    if (!item) {
      inspectorContent.className = "rc-insp-empty";
      inspectorContent.textContent = "Select an item to inspect";
      return;
    }
    inspectorContent.className = "";

    var head = document.createElement("div");
    head.className = "rc-insp-head";

    var headMain = document.createElement("div");
    headMain.style.minWidth = "0";

    var meta = document.createElement("div");
    meta.className = "rc-insp-meta";

    var colBadge = document.createElement("span");
    colBadge.className = "rc-tag" + (item.collection === "vault" ? " rc-tag-warn" : "");
    colBadge.textContent = item.collection === "vault" ? "🔒 Vault (ZK)" : "Inbox";
    meta.appendChild(colBadge);

    var dateInfo = document.createElement("span");
    dateInfo.className = "rc-mono muted";
    dateInfo.textContent =
      "Orig " +
      getUtcIsoDate(item) +
      (hasParsedForwardedDate(item) ? "" : "*") +
      " · Ingested " +
      getIngestedIsoDate(item);
    meta.appendChild(dateInfo);

    var subj = document.createElement("div");
    subj.className = "rc-insp-subject";
    subj.textContent = (item.summary && item.summary.subject) || "(no subject)";

    var sender = document.createElement("div");
    sender.className = "rc-insp-sender";
    sender.textContent =
      (item.summary && (item.summary.forwarded_from || item.summary.from)) || "";

    headMain.appendChild(meta);
    headMain.appendChild(subj);
    headMain.appendChild(sender);

    var actions = document.createElement("div");
    actions.className = "rc-insp-actions";

    if (!item.decryptError) {
      var editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.textContent = "Edit";
      editBtn.addEventListener("click", function () {
        openEditModal(item);
      });
      actions.appendChild(editBtn);
    }

    var delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = confirmDeleteId === item.id ? "danger-solid" : "danger";
    delBtn.textContent = confirmDeleteId === item.id ? "Confirm delete" : "Delete";
    delBtn.addEventListener("click", function () {
      deleteSingleItem(item, delBtn);
    });
    actions.appendChild(delBtn);

    head.appendChild(headMain);
    head.appendChild(actions);
    inspectorContent.appendChild(head);

    if (item.tags && item.tags.length > 0) {
      var tagsRow = document.createElement("div");
      tagsRow.className = "rc-insp-tags";
      item.tags.forEach(function (t) {
        var chip = document.createElement("span");
        chip.className = "rc-tag";
        chip.textContent = "#" + t;
        tagsRow.appendChild(chip);
      });
      inspectorContent.appendChild(tagsRow);
    }

    if (previewState && previewState.textSource === "html_stripped") {
      var note = document.createElement("div");
      note.className = "muted";
      note.textContent = "Preview extracted from HTML (plain text only)";
      inspectorContent.appendChild(note);
    }

    var bodyPre = document.createElement("pre");
    bodyPre.className = "rc-insp-body";
    if (item.decryptError) {
      bodyPre.textContent = "Summary could not be decrypted. You can delete this item if it is corrupted.";
    } else if (!previewState || previewState.loading) {
      bodyPre.textContent = "Loading preview…";
    } else if (previewState.error) {
      bodyPre.textContent = "Preview error: " + previewState.error;
    } else {
      bodyPre.textContent = previewState.text || "(Empty message body)";
    }
    inspectorContent.appendChild(bodyPre);

    var atts =
      (previewState && previewState.attachments) ||
      (item.summary && item.summary.attachments) ||
      [];
    if (atts.length > 0) {
      var attSection = document.createElement("div");
      attSection.className = "rc-att-section";
      var attLabel = document.createElement("div");
      attLabel.className = "muted";
      attLabel.textContent = "Attachments (" + atts.length + ")";
      var attList = document.createElement("div");
      attList.className = "rc-att-list";
      atts.forEach(function (a) {
        var chip = document.createElement("span");
        chip.className = "rc-tag rc-mono";
        chip.textContent = a.filename + " · " + formatBytes(a.size);
        attList.appendChild(chip);
      });
      attSection.appendChild(attLabel);
      attSection.appendChild(attList);
      inspectorContent.appendChild(attSection);
    }
  }

  function scheduleInspectorLoad(item) {
    cancelPendingInspector();
    if (!item) {
      renderInspector(null, null);
      return;
    }
    if (item.decryptError) {
      renderInspector(item, { loading: false });
      return;
    }
    var cached = previewCache.get(item.id);
    if (cached) {
      renderInspector(item, cached);
      return;
    }
    renderInspector(item, { loading: true });
    inspectorTimer = setTimeout(function () {
      inspectorTimer = null;
      fetchInspectorBody(item);
    }, 150);
  }

  async function fetchInspectorBody(item) {
    if (!sessionToken || !privateKey) return;
    var controller = new AbortController();
    inspectorAbort = controller;

    var url =
      item.collection === "inbox"
        ? "/api/items/" + encodeURIComponent(item.id) + "/inbox-body"
        : "/api/items/" + encodeURIComponent(item.id) + "/body";

    try {
      var res = await fetch(url, {
        headers: { Authorization: "Bearer " + sessionToken },
        signal: controller.signal
      });
      if (res.status === 401) {
        promptReunlock("Session expired — unlock again to continue. Your state is preserved.");
        return;
      }
      var data = await res.json().catch(function () { return {}; });
      if (!res.ok) {
        if (activeId === item.id) {
          renderInspector(item, { error: data.error || "HTTP " + res.status });
        }
        return;
      }

      var preview;
      if (item.collection === "inbox") {
        preview = {
          text: data.text || "",
          textSource: data.text_source || "plain",
          attachments: Array.isArray(data.attachments) ? data.attachments : []
        };
      } else {
        var keyRaw = null;
        try {
          keyRaw = await cryptoApi.unwrapItemKey(privateKey, data.wrappedKey);
          var content = await cryptoApi.decryptVaultBody(keyRaw, item.id, data.body);
          var rawText = content.text || "";
          var rawHtml = content.html || "";
          var textOut = rawText;
          var textSrc = "plain";
          if (rawText.trim().length < 200 && rawHtml.trim().length > 0) {
            textOut = cryptoApi.stripHtmlToText(rawHtml, 65536);
            textSrc = "html_stripped";
          }
          preview = {
            text: textOut,
            textSource: textSrc,
            attachments: Array.isArray(content.attachments) ? content.attachments : []
          };
        } finally {
          if (keyRaw) keyRaw.fill(0);
        }
      }

      previewCache.set(item.id, preview);
      if (activeId === item.id) {
        renderInspector(item, preview);
      }
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (activeId === item.id) {
        renderInspector(item, { error: (err && err.message) || "Failed to load body" });
      }
    } finally {
      if (inspectorAbort === controller) inspectorAbort = null;
    }
  }

  function renderAll() {
    renderCollectionSeg();
    renderTagChips();
    renderYearOptions();
    renderLoadAllButton();
    renderBottomBar();
    sortToggleBtn.textContent = sortMode === "orig" ? "Orig ↓" : "Ing ↓";

    if (mobileInspectorOpen) itemsSection.classList.add("mobile-inspector-open");
    else itemsSection.classList.remove("mobile-inspector-open");

    var visible = getFilteredItems();
    if (visible.length > 0 && !visible.some(function (it) { return it.id === activeId; })) {
      activeId = visible[0].id;
    } else if (visible.length === 0) {
      activeId = null;
    }

    clearChildren(itemsContainer);
    if (visible.length === 0) {
      var empty = document.createElement("p");
      empty.className = "muted";
      empty.style.padding = "14px";
      empty.textContent = loadedItems.length === 0
        ? "No items found."
        : "No loaded items match your filters.";
      itemsContainer.appendChild(empty);
    }

    visible.forEach(function (item) {
      var row = document.createElement("div");
      row.className =
        "rc-row" +
        (item.collection === "vault" ? " vault" : "") +
        (item.id === activeId ? " active" : "") +
        (item.decryptError ? " decrypt-error" : "");

      var cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = selectedIds.has(item.id);
      cb.setAttribute("aria-label", "Select item");
      cb.addEventListener("click", function (ev) { ev.stopPropagation(); });
      cb.addEventListener("change", function () {
        confirmBulkDelete = false;
        if (cb.checked) selectedIds.add(item.id);
        else selectedIds.delete(item.id);
        renderBottomBar();
      });

      var dateSpan = document.createElement("span");
      dateSpan.className = "rc-row-date rc-mono";
      dateSpan.textContent = getUtcIsoDate(item);
      if (!hasParsedForwardedDate(item)) {
        var star = document.createElement("span");
        star.className = "rc-date-fallback";
        star.title = "Original date not parsed; showing ingestion date";
        star.textContent = "*";
        dateSpan.appendChild(star);
      }

      var subjSpan = document.createElement("span");
      subjSpan.className = "rc-row-subject";
      if (item.collection === "vault") {
        var lockGlyph = document.createElement("span");
        lockGlyph.className = "rc-vault-glyph";
        lockGlyph.setAttribute("aria-label", "Vault");
        lockGlyph.title = "Vault (zero-knowledge)";
        lockGlyph.textContent = "🔒";
        subjSpan.appendChild(lockGlyph);
      }
      subjSpan.appendChild(document.createTextNode((item.summary && item.summary.subject) || "(no subject)"));

      var tagsWrap = document.createElement("span");
      tagsWrap.className = "rc-row-tags";
      var tags = item.tags || [];
      tags.slice(0, 2).forEach(function (t) {
        var badge = document.createElement("span");
        badge.className = "rc-tag";
        badge.textContent = t;
        tagsWrap.appendChild(badge);
      });
      if (tags.length > 2) {
        var more = document.createElement("span");
        more.className = "rc-mono muted";
        more.textContent = "+" + (tags.length - 2);
        tagsWrap.appendChild(more);
      }

      row.appendChild(cb);
      row.appendChild(dateSpan);
      row.appendChild(subjSpan);
      row.appendChild(tagsWrap);

      row.addEventListener("click", function () {
        confirmDeleteId = null;
        activeId = item.id;
        mobileInspectorOpen = true;
        renderAll();
      });

      itemsContainer.appendChild(row);
    });

    if (nextBefore && !allLoaded) loadOlderBtn.classList.remove("hidden");
    else loadOlderBtn.classList.add("hidden");

    scheduleInspectorLoad(activeId ? findItemById(activeId) : null);
  }

  async function ingestRawEntries(entries, append) {
    if (!append) loadedItems = [];
    var existing = new Set(loadedItems.map(function (it) { return it.id; }));
    var vaultBatch = [];
    for (var i = 0; i < entries.length; i++) {
      var raw = entries[i];
      if (existing.has(raw.id)) continue;
      if (raw.collection === "inbox") {
        loadedItems.push({
          id: raw.id,
          collection: "inbox",
          tags: raw.tags || [],
          created_at: raw.created_at,
          summary: raw.metadata
        });
      } else {
        vaultBatch.push(raw);
      }
    }

    var totalV = vaultBatch.length;
    for (var v = 0; v < totalV; v += 12) {
      if (cancelLoadAll) break;
      var chunk = vaultBatch.slice(v, v + 12);
      for (var c = 0; c < chunk.length; c++) {
        var vr = chunk[c];
        var keyRaw = null;
        try {
          keyRaw = await cryptoApi.unwrapItemKey(privateKey, vr.wrappedKey);
          var summary = await cryptoApi.decryptVaultSummary(keyRaw, vr.id, vr.summary);
          loadedItems.push({
            id: vr.id,
            collection: "vault",
            tags: vr.tags || [],
            created_at: vr.created_at,
            wrappedKey: vr.wrappedKey,
            summaryPayload: vr.summary,
            summary: summary
          });
        } catch (err) {
          loadedItems.push({
            id: vr.id,
            collection: "vault",
            tags: vr.tags || [],
            created_at: vr.created_at,
            wrappedKey: vr.wrappedKey,
            summaryPayload: vr.summary,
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
      if (loadingAll && totalV > 0) {
        var doneV = Math.min(v + 12, totalV);
        loadProgressLabel.textContent = "Decrypting vault summaries: " + doneV + " / " + totalV;
        loadProgressFill.style.width = Math.round((doneV / totalV) * 100) + "%";
        await new Promise(function (resolve) { setTimeout(resolve, 0); });
      }
    }
  }

  async function fetchItemsPage(opts) {
    if (!sessionToken || !privateKey) return false;
    var qs = [];
    if (opts.collection) qs.push("collection=" + encodeURIComponent(opts.collection));
    if (opts.tag) qs.push("tag=" + encodeURIComponent(opts.tag));
    if (opts.before) qs.push("before=" + encodeURIComponent(opts.before));
    qs.push("limit=" + (opts.limit || 200));

    var res = await fetch("/api/items?" + qs.join("&"), {
      headers: { Authorization: "Bearer " + sessionToken }
    });
    if (res.status === 401) {
      promptReunlock("Session expired — unlock again to continue.");
      return false;
    }
    var data = await res.json().catch(function () { return {}; });
    if (!res.ok) {
      setBanner(opsStatus, data.error || "Failed to load items (HTTP " + res.status + ")", "banner-err");
      itemsSection.classList.remove("hidden");
      return false;
    }
    agentsEnabled = Boolean(data.agentsEnabled);
    if (typeof data.maxRawEmailBytes === "number" && data.maxRawEmailBytes > 0) {
      maxImportRawBytes = data.maxRawEmailBytes;
    }
    normalizeTagsSummary(data.tagsSummary);
    await ingestRawEntries(data.items || [], Boolean(opts.append));
    nextBefore = data.next_before || null;
    if (!opts.collection && !opts.tag && !nextBefore) {
      allLoaded = true;
    }
    return true;
  }

  function onFacetChange() {
    if (allLoaded) {
      renderAll();
      return;
    }
    nextBefore = null;
    confirmDeleteId = null;
    fetchItemsPage({
      collection: activeCollection,
      tag: activeTag,
      limit: 200,
      append: false
    }).then(function (ok) {
      if (ok) renderAll();
    });
  }

  async function loadAllItems() {
    if (loadingAll || allLoaded || !sessionToken || !privateKey) return;
    loadingAll = true;
    cancelLoadAll = false;
    activeCollection = "";
    activeTag = "";
    loadedItems = [];
    nextBefore = null;
    loadProgress.classList.remove("hidden");
    loadProgressLabel.textContent = "Fetching all item headers…";
    loadProgressFill.style.width = "10%";
    renderLoadAllButton();

    try {
      var cursor = null;
      while (!cancelLoadAll) {
        var qs = ["limit=200"];
        if (cursor) qs.push("before=" + encodeURIComponent(cursor));
        var res = await fetch("/api/items?" + qs.join("&"), {
          headers: { Authorization: "Bearer " + sessionToken }
        });
        if (res.status === 401) {
          promptReunlock("Session expired — unlock again to finish loading.");
          return;
        }
        var data = await res.json().catch(function () { return {}; });
        if (!res.ok) {
          setBanner(opsStatus, data.error || "Load all failed.", "banner-err");
          return;
        }
        agentsEnabled = Boolean(data.agentsEnabled);
        if (typeof data.maxRawEmailBytes === "number" && data.maxRawEmailBytes > 0) {
          maxImportRawBytes = data.maxRawEmailBytes;
        }
        normalizeTagsSummary(data.tagsSummary);
        await ingestRawEntries(data.items || [], true);
        cursor = data.next_before || null;
        nextBefore = cursor;
        if (!cursor) {
          allLoaded = true;
          break;
        }
      }
    } finally {
      loadingAll = false;
      loadProgress.classList.add("hidden");
      loadProgressFill.style.width = "0%";
      renderAll();
    }
  }

  async function deleteSingleItem(item, btn) {
    if (confirmDeleteId !== item.id) {
      confirmDeleteId = item.id;
      renderInspector(item, previewCache.get(item.id) || { loading: false });
      return;
    }
    if (!sessionToken) {
      promptReunlock("Session expired — unlock again to delete items.");
      return;
    }
    btn.disabled = true;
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
        setBanner(opsStatus, data.error || "Delete failed.", "banner-err");
        btn.disabled = false;
        return;
      }
      confirmDeleteId = null;
      previewCache.delete(item.id);
      selectedIds.delete(item.id);
      loadedItems = loadedItems.filter(function (it) { return it.id !== item.id; });
      if (data.tagsSummary) normalizeTagsSummary(data.tagsSummary);
      if (activeId === item.id) {
        activeId = null;
        mobileInspectorOpen = false;
      }
      setBanner(opsStatus, "Deleted item and attachment blobs.", "banner-ok");
      renderAll();
    } catch (err) {
      setBanner(opsStatus, "Network error: " + ((err && err.message) || "unknown"), "banner-err");
      btn.disabled = false;
    }
  }

  async function runBulkTags(mode) {
    if (!sessionToken || selectedIds.size === 0) return;
    var rawTag = (bulkTagInput.value || "").trim().toLowerCase();
    if (!rawTag) {
      setBanner(opsStatus, "Enter a tag name first.", "banner-warn");
      return;
    }
    var ids = [];
    selectedIds.forEach(function (id) { ids.push(id); });

    try {
      var body = { ids: ids };
      if (mode === "add") body.add = [rawTag];
      else body.remove = [rawTag];

      var res = await fetch("/api/items/bulk-tags", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer " + sessionToken
        },
        body: JSON.stringify(body)
      });
      if (res.status === 401) {
        promptReunlock("Session expired — unlock again to continue.");
        return;
      }
      var data = await res.json().catch(function () { return {}; });
      if (!res.ok) {
        setBanner(opsStatus, data.error || "Bulk tag update failed.", "banner-err");
        return;
      }
      if (data.tagsSummary) normalizeTagsSummary(data.tagsSummary);
      var updatedSet = new Set(data.updatedIds || []);
      loadedItems.forEach(function (it) {
        if (!updatedSet.has(it.id)) return;
        var next = (it.tags || []).filter(function (t) { return mode === "add" || t !== rawTag; });
        if (mode === "add" && next.indexOf(rawTag) === -1) next.push(rawTag);
        it.tags = next;
      });
      var skipped = (data.skippedMaxTagsIds || []).length;
      setBanner(
        opsStatus,
        "Updated " + updatedSet.size + " item(s)" + (skipped > 0 ? " (" + skipped + " skipped: max 5 tags)" : "") + ".",
        "banner-ok"
      );
      bulkTagInput.value = "";
      renderAll();
    } catch (err) {
      setBanner(opsStatus, "Network error: " + ((err && err.message) || "unknown"), "banner-err");
    }
  }

  async function runBulkDelete() {
    if (!sessionToken || selectedIds.size === 0) return;
    if (!confirmBulkDelete) {
      confirmBulkDelete = true;
      renderBottomBar();
      return;
    }
    var queue = [];
    selectedIds.forEach(function (id) { queue.push(id); });
    var totalDeleted = 0;
    var totalFailed = 0;
    bulkDelBtn.disabled = true;

    try {
      while (queue.length > 0) {
        var chunk = queue.splice(0, 25);
        var res = await fetch("/api/items/bulk-delete", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: "Bearer " + sessionToken
          },
          body: JSON.stringify({ ids: chunk })
        });
        if (res.status === 401) {
          promptReunlock("Session expired — unlock again to continue.");
          return;
        }
        var data = await res.json().catch(function () { return {}; });
        if (!res.ok) {
          setBanner(opsStatus, data.error || "Bulk delete failed.", "banner-err");
          return;
        }
        if (data.tagsSummary) normalizeTagsSummary(data.tagsSummary);
        var delSet = new Set(data.deletedIds || []);
        delSet.forEach(function (id) {
          selectedIds.delete(id);
          previewCache.delete(id);
        });
        loadedItems = loadedItems.filter(function (it) { return !delSet.has(it.id); });
        totalDeleted += delSet.size;
        totalFailed += (data.failedIds || []).length;
        if (Array.isArray(data.deferredIds) && data.deferredIds.length > 0) {
          queue = data.deferredIds.concat(queue);
        }
      }
      confirmBulkDelete = false;
      setBanner(
        opsStatus,
        "Deleted " + totalDeleted + " item(s)" + (totalFailed > 0 ? " (" + totalFailed + " failed — kept intact)" : "") + ".",
        totalFailed > 0 ? "banner-warn" : "banner-ok"
      );
      renderAll();
    } catch (err) {
      setBanner(opsStatus, "Network error: " + ((err && err.message) || "unknown"), "banner-err");
    } finally {
      bulkDelBtn.disabled = false;
    }
  }

  function openEditModal(item) {
    if (!item || item.decryptError) return;
    editingItemId = item.id;
    editDateDirty = false;
    hideBanner(editStatus);
    editModalSubtitle.textContent = (item.collection === "vault" ? "🔒 " : "") + ((item.summary && item.summary.subject) || "(no subject)");
    editTagsInput.value = (item.tags || []).join(", ");
    editDateInput.value = (item.summary && item.summary.forwarded_date)
      ? String(item.summary.forwarded_date).slice(0, 10)
      : "";
    editDateNote.textContent = item.collection === "vault"
      ? "Vault: date override re-seals summary client-side (fresh IV)."
      : "Ingested (UTC): " + getIngestedIsoDate(item);
    editModalScrim.classList.remove("hidden");
    editTagsInput.focus();
  }

  function closeEditModal() {
    editingItemId = null;
    editModalScrim.classList.add("hidden");
  }

  function renderImportColSeg() {
    var btns = importColSeg.querySelectorAll("button");
    for (var i = 0; i < btns.length; i++) {
      var val = btns[i].getAttribute("data-col") || "";
      if (val === importCollection) btns[i].classList.add("active");
      else btns[i].classList.remove("active");
    }
  }

  function renderImportQueueSummary() {
    if (importQueue.length === 0 && importIgnoredCount === 0) {
      importQueueSummary.textContent = "No files selected.";
    } else if (importIgnoredCount > 0) {
      importQueueSummary.textContent =
        importQueue.length + " .eml file(s) ready · " + importIgnoredCount + " non-.eml ignored";
    } else {
      importQueueSummary.textContent = importQueue.length + " .eml file(s) ready";
    }
    importStartBtn.disabled =
      importQueue.length === 0 || importRunning || importPausedForAuth || importIndex >= importQueue.length;
    importCloseBtn.textContent = importRunning || importPausedForAuth ? "Cancel" : "Close";
  }

  function syncImportControls() {
    var locked = importRunning || importPausedForAuth;
    importTagsInput.disabled = locked;
    importFilesBtn.disabled = locked;
    importFolderBtn.disabled = locked;
    var colBtns = importColSeg.querySelectorAll("button");
    for (var i = 0; i < colBtns.length; i++) {
      colBtns[i].disabled = locked;
    }
    importCloseBtn.disabled = importReauthBusy;
    renderImportQueueSummary();
  }

  function updateImportProgress() {
    var total = importQueue.length;
    var done = Math.min(importIndex, total);
    importProgressLabel.textContent =
      done +
      " / " +
      total +
      " · " +
      importImportedCount +
      " imported · " +
      importDuplicateCount +
      " duplicate · " +
      importFailedCount +
      " failed";
    importProgressFill.style.width = total > 0 ? Math.round((done / total) * 100) + "%" : "0%";
  }

  function appendImportFailure(filename, reason) {
    importFailuresEl.classList.remove("hidden");
    var row = document.createElement("div");
    row.className = "rc-import-failure-row rc-mono";
    row.textContent = filename + " — " + reason;
    importFailuresEl.appendChild(row);
  }

  function isEmlFile(file) {
    var name = (file && file.name ? file.name : "").toLowerCase();
    var mime = (file && file.type ? file.type : "").toLowerCase().split(";")[0].trim();
    return name.endsWith(".eml") || mime === "message/rfc822";
  }

  function addFilesToImportQueue(files) {
    if (importRunning || importPausedForAuth) return;
    hideBanner(importStatus);
    importQueue = [];
    importIgnoredCount = 0;
    importIndex = 0;
    importImportedCount = 0;
    importDuplicateCount = 0;
    importFailedCount = 0;
    clearChildren(importFailuresEl);
    importFailuresEl.classList.add("hidden");
    importProgressWrap.classList.add("hidden");
    importReauthPanel.classList.add("hidden");

    for (var i = 0; i < files.length; i++) {
      var f = files[i];
      if (!f) continue;
      if (isEmlFile(f)) importQueue.push(f);
      else importIgnoredCount++;
    }
    importQueue.sort(function (a, b) {
      return (a.name || "").localeCompare(b.name || "");
    });
    renderImportQueueSummary();
  }

  function readAllDirectoryEntries(dirReader) {
    return new Promise(function (resolve, reject) {
      var all = [];
      function step() {
        dirReader.readEntries(function (batch) {
          if (!batch || batch.length === 0) {
            resolve(all);
            return;
          }
          for (var i = 0; i < batch.length; i++) {
            all.push(batch[i]);
          }
          step();
        }, reject);
      }
      step();
    });
  }

  async function collectEntryFiles(entry, out) {
    if (!entry) return;
    if (entry.isFile) {
      var file = await new Promise(function (resolve, reject) {
        entry.file(resolve, reject);
      });
      if (file) out.push(file);
    } else if (entry.isDirectory) {
      var entries = await readAllDirectoryEntries(entry.createReader());
      for (var i = 0; i < entries.length; i++) {
        await collectEntryFiles(entries[i], out);
      }
    }
  }

  function parseImportTags() {
    var raw = (importTagsInput.value || "").split(",");
    var seen = new Set();
    var out = [];
    for (var i = 0; i < raw.length; i++) {
      var t = raw[i].trim().toLowerCase();
      if (!t) continue;
      if (!TAG_RE.test(t)) {
        return { ok: false, message: "Tags must match ^[a-z0-9-]{1,32}$." };
      }
      if (!seen.has(t)) {
        seen.add(t);
        out.push(t);
      }
    }
    if (out.length > 5) {
      return { ok: false, message: "At most 5 tags are allowed." };
    }
    return { ok: true, tags: out };
  }

  async function refreshItems() {
    if (refreshing || loadingAll || !sessionToken || !privateKey) return;
    refreshing = true;
    refreshBtn.disabled = true;
    refreshBtn.textContent = "Refreshing…";
    try {
      importRefreshNeeded = false;
      allLoaded = false;
      loadedItems = [];
      nextBefore = null;
      previewCache.clear();
      selectedIds.clear();
      confirmBulkDelete = false;
      confirmDeleteId = null;
      var ok = await fetchItemsPage({
        collection: activeCollection,
        tag: activeTag,
        limit: 200,
        append: false
      });
      if (ok) renderAll();
    } finally {
      refreshing = false;
      refreshBtn.disabled = false;
      refreshBtn.textContent = "Refresh";
    }
  }

  function openImportModal() {
    if (importRunning || importPausedForAuth) {
      importModalScrim.classList.remove("hidden");
      return;
    }
    hideBanner(importStatus);
    importCollection = activeCollection === "vault" ? "vault" : "inbox";
    importQueue = [];
    importIgnoredCount = 0;
    importIndex = 0;
    importImportedCount = 0;
    importDuplicateCount = 0;
    importFailedCount = 0;
    importRefreshNeeded = false;
    importCancelled = false;
    importPausedForAuth = false;
    importReauthBusy = false;
    importReauthPass.value = "";
    importFilesInput.value = "";
    importFolderInput.value = "";
    clearChildren(importFailuresEl);
    importFailuresEl.classList.add("hidden");
    importProgressWrap.classList.add("hidden");
    importReauthPanel.classList.add("hidden");
    renderImportColSeg();
    syncImportControls();
    importModalScrim.classList.remove("hidden");
  }

  async function closeImportModal() {
    if (importRunning) {
      importCancelled = true;
      if (importAbort) importAbort.abort();
      return;
    }
    if (importPausedForAuth) {
      if (importReauthBusy) return;
      importPausedForAuth = false;
      importCancelled = true;
      importReauthPass.value = "";
      importReauthPanel.classList.add("hidden");
      importModalScrim.classList.add("hidden");
      syncImportControls();
      promptReunlock("Session expired — unlock again to continue.");
      return;
    }
    importModalScrim.classList.add("hidden");
    if (importRefreshNeeded) {
      await refreshItems();
    }
  }

  async function runImportLoop() {
    if (importRunning || importQueue.length === 0) return;
    var tagCheck = parseImportTags();
    if (!tagCheck.ok) {
      setBanner(importStatus, tagCheck.message, "banner-err");
      return;
    }
    if (!sessionToken) {
      importPausedForAuth = true;
      importReauthPanel.classList.remove("hidden");
      importReauthPass.focus();
      syncImportControls();
      return;
    }

    hideBanner(importStatus);
    importRunning = true;
    importCancelled = false;
    importPausedForAuth = false;
    importReauthPanel.classList.add("hidden");
    importProgressWrap.classList.remove("hidden");
    updateImportProgress();
    syncImportControls();

    var qs = "collection=" + encodeURIComponent(importCollection);
    if (tagCheck.tags.length > 0) {
      qs += "&tags=" + encodeURIComponent(tagCheck.tags.join(","));
    }

    try {
      while (importIndex < importQueue.length && !importCancelled) {
        var file = importQueue[importIndex];
        var fname = file.name || "email.eml";
        if (file.size === 0) {
          importFailedCount++;
          appendImportFailure(fname, "Empty file");
          importIndex++;
          updateImportProgress();
          continue;
        }
        if (file.size > maxImportRawBytes) {
          importFailedCount++;
          appendImportFailure(fname, "Exceeds " + formatBytes(maxImportRawBytes) + " limit");
          importIndex++;
          updateImportProgress();
          continue;
        }

        var controller = new AbortController();
        importAbort = controller;
        var res;
        try {
          res = await fetch("/api/import/eml?" + qs, {
            method: "POST",
            headers: {
              "Content-Type": "message/rfc822",
              Authorization: "Bearer " + sessionToken
            },
            body: file,
            signal: controller.signal
          });
        } catch (err) {
          if (err && err.name === "AbortError") {
            break;
          }
          importFailedCount++;
          appendImportFailure(fname, (err && err.message) || "Network error");
          importIndex++;
          updateImportProgress();
          continue;
        } finally {
          if (importAbort === controller) importAbort = null;
        }

        if (res.status === 401) {
          sessionToken = null;
          privateKey = null;
          importPausedForAuth = true;
          importReauthPass.value = "";
          importReauthPanel.classList.remove("hidden");
          importReauthPass.focus();
          break;
        }

        var data = await res.json().catch(function () { return {}; });
        if (res.status === 201 && data.status === "imported") {
          importImportedCount++;
          importRefreshNeeded = true;
        } else if (res.status === 200 && data.status === "duplicate") {
          importDuplicateCount++;
        } else {
          importFailedCount++;
          appendImportFailure(fname, data.error || "HTTP " + res.status);
        }
        importIndex++;
        updateImportProgress();
      }
    } finally {
      importRunning = false;
      importAbort = null;
      syncImportControls();
    }

    if (importPausedForAuth) return;
    if (importCancelled) {
      setBanner(importStatus, "Import cancelled.", "banner-warn");
      if (importRefreshNeeded) await refreshItems();
      return;
    }

    setBanner(
      importStatus,
      "Done: " + importImportedCount + " imported, " + importDuplicateCount + " duplicate, " + importFailedCount + " failed.",
      importFailedCount > 0 ? "banner-warn" : "banner-ok"
    );
    if (importRefreshNeeded) {
      await refreshItems();
    }
  }

  editDateInput.addEventListener("input", function () {
    editDateDirty = true;
  });

  editForm.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var item = findItemById(editingItemId);
    if (!item || !sessionToken) return;

    var tags = (editTagsInput.value || "")
      .split(",")
      .map(function (t) { return t.trim().toLowerCase(); })
      .filter(Boolean);
    var deduped = [];
    var seen = new Set();
    tags.forEach(function (t) {
      if (!seen.has(t)) { seen.add(t); deduped.push(t); }
    });
    if (deduped.length > 5) {
      setBanner(editStatus, "At most 5 tags are allowed.", "banner-err");
      return;
    }

    var body = { tags: deduped };
    editSaveBtn.disabled = true;

    try {
      if (item.collection === "inbox") {
        if (editDateDirty) {
          body.forwarded_date = editDateInput.value ? editDateInput.value + "T00:00:00.000Z" : null;
        }
      } else if (editDateDirty) {
        if (!privateKey) {
          promptReunlock("Session expired — unlock again to edit vault dates.");
          return;
        }
        var nextDateVal = editDateInput.value ? editDateInput.value + "T00:00:00.000Z" : null;
        var resealed = await cryptoApi.resealVaultSummary(
          privateKey,
          item.wrappedKey,
          item.id,
          item.summaryPayload,
          function (cur) {
            return Object.assign({}, cur, { forwarded_date: nextDateVal });
          }
        );
        body.summary = { iv: resealed.iv, ct: resealed.ct };
      }

      var res = await fetch("/api/items/" + encodeURIComponent(item.id), {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer " + sessionToken
        },
        body: JSON.stringify(body)
      });
      if (res.status === 401) {
        promptReunlock("Session expired — unlock again to save.");
        return;
      }
      var data = await res.json().catch(function () { return {}; });
      if (!res.ok) {
        setBanner(editStatus, data.error || "Save failed.", "banner-err");
        return;
      }

      item.tags = data.tags || deduped;
      if (item.collection === "inbox" && data.metadata) {
        item.summary = data.metadata;
      } else if (item.collection === "vault" && data.summary) {
        item.summaryPayload = data.summary;
        if (editDateDirty) {
          item.summary.forwarded_date = editDateInput.value ? editDateInput.value + "T00:00:00.000Z" : null;
        }
      }
      if (data.tagsSummary) normalizeTagsSummary(data.tagsSummary);
      closeEditModal();
      setBanner(opsStatus, "Saved changes.", "banner-ok");
      renderAll();
    } catch (err) {
      setBanner(editStatus, "Save error: " + ((err && err.message) || "unknown"), "banner-err");
    } finally {
      editSaveBtn.disabled = false;
    }
  });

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
          : "Kill Switch active: MCP, download URLs, and waiting requests are blocked/wiped.",
        agentsEnabled ? "banner-ok" : "banner-warn"
      );
      renderKillSwitch();
    } catch (err) {
      setBanner(opsStatus, "Network error: " + ((err && err.message) || "unknown"), "banner-err");
    } finally {
      ksToggleBtn.disabled = false;
    }
  });

  async function unlockWithPassphrase(passphrase) {
    var authKeyBytes = null;
    try {
      var kdfRes = await fetch("/api/auth/kdf");
      if (!kdfRes.ok) {
        var kdfErr = await kdfRes.json().catch(function () { return {}; });
        return { ok: false, error: kdfErr.error || "Vault is not configured." };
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
        return { ok: false, error: verifyData.error || "Unlock failed." };
      }

      sessionToken = verifyData.sessionToken;
      privateKey = await cryptoApi.unwrapVaultPrivateKey(
        derived.wrapKey,
        verifyData.wrapped_private_key_json
      );
      return { ok: true };
    } catch (err) {
      return { ok: false, error: "Unlock error: " + ((err && err.message) || "unknown") };
    } finally {
      if (authKeyBytes) authKeyBytes.fill(0);
    }
  }

  unlockForm.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var passphrase = passInput.value || "";
    if (!passphrase) {
      setBanner(unlockStatus, "Enter your vault passphrase.", "banner-err");
      return;
    }
    unlockBtn.disabled = true;
    setBanner(unlockStatus, "Unlocking vault (600,000 PBKDF2 iterations)…", "banner-warn");

    var result = await unlockWithPassphrase(passphrase);
    if (!result.ok) {
      setBanner(unlockStatus, result.error, "banner-err");
      unlockBtn.disabled = false;
      return;
    }

    passInput.value = "";
    hideBanner(unlockStatus);
    hideBanner(opsStatus);

    if (loadedItems.length > 0 && !importRefreshNeeded) {
      unlockSection.classList.add("hidden");
      itemsSection.classList.remove("hidden");
      renderAll();
    } else {
      importRefreshNeeded = false;
      allLoaded = false;
      loadedItems = [];
      nextBefore = null;
      previewCache.clear();
      selectedIds.clear();
      confirmBulkDelete = false;
      var ok = await fetchItemsPage({
        collection: activeCollection,
        tag: activeTag,
        limit: 200,
        append: false
      });
      if (ok) {
        unlockSection.classList.add("hidden");
        itemsSection.classList.remove("hidden");
        renderAll();
      }
    }
  });

  // Event wiring
  collectionSeg.addEventListener("click", function (ev) {
    var btn = ev.target && ev.target.closest("button");
    if (!btn) return;
    activeCollection = btn.getAttribute("data-col") || "";
    onFacetChange();
  });
  yearSelect.addEventListener("change", function () {
    activeYear = yearSelect.value || "";
    renderAll();
  });
  sortToggleBtn.addEventListener("click", function () {
    sortMode = sortMode === "orig" ? "ing" : "orig";
    renderAll();
  });
  searchInput.addEventListener("input", renderAll);
  loadOlderBtn.addEventListener("click", function () {
    fetchItemsPage({
      collection: activeCollection,
      tag: activeTag,
      before: nextBefore,
      limit: 200,
      append: true
    }).then(function (ok) { if (ok) renderAll(); });
  });
  loadAllBtn.addEventListener("click", loadAllItems);
  refreshBtn.addEventListener("click", refreshItems);
  importBtn.addEventListener("click", openImportModal);
  loadCancelBtn.addEventListener("click", function () { cancelLoadAll = true; });
  importColSeg.addEventListener("click", function (ev) {
    if (importRunning || importPausedForAuth) return;
    var btn = ev.target && ev.target.closest("button");
    if (!btn) return;
    importCollection = btn.getAttribute("data-col") === "vault" ? "vault" : "inbox";
    renderImportColSeg();
  });
  importFilesBtn.addEventListener("click", function () { importFilesInput.click(); });
  importFolderBtn.addEventListener("click", function () { importFolderInput.click(); });
  importFilesInput.addEventListener("change", function () {
    var picked = Array.prototype.slice.call(importFilesInput.files || []);
    addFilesToImportQueue(picked);
    importFilesInput.value = "";
  });
  importFolderInput.addEventListener("change", function () {
    var picked = Array.prototype.slice.call(importFolderInput.files || []);
    addFilesToImportQueue(picked);
    importFolderInput.value = "";
  });
  importDropzone.addEventListener("dragover", function (ev) {
    ev.preventDefault();
    if (!importRunning && !importPausedForAuth) importDropzone.classList.add("drag-over");
  });
  importDropzone.addEventListener("dragleave", function (ev) {
    if (!ev.relatedTarget || !importDropzone.contains(ev.relatedTarget)) {
      importDropzone.classList.remove("drag-over");
    }
  });
  importDropzone.addEventListener("drop", function (ev) {
    ev.preventDefault();
    importDropzone.classList.remove("drag-over");
    if (importRunning || importPausedForAuth) return;
    var dt = ev.dataTransfer;
    if (!dt) return;
    var entries = [];
    if (dt.items && dt.items.length > 0) {
      for (var i = 0; i < dt.items.length; i++) {
        var it = dt.items[i];
        if (it && typeof it.webkitGetAsEntry === "function") {
          var ent = it.webkitGetAsEntry();
          if (ent) entries.push(ent);
        }
      }
    }
    if (entries.length > 0) {
      var collected = [];
      Promise.all(entries.map(function (ent) { return collectEntryFiles(ent, collected); }))
        .then(function () { addFilesToImportQueue(collected); })
        .catch(function (err) {
          setBanner(importStatus, "Failed to read dropped folder: " + ((err && err.message) || "unknown"), "banner-err");
        });
    } else {
      addFilesToImportQueue(Array.prototype.slice.call(dt.files || []));
    }
  });
  importStartBtn.addEventListener("click", runImportLoop);
  importCloseBtn.addEventListener("click", closeImportModal);
  importModalScrim.addEventListener("click", function (ev) {
    if (ev.target === importModalScrim && !importRunning && !importPausedForAuth) {
      closeImportModal();
    }
  });
  importReauthForm.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var passphrase = importReauthPass.value || "";
    if (!passphrase || importReauthBusy) return;
    importReauthBusy = true;
    importReauthBtn.disabled = true;
    syncImportControls();
    setBanner(importStatus, "Unlocking vault (600,000 PBKDF2 iterations)…", "banner-warn");
    try {
      var res = await unlockWithPassphrase(passphrase);
      importReauthPass.value = "";
      if (!res.ok) {
        setBanner(importStatus, res.error || "Unlock failed.", "banner-err");
        return;
      }
      importReauthPanel.classList.add("hidden");
      importPausedForAuth = false;
      hideBanner(importStatus);
      if (!importCancelled && sessionToken && privateKey) {
        await runImportLoop();
      }
    } finally {
      importReauthBusy = false;
      importReauthBtn.disabled = false;
      syncImportControls();
    }
  });
  lockBtn.addEventListener("click", lockAndWipe);
  mobileBackBtn.addEventListener("click", function () {
    mobileInspectorOpen = false;
    itemsSection.classList.remove("mobile-inspector-open");
  });
  bulkAddBtn.addEventListener("click", function () { runBulkTags("add"); });
  bulkRemBtn.addEventListener("click", function () { runBulkTags("remove"); });
  bulkDelBtn.addEventListener("click", runBulkDelete);
  bulkClearBtn.addEventListener("click", function () {
    selectedIds.clear();
    confirmBulkDelete = false;
    renderAll();
  });
  editCancelBtn.addEventListener("click", closeEditModal);
  editModalScrim.addEventListener("click", function (ev) {
    if (ev.target === editModalScrim) closeEditModal();
  });

  window.addEventListener("pagehide", lockAndWipe);

  // Keyboard shortcuts (j/k, x, e, /, l, Esc)
  window.addEventListener("keydown", function (ev) {
    if (itemsSection.classList.contains("hidden")) return;
    var tag = (ev.target && ev.target.tagName) || "";
    var inInput = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";

    if (ev.key === "Escape") {
      if (!editModalScrim.classList.contains("hidden")) {
        closeEditModal();
      } else if (!importModalScrim.classList.contains("hidden")) {
        if (!importRunning && !importPausedForAuth) closeImportModal();
      } else if (inInput) {
        ev.target.blur();
      } else if (mobileInspectorOpen) {
        mobileInspectorOpen = false;
        itemsSection.classList.remove("mobile-inspector-open");
      }
      return;
    }
    if (inInput || !editModalScrim.classList.contains("hidden") || !importModalScrim.classList.contains("hidden")) return;
    if (ev.ctrlKey || ev.metaKey || ev.altKey) return;

    var visible = getFilteredItems();
    var idx = visible.findIndex(function (it) { return it.id === activeId; });
    if (ev.key === "/") {
      ev.preventDefault();
      searchInput.focus();
    } else if (ev.key === "j" || ev.key === "ArrowDown") {
      if (!visible.length) return;
      ev.preventDefault();
      activeId = visible[(idx + 1) % visible.length].id;
      confirmDeleteId = null;
      renderAll();
    } else if (ev.key === "k" || ev.key === "ArrowUp") {
      if (!visible.length) return;
      ev.preventDefault();
      activeId = visible[(idx - 1 + visible.length) % visible.length].id;
      confirmDeleteId = null;
      renderAll();
    } else if (ev.key === "x") {
      if (!activeId) return;
      ev.preventDefault();
      confirmBulkDelete = false;
      if (selectedIds.has(activeId)) selectedIds.delete(activeId);
      else selectedIds.add(activeId);
      renderAll();
    } else if (ev.key === "e") {
      if (!activeId) return;
      ev.preventDefault();
      openEditModal(findItemById(activeId));
    } else if (ev.key === "r") {
      ev.preventDefault();
      refreshItems();
    } else if (ev.key === "i") {
      ev.preventDefault();
      openImportModal();
    } else if (ev.key === "l") {
      ev.preventDefault();
      lockAndWipe();
    }
  });
})();
`;
