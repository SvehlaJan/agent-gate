export const ITEMS_JS = `(function () {
  "use strict";

  var cryptoApi = window.AgentGateCrypto;
  var anonApi = window.AgentGateAnonymizer;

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
  var privacyBtn = document.getElementById("privacy-btn");
  var importBtn = document.getElementById("import-btn");
  var loadAllBtn = document.getElementById("load-all-btn");
  var lockBtn = document.getElementById("lock-btn");
  var tagChips = document.getElementById("tag-chips");
  var piiUnconfiguredBanner = document.getElementById("pii-unconfigured-banner");
  var piiBannerBtn = document.getElementById("pii-banner-btn");
  var loadProgress = document.getElementById("load-progress");
  var loadProgressLabel = document.getElementById("load-progress-label");
  var loadProgressFill = document.getElementById("load-progress-fill");
  var loadCancelBtn = document.getElementById("load-cancel-btn");
  var bulkProgress = document.getElementById("bulk-progress");
  var bulkProgressSpinner = document.getElementById("bulk-progress-spinner");
  var bulkProgressLabel = document.getElementById("bulk-progress-label");
  var bulkProgressFill = document.getElementById("bulk-progress-fill");
  var bulkProgressPct = document.getElementById("bulk-progress-pct");
  var bulkCancelBtn = document.getElementById("bulk-cancel-btn");
  var opsStatus = document.getElementById("ops-status");

  var selectAllCb = document.getElementById("select-all-cb");
  var listToolbarCount = document.getElementById("list-toolbar-count");
  var listToolbarNote = document.getElementById("list-toolbar-note");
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
  var editDateLabel = document.getElementById("edit-date-label");
  var editDateInput = document.getElementById("edit-date-input");
  var editDateNote = document.getElementById("edit-date-note");
  var editCancelBtn = document.getElementById("edit-cancel-btn");
  var editSaveBtn = document.getElementById("edit-save-btn");

  var importModalScrim = document.getElementById("import-modal-scrim");
  var importStatus = document.getElementById("import-status");
  var importColSeg = document.getElementById("import-col-seg");
  var importTagsInput = document.getElementById("import-tags-input");
  var importTitleWrap = document.getElementById("import-title-wrap");
  var importTitleInput = document.getElementById("import-title-input");
  var importDateWrap = document.getElementById("import-date-wrap");
  var importDateInput = document.getElementById("import-date-input");
  var importDropzone = document.getElementById("import-dropzone");
  var importFilesBtn = document.getElementById("import-files-btn");
  var importFolderBtn = document.getElementById("import-folder-btn");
  var importFilesInput = document.getElementById("import-files-input");
  var importFolderInput = document.getElementById("import-folder-input");
  var importQueueSummary = document.getElementById("import-queue-summary");
  var importProgressWrap = document.getElementById("import-progress-wrap");
  var importSpinner = document.getElementById("import-spinner");
  var importCurrentFile = document.getElementById("import-current-file");
  var importProgressPct = document.getElementById("import-progress-pct");
  var importProgressLabel = document.getElementById("import-progress-label");
  var importProgressFill = document.getElementById("import-progress-fill");
  var importReauthPanel = document.getElementById("import-reauth-panel");
  var importReauthForm = document.getElementById("import-reauth-form");
  var importReauthPass = document.getElementById("import-reauth-pass");
  var importReauthBtn = document.getElementById("import-reauth-btn");
  var importFailuresEl = document.getElementById("import-failures");
  var importCloseBtn = document.getElementById("import-close-btn");
  var importStartBtn = document.getElementById("import-start-btn");

  var privacyModalScrim = document.getElementById("privacy-modal-scrim");
  var privacyStatus = document.getElementById("privacy-status");
  var privacyStemWarn = document.getElementById("privacy-stem-warn");
  var privacyNames = document.getElementById("privacy-names");
  var privacyAutoEmails = document.getElementById("privacy-auto-emails");
  var privacyEmails = document.getElementById("privacy-emails");
  var privacyPhones = document.getElementById("privacy-phones");
  var privacyAddresses = document.getElementById("privacy-addresses");
  var privacyBanks = document.getElementById("privacy-banks");
  var privacyAddCustomBtn = document.getElementById("privacy-add-custom-btn");
  var privacyCustomRows = document.getElementById("privacy-custom-rows");
  var privacyGlobalEmails = document.getElementById("privacy-global-emails");
  var privacyGlobalPhones = document.getElementById("privacy-global-phones");
  var privacyGlobalBanks = document.getElementById("privacy-global-banks");
  var privacyTestInput = document.getElementById("privacy-test-input");
  var privacyTestCount = document.getElementById("privacy-test-count");
  var privacyTestOutput = document.getElementById("privacy-test-output");
  var privacyCancelBtn = document.getElementById("privacy-cancel-btn");
  var privacySaveBtn = document.getElementById("privacy-save-btn");

  var anonymizerProfile = anonApi ? anonApi.createEmptyProfile() : null;
  var anonymizerConfigured = true;
  var autoSeededEmails = [];
  var privacySaving = false;

  // Closure RAM only (no cookies, no Web Storage, never caches raw Item Keys).
  var sessionToken = null;
  var privateKey = null;
  var agentsEnabled = true;
  var loadedItems = [];
  var previewCache = new Map();
  var selectedIds = new Set();
  var selectionAnchorId = null;
  var activeId = null;
  var nextBefore = null;
  var allLoaded = false;
  var loadingAll = false;
  var refreshing = false;
  var cancelLoadAll = false;
  var bulkBusy = false;
  var bulkMode = "";
  var bulkCancelRequested = false;
  var bulkDoneCount = 0;
  var bulkTotalCount = 0;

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
  var maxDocumentUploadBytes = 10485760;
  var DOC_EXTS = [
    ".pdf", ".docx", ".odt", ".xlsx", ".xlsm", ".xlsb", ".xls", ".ods",
    ".numbers", ".csv", ".txt", ".md", ".ics", ".json", ".xml", ".html", ".htm",
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".svg"
  ];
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
    bulkCancelRequested = true;
    bulkBusy = false;
    bulkMode = "";
    bulkDoneCount = 0;
    bulkTotalCount = 0;
    bulkProgress.classList.add("hidden");
    bulkProgressFill.className = "rc-progress-fill";
    bulkProgressFill.style.width = "0%";
    bulkProgressPct.textContent = "";
    bulkCancelBtn.disabled = false;
    bulkCancelBtn.textContent = "Cancel";
    importQueue = [];
    importIgnoredCount = 0;
    importIndex = 0;
    importImportedCount = 0;
    importDuplicateCount = 0;
    importFailedCount = 0;
    importRefreshNeeded = false;
    importReauthPass.value = "";
    importCurrentFile.textContent = "";
    importProgressPct.textContent = "0%";
    importSpinner.classList.add("hidden");
    importProgressFill.className = "rc-progress-fill";
    importProgressFill.style.width = "0%";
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
    selectionAnchorId = null;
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
    privacyModalScrim.classList.add("hidden");
    anonymizerProfile = anonApi ? anonApi.createEmptyProfile() : null;
    anonymizerConfigured = true;
    autoSeededEmails = [];
    privacySaving = false;
    privacyTestInput.value = "";
    privacyNames.value = "";
    privacyEmails.value = "";
    privacyPhones.value = "";
    privacyAddresses.value = "";
    privacyBanks.value = "";
    privacyGlobalEmails.checked = false;
    privacyGlobalPhones.checked = false;
    privacyGlobalBanks.checked = false;
    clearChildren(privacyTestOutput);
    clearChildren(privacyCustomRows);
    clearChildren(privacyAutoEmails);
    piiUnconfiguredBanner.classList.add("hidden");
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
    privacyModalScrim.classList.add("hidden");
    itemsSection.classList.add("hidden");
    setBanner(unlockStatus, message, "banner-warn");
    unlockSection.classList.remove("hidden");
  }

  function getTotalCountForActiveCollection() {
    if (activeCollection === "inbox") return tagsSummary.inbox.total;
    if (activeCollection === "vault") return tagsSummary.vault.total;
    return tagsSummary.inbox.total + tagsSummary.vault.total;
  }

    function renderPiiBanner() {
      if (anonymizerConfigured) piiUnconfiguredBanner.classList.add("hidden");
      else piiUnconfiguredBanner.classList.remove("hidden");
    }

    function parseLines(text) {
      return String(text || "")
        .split(/\\r?\\n/)
        .map(function (s) { return s.trim(); })
        .filter(Boolean);
    }

    function addCustomRuleRow(label, pattern) {
      var row = document.createElement("div");
      row.className = "rc-custom-row";

      var labelInput = document.createElement("input");
      labelInput.type = "text";
      labelInput.className = "rc-input-field rc-mono";
      labelInput.placeholder = "LABEL (e.g. ICO)";
      labelInput.value = label || "";

      var patternInput = document.createElement("input");
      patternInput.type = "text";
      patternInput.className = "rc-input-field rc-mono";
      patternInput.placeholder = "Exact or stem pattern";
      patternInput.value = pattern || "";

      var remBtn = document.createElement("button");
      remBtn.type = "button";
      remBtn.className = "rc-btn-xs danger";
      remBtn.textContent = "Remove";
      remBtn.addEventListener("click", function () {
        if (row.parentNode) row.parentNode.removeChild(row);
        updatePrivacyLivePreview();
      });

      labelInput.addEventListener("input", updatePrivacyLivePreview);
      patternInput.addEventListener("input", updatePrivacyLivePreview);

      row.appendChild(labelInput);
      row.appendChild(patternInput);
      row.appendChild(remBtn);
      privacyCustomRows.appendChild(row);
    }

    function collectPrivacyDraft() {
      var custom = [];
      var rows = privacyCustomRows.querySelectorAll(".rc-custom-row");
      for (var i = 0; i < rows.length; i++) {
        var inputs = rows[i].querySelectorAll("input");
        var label = (inputs[0] && inputs[0].value ? inputs[0].value : "").trim();
        var pattern = (inputs[1] && inputs[1].value ? inputs[1].value : "").trim();
        if (label || pattern) {
          custom.push({ label: label.toUpperCase(), pattern: pattern });
        }
      }
      return {
        v: 1,
        owner: {
          names: parseLines(privacyNames.value),
          emails: parseLines(privacyEmails.value),
          phones: parseLines(privacyPhones.value),
          addresses: parseLines(privacyAddresses.value),
          bankAccounts: parseLines(privacyBanks.value),
          custom: custom
        },
        globalRules: {
          redactAllEmails: Boolean(privacyGlobalEmails.checked),
          redactAllPhones: Boolean(privacyGlobalPhones.checked),
          redactAllBankAccounts: Boolean(privacyGlobalBanks.checked)
        }
      };
    }

    function renderPrivacyAutoEmails() {
      clearChildren(privacyAutoEmails);
      autoSeededEmails.forEach(function (email) {
        var chip = document.createElement("span");
        chip.className = "rc-tag rc-mono";
        chip.textContent = email + " (auto)";
        privacyAutoEmails.appendChild(chip);
      });
    }

    function renderMarkedText(container, originalText, spans) {
      clearChildren(container);
      if (!originalText) return;
      var cursor = 0;
      for (var i = 0; i < spans.length; i++) {
        var sp = spans[i];
        if (sp.start > cursor) {
          container.appendChild(document.createTextNode(originalText.slice(cursor, sp.start)));
        }
        var mark = document.createElement("mark");
        mark.className = "rc-pii-mark";
        mark.title = originalText.slice(sp.start, sp.end);
        mark.textContent = sp.placeholder;
        container.appendChild(mark);
        cursor = sp.end;
      }
      if (cursor < originalText.length) {
        container.appendChild(document.createTextNode(originalText.slice(cursor)));
      }
    }

    function updatePrivacyLivePreview() {
      if (!anonApi) return;
      var draft = collectPrivacyDraft();
      var shortStems = anonApi.findShortWildcardStems(draft);
      if (shortStems.length > 0) {
        setBanner(
          privacyStemWarn,
          "Short 3-char wildcard stem(s) may cause false positives: " + shortStems.join(", ") + " (4+ chars recommended).",
          "banner-warn"
        );
      } else {
        hideBanner(privacyStemWarn);
      }

      var sample = privacyTestInput.value || "";
      if (!sample) {
        privacyTestCount.textContent = "0 matches";
        clearChildren(privacyTestOutput);
        return;
      }
      var eff = anonApi.buildEffectiveProfile(draft, autoSeededEmails);
      var res = anonApi.anonymizeText(sample, eff, anonApi.createAnonymizerContext());
      privacyTestCount.textContent = res.count + (res.count === 1 ? " match" : " matches");
      renderMarkedText(privacyTestOutput, sample, res.spans);
    }

    function populatePrivacyForm(profile) {
      var p = profile || (anonApi ? anonApi.createEmptyProfile() : null);
      if (!p) return;
      privacyNames.value = (p.owner.names || []).join("\\n");
      privacyEmails.value = (p.owner.emails || []).join("\\n");
      privacyPhones.value = (p.owner.phones || []).join("\\n");
      privacyAddresses.value = (p.owner.addresses || []).join("\\n");
      privacyBanks.value = (p.owner.bankAccounts || []).join("\\n");
      privacyGlobalEmails.checked = Boolean(p.globalRules && p.globalRules.redactAllEmails);
      privacyGlobalPhones.checked = Boolean(p.globalRules && p.globalRules.redactAllPhones);
      privacyGlobalBanks.checked = Boolean(p.globalRules && p.globalRules.redactAllBankAccounts);
      clearChildren(privacyCustomRows);
      (p.owner.custom || []).forEach(function (rule) {
        addCustomRuleRow(rule.label, rule.pattern);
      });
      renderPrivacyAutoEmails();
      updatePrivacyLivePreview();
    }

    async function fetchAnonymizerProfile() {
      if (!sessionToken || !anonApi) return false;
      try {
        var res = await fetch("/api/anonymizer-profile", {
          headers: { Authorization: "Bearer " + sessionToken }
        });
        if (res.status === 401) {
          promptReunlock("Session expired — unlock again to open Privacy settings.");
          return false;
        }
        var data = await res.json().catch(function () { return {}; });
        if (!res.ok) return false;
        anonymizerProfile = data.profile || anonApi.createEmptyProfile();
        anonymizerConfigured = Boolean(data.configured);
        autoSeededEmails = Array.isArray(data.autoSeededEmails) ? data.autoSeededEmails : [];
        renderPiiBanner();
        return true;
      } catch {
        return false;
      }
    }

    async function openPrivacyModal() {
      if (!sessionToken || !anonApi) {
        promptReunlock("Session expired — unlock again to edit Privacy settings.");
        return;
      }
      hideBanner(privacyStatus);
      populatePrivacyForm(anonymizerProfile);
      privacyModalScrim.classList.remove("hidden");
      var ok = await fetchAnonymizerProfile();
      if (ok && !privacyModalScrim.classList.contains("hidden")) {
        populatePrivacyForm(anonymizerProfile);
      }
    }

    function closePrivacyModal() {
      if (privacySaving) return;
      privacyModalScrim.classList.add("hidden");
    }

    async function savePrivacyProfile() {
      if (!sessionToken || !anonApi || privacySaving) return;
      hideBanner(privacyStatus);
      var draft = collectPrivacyDraft();
      var validated = anonApi.validateAnonymizerProfile(draft);
      if (!validated.ok) {
        setBanner(privacyStatus, validated.error, "banner-err");
        return;
      }
      privacySaving = true;
      privacySaveBtn.disabled = true;
      try {
        var res = await fetch("/api/anonymizer-profile", {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
            Authorization: "Bearer " + sessionToken
          },
          body: JSON.stringify(validated.profile)
        });
        if (res.status === 401) {
          promptReunlock("Session expired — unlock again to save Privacy settings.");
          return;
        }
        var data = await res.json().catch(function () { return {}; });
        if (!res.ok) {
          setBanner(privacyStatus, data.error || "Failed to save profile.", "banner-err");
          return;
        }
        anonymizerProfile = data.profile || validated.profile;
        anonymizerConfigured = true;
        autoSeededEmails = Array.isArray(data.autoSeededEmails) ? data.autoSeededEmails : autoSeededEmails;
        renderPiiBanner();
        privacyModalScrim.classList.add("hidden");
        setBanner(opsStatus, "Saved PII anonymizer profile.", "banner-ok");
      } catch (err) {
        setBanner(privacyStatus, "Save error: " + ((err && err.message) || "unknown"), "banner-err");
      } finally {
        privacySaving = false;
        privacySaveBtn.disabled = false;
      }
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

  function applyRangeSelection(visible, anchorId, targetId, shouldSelect) {
    var aIdx = visible.findIndex(function (it) { return it.id === anchorId; });
    var tIdx = visible.findIndex(function (it) { return it.id === targetId; });
    if (aIdx === -1 || tIdx === -1) {
      if (shouldSelect) selectedIds.add(targetId);
      else selectedIds.delete(targetId);
      return;
    }
    var lo = Math.min(aIdx, tIdx);
    var hi = Math.max(aIdx, tIdx);
    for (var i = lo; i <= hi; i++) {
      if (shouldSelect) selectedIds.add(visible[i].id);
      else selectedIds.delete(visible[i].id);
    }
  }

  function toggleSelectAllVisible(visible) {
    if (!visible.length) return;
    var allVisibleSelected = visible.every(function (it) { return selectedIds.has(it.id); });
    if (allVisibleSelected) {
      for (var i = 0; i < visible.length; i++) {
        selectedIds.delete(visible[i].id);
      }
      if (selectedIds.size === 0) selectionAnchorId = null;
    } else {
      for (var j = 0; j < visible.length; j++) {
        selectedIds.add(visible[j].id);
      }
    }
    confirmBulkDelete = false;
    syncSelectionUi(visible);
  }

  function renderListToolbar(visible) {
    var visibleSelected = 0;
    for (var i = 0; i < visible.length; i++) {
      if (selectedIds.has(visible[i].id)) visibleSelected++;
    }
    var hiddenSelected = Math.max(0, selectedIds.size - visibleSelected);

    selectAllCb.disabled = visible.length === 0;
    selectAllCb.checked = visible.length > 0 && visibleSelected === visible.length;
    selectAllCb.indeterminate = visibleSelected > 0 && visibleSelected < visible.length;

    if (selectedIds.size === 0) {
      if (loadedItems.length > visible.length) {
        listToolbarCount.textContent = visible.length + " of " + loadedItems.length + " loaded";
      } else {
        listToolbarCount.textContent = visible.length + (visible.length === 1 ? " item" : " items");
      }
    } else if (hiddenSelected > 0) {
      listToolbarCount.textContent = selectedIds.size + " selected (" + visibleSelected + " visible)";
    } else {
      listToolbarCount.textContent = visibleSelected + " of " + visible.length + " selected";
    }

    if (hiddenSelected > 0) {
      listToolbarNote.textContent = hiddenSelected + " outside filter";
      listToolbarNote.classList.remove("hidden");
    } else if (!allLoaded && visible.length > 0 && visibleSelected === visible.length) {
      listToolbarNote.textContent = "Loaded items only";
      listToolbarNote.classList.remove("hidden");
    } else {
      listToolbarNote.textContent = "";
      listToolbarNote.classList.add("hidden");
    }
  }

  function renderBottomBar(visibleOpt) {
    renderKillSwitch();
    if (selectedIds.size > 0) {
      var visible = visibleOpt || getFilteredItems();
      var visibleSelected = 0;
      for (var i = 0; i < visible.length; i++) {
        if (selectedIds.has(visible[i].id)) visibleSelected++;
      }
      var hiddenSelected = Math.max(0, selectedIds.size - visibleSelected);
      bulkCount.textContent = hiddenSelected > 0
        ? selectedIds.size + " selected (" + hiddenSelected + " hidden)"
        : selectedIds.size + " selected";
      if (bulkBusy && bulkMode === "delete") {
        bulkDelBtn.textContent = "Deleting " + bulkDoneCount + "/" + bulkTotalCount + "…";
      } else {
        bulkDelBtn.textContent = confirmBulkDelete
          ? "Confirm delete (" + selectedIds.size + ")"
          : "Delete (" + selectedIds.size + ")";
      }
      setBulkControlsDisabled(bulkBusy);
      bulkBar.classList.remove("hidden");
      shortcutHints.classList.add("hidden");
    } else {
      confirmBulkDelete = false;
      bulkBar.classList.add("hidden");
      shortcutHints.classList.remove("hidden");
    }
  }

  function syncSelectionUi(visibleOpt) {
    var visible = visibleOpt || getFilteredItems();
    var rows = itemsContainer.querySelectorAll(".rc-row");
    for (var i = 0; i < rows.length; i++) {
      var row = rows[i];
      var id = row.getAttribute("data-id");
      var isSel = Boolean(id && selectedIds.has(id));
      row.classList.toggle("selected", isSel);
      var cb = row.querySelector('input[type="checkbox"]');
      if (cb) cb.checked = isSel;
    }
    renderListToolbar(visible);
    renderBottomBar(visible);
  }

  function scrollActiveRowIntoView() {
    var activeRow = itemsContainer.querySelector(".rc-row.active");
    if (activeRow && activeRow.scrollIntoView) {
      activeRow.scrollIntoView({ block: "nearest" });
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

    if (item.summary && item.summary.kind === "document") {
      var docBadge = document.createElement("span");
      docBadge.className = "rc-tag rc-mono";
      docBadge.textContent = "DOC";
      meta.appendChild(docBadge);
      var itemMdStatus = (previewState && previewState.markdownStatus) || item.summary.markdown_status;
      if (itemMdStatus) {
        var mdBadge = document.createElement("span");
        mdBadge.className = "rc-tag rc-mono" + (itemMdStatus === "no_text_layer" || itemMdStatus === "failed" ? " rc-tag-warn" : "");
        mdBadge.textContent = itemMdStatus;
        meta.appendChild(mdBadge);
      }
    }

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
    } else if (previewState && previewState.textSource === "markdown") {
      var mdNote = document.createElement("div");
      mdNote.className = "muted";
      mdNote.textContent = "Markdown preview";
      inspectorContent.appendChild(mdNote);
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
        chip.textContent =
          a.filename +
          " · " +
          formatBytes(a.size) +
          (a.markdown_status ? " · " + a.markdown_status : "");
        attList.appendChild(chip);
      });
      attSection.appendChild(attLabel);
      attSection.appendChild(attList);
      inspectorContent.appendChild(attSection);
    }
  }

  function renderBulkProgress(opts) {
    var total = opts.total || 0;
    var done = Math.min(opts.done || 0, total);
    var isDelete = opts.mode === "delete";
    var running = Boolean(opts.running);
    bulkProgressSpinner.className = isDelete ? "rc-spinner danger" : "rc-spinner";
    if (running) bulkProgressSpinner.classList.remove("hidden");
    else bulkProgressSpinner.classList.add("hidden");
    bulkProgressLabel.textContent = opts.label || "";
    var pct = total > 0 ? Math.round((done / total) * 100) : 0;
    bulkProgressPct.textContent = done > 0 ? pct + "%" : "";
    var fillClasses = "rc-progress-fill" + (isDelete ? " danger" : "");
    if (running && done === 0) {
      fillClasses += " indeterminate";
      bulkProgressFill.style.width = "";
    } else {
      if (running && done < total) fillClasses += " active";
      bulkProgressFill.style.width = pct + "%";
    }
    bulkProgressFill.className = fillClasses;
    bulkCancelBtn.disabled = bulkCancelRequested || !running;
    bulkCancelBtn.textContent = bulkCancelRequested ? "Cancelling…" : "Cancel";
    bulkProgress.classList.remove("hidden");
  }

  function hideBulkProgress() {
    bulkProgress.classList.add("hidden");
    bulkProgressFill.className = "rc-progress-fill";
    bulkProgressFill.style.width = "0%";
    bulkProgressPct.textContent = "";
    bulkCancelBtn.disabled = false;
    bulkCancelBtn.textContent = "Cancel";
  }

  function setBulkControlsDisabled(disabled) {
    bulkTagInput.disabled = disabled;
    bulkAddBtn.disabled = disabled;
    bulkRemBtn.disabled = disabled;
    bulkDelBtn.disabled = disabled;
    bulkClearBtn.disabled = disabled;
    refreshBtn.disabled = disabled || refreshing;
    if (disabled) {
      loadAllBtn.disabled = true;
    } else {
      renderLoadAllButton();
    }
    if (disabled) {
      selectAllCb.disabled = true;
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
    if (bulkBusy) {
      renderInspector(item, { loading: true });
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
          text: data.markdown || data.text || "",
          textSource: data.text_source || (data.markdown ? "markdown" : "plain"),
          markdownStatus: data.markdown_status || null,
          attachments: Array.isArray(data.attachments) ? data.attachments : []
        };
      } else {
        var keyRaw = null;
        try {
          keyRaw = await cryptoApi.unwrapItemKey(privateKey, data.wrappedKey);
          var content = await cryptoApi.decryptVaultBody(keyRaw, item.id, data.body);
          var rawText = content.text || "";
          var rawHtml = content.html || "";
          var textOut = content.markdown || rawText;
          var textSrc = content.markdown ? "markdown" : "plain";
          if (!content.markdown && rawText.trim().length < 200 && rawHtml.trim().length > 0) {
            textOut = cryptoApi.stripHtmlToText(rawHtml, 65536);
            textSrc = "html_stripped";
          }
          preview = {
            text: textOut,
            textSource: textSrc,
            markdownStatus: content.markdown_status || null,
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
    sortToggleBtn.textContent = sortMode === "orig" ? "Orig ↓" : "Ing ↓";

    if (mobileInspectorOpen) itemsSection.classList.add("mobile-inspector-open");
    else itemsSection.classList.remove("mobile-inspector-open");

    var visible = getFilteredItems();
    renderListToolbar(visible);
    renderBottomBar(visible);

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
      var isSel = selectedIds.has(item.id);
      row.className =
        "rc-row" +
        (item.collection === "vault" ? " vault" : "") +
        (isSel ? " selected" : "") +
        (item.id === activeId ? " active" : "") +
        (item.decryptError ? " decrypt-error" : "");
      row.setAttribute("data-id", item.id);

      var cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = isSel;
      cb.setAttribute("aria-label", "Select item");
      cb.addEventListener("click", function (ev) {
        ev.stopPropagation();
        confirmBulkDelete = false;
        var wantSelected = cb.checked;
        var visibleNow = getFilteredItems();
        if (ev.shiftKey && selectionAnchorId) {
          applyRangeSelection(visibleNow, selectionAnchorId, item.id, wantSelected);
        } else {
          if (wantSelected) selectedIds.add(item.id);
          else selectedIds.delete(item.id);
        }
        selectionAnchorId = item.id;
        syncSelectionUi(visibleNow);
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
      if (item.summary && item.summary.kind === "document") {
        var rowDocBadge = document.createElement("span");
        rowDocBadge.className = "rc-tag rc-mono rc-vault-glyph";
        rowDocBadge.textContent = "DOC";
        subjSpan.appendChild(rowDocBadge);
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

      row.addEventListener("click", function (ev) {
        if (ev.shiftKey) {
          ev.preventDefault();
          var sel = window.getSelection && window.getSelection();
          if (sel && sel.removeAllRanges) sel.removeAllRanges();
          confirmBulkDelete = false;
          confirmDeleteId = null;
          var visibleNow = getFilteredItems();
          var anchor = selectionAnchorId || activeId || item.id;
          applyRangeSelection(visibleNow, anchor, item.id, true);
          selectionAnchorId = anchor;
          activeId = item.id;
          renderAll();
          return;
        }
        if (ev.metaKey || ev.ctrlKey) {
          ev.preventDefault();
          confirmBulkDelete = false;
          if (selectedIds.has(item.id)) selectedIds.delete(item.id);
          else selectedIds.add(item.id);
          selectionAnchorId = item.id;
          syncSelectionUi(getFilteredItems());
          return;
        }
        confirmDeleteId = null;
        activeId = item.id;
        selectionAnchorId = item.id;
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
        if (typeof data.maxDocumentUploadBytes === "number" && data.maxDocumentUploadBytes > 0) {
          maxDocumentUploadBytes = data.maxDocumentUploadBytes;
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
    if (bulkBusy) return;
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
      if (selectionAnchorId === item.id) selectionAnchorId = null;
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
    if (!sessionToken || selectedIds.size === 0 || bulkBusy) return;
    var rawTag = (bulkTagInput.value || "").trim().toLowerCase();
    if (!rawTag) {
      setBanner(opsStatus, "Enter a tag name first.", "banner-warn");
      return;
    }
    var queue = [];
    selectedIds.forEach(function (id) { queue.push(id); });
    var totalRequested = queue.length;
    var totalProcessed = 0;
    var totalUpdated = 0;
    var totalSkipped = 0;
    bulkBusy = true;
    bulkMode = "tags";
    bulkCancelRequested = false;
    bulkDoneCount = 0;
    bulkTotalCount = totalRequested;
    hideBanner(opsStatus);
    setBulkControlsDisabled(true);
    renderBulkProgress({
      label: "Tagging 0 / " + totalRequested + " item" + (totalRequested === 1 ? "" : "s") + "…",
      done: 0,
      total: totalRequested,
      mode: "tags",
      running: true
    });

    try {
      while (queue.length > 0 && !bulkCancelRequested) {
        var chunk = queue.splice(0, 100);
        var body = { ids: chunk };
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
        totalUpdated += updatedSet.size;
        totalSkipped += (data.skippedMaxTagsIds || []).length;
        totalProcessed = Math.min(totalRequested, totalProcessed + chunk.length);
        bulkDoneCount = totalProcessed;
        renderBulkProgress({
          label: "Tagging " + totalProcessed + " / " + totalRequested + " item" + (totalRequested === 1 ? "" : "s") + "…",
          done: totalProcessed,
          total: totalRequested,
          mode: "tags",
          running: true
        });
        renderAll();
      }
      if (bulkCancelRequested) {
        setBanner(
          opsStatus,
          "Cancelled: updated " + totalUpdated + " of " + totalRequested + " item(s)" + (totalSkipped > 0 ? " (" + totalSkipped + " skipped: max 5 tags)" : "") + ".",
          "banner-warn"
        );
      } else {
        setBanner(
          opsStatus,
          "Updated " + totalUpdated + " item(s)" + (totalSkipped > 0 ? " (" + totalSkipped + " skipped: max 5 tags)" : "") + ".",
          "banner-ok"
        );
        bulkTagInput.value = "";
      }
    } catch (err) {
      setBanner(opsStatus, "Network error: " + ((err && err.message) || "unknown"), "banner-err");
    } finally {
      bulkBusy = false;
      bulkMode = "";
      bulkCancelRequested = false;
      bulkDoneCount = 0;
      bulkTotalCount = 0;
      hideBulkProgress();
      setBulkControlsDisabled(false);
      renderAll();
    }
  }

  async function runBulkDelete() {
    if (!sessionToken || selectedIds.size === 0 || bulkBusy) return;
    if (!confirmBulkDelete) {
      confirmBulkDelete = true;
      renderBottomBar();
      return;
    }
    var queue = [];
    selectedIds.forEach(function (id) { queue.push(id); });
    var totalRequested = queue.length;
    var totalDeleted = 0;
    var totalFailed = 0;
    var totalMissing = 0;
    bulkBusy = true;
    bulkMode = "delete";
    bulkCancelRequested = false;
    bulkDoneCount = 0;
    bulkTotalCount = totalRequested;
    hideBanner(opsStatus);
    setBulkControlsDisabled(true);
    bulkDelBtn.textContent = "Deleting 0/" + totalRequested + "…";
    renderBulkProgress({
      label: "Deleting 0 / " + totalRequested + " item" + (totalRequested === 1 ? "" : "s") + "…",
      done: 0,
      total: totalRequested,
      mode: "delete",
      running: true
    });

    try {
      while (queue.length > 0 && !bulkCancelRequested) {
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
        var missingSet = new Set(data.missingIds || []);
        delSet.forEach(function (id) {
          selectedIds.delete(id);
          if (selectionAnchorId === id) selectionAnchorId = null;
          if (activeId === id) activeId = null;
          previewCache.delete(id);
        });
        missingSet.forEach(function (id) {
          selectedIds.delete(id);
          if (selectionAnchorId === id) selectionAnchorId = null;
          if (activeId === id) activeId = null;
          previewCache.delete(id);
        });
        loadedItems = loadedItems.filter(function (it) {
          return !delSet.has(it.id) && !missingSet.has(it.id);
        });
        totalDeleted += delSet.size;
        totalMissing += missingSet.size;
        totalFailed += (data.failedIds || []).length;
        if (Array.isArray(data.deferredIds) && data.deferredIds.length > 0) {
          queue = data.deferredIds.concat(queue);
        }
        bulkDoneCount = Math.min(totalRequested, totalDeleted + totalFailed + totalMissing);
        var progLabel = "Deleting " + bulkDoneCount + " / " + totalRequested + " item" + (totalRequested === 1 ? "" : "s") + "…";
        if (totalFailed > 0) progLabel += " (" + totalFailed + " failed)";
        renderBulkProgress({
          label: progLabel,
          done: bulkDoneCount,
          total: totalRequested,
          mode: "delete",
          running: true
        });
        bulkDelBtn.textContent = "Deleting " + bulkDoneCount + "/" + totalRequested + "…";
        renderAll();
      }
      if (bulkCancelRequested) {
        setBanner(
          opsStatus,
          "Cancelled: deleted " + totalDeleted + " of " + totalRequested + " item(s)" + (totalFailed > 0 ? " (" + totalFailed + " failed — kept intact)" : "") + ".",
          "banner-warn"
        );
      } else {
        setBanner(
          opsStatus,
          "Deleted " + totalDeleted + " item(s)" + (totalFailed > 0 ? " (" + totalFailed + " failed — kept intact)" : "") + ".",
          totalFailed > 0 ? "banner-warn" : "banner-ok"
        );
      }
    } catch (err) {
      setBanner(opsStatus, "Network error: " + ((err && err.message) || "unknown"), "banner-err");
    } finally {
      bulkBusy = false;
      bulkMode = "";
      bulkCancelRequested = false;
      bulkDoneCount = 0;
      bulkTotalCount = 0;
      confirmBulkDelete = false;
      hideBulkProgress();
      setBulkControlsDisabled(false);
      renderAll();
    }
  }

  function openEditModal(item) {
    if (!item || item.decryptError) return;
    editingItemId = item.id;
    editDateDirty = false;
    hideBanner(editStatus);
    editModalSubtitle.textContent = (item.collection === "vault" ? "🔒 " : "") + ((item.summary && item.summary.subject) || "(no subject)");
    editTagsInput.value = (item.tags || []).join(", ");
    editDateLabel.textContent =
      item.summary && item.summary.kind === "document"
        ? "Original date (UTC)"
        : "Original forwarded date (UTC)";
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

  function isSupportedDocFile(file) {
    var name = (file && file.name ? file.name : "").toLowerCase();
    for (var i = 0; i < DOC_EXTS.length; i++) {
      if (name.endsWith(DOC_EXTS[i])) return true;
    }
    return false;
  }

  function countQueuedDocs() {
    var n = 0;
    for (var i = 0; i < importQueue.length; i++) {
      if (!isEmlFile(importQueue[i])) n++;
    }
    return n;
  }

  function renderImportQueueSummary() {
    var docCount = countQueuedDocs();
    var emlCount = importQueue.length - docCount;
    if (importQueue.length === 0 && importIgnoredCount === 0) {
      importQueueSummary.textContent = "No files selected.";
    } else {
      var parts = [];
      if (emlCount > 0) parts.push(emlCount + " .eml");
      if (docCount > 0) parts.push(docCount + " document(s)");
      if (importIgnoredCount > 0) parts.push(importIgnoredCount + " unsupported ignored");
      importQueueSummary.textContent = parts.join(" · ");
    }
    if (docCount === 1) importTitleWrap.classList.remove("hidden");
    else importTitleWrap.classList.add("hidden");
    if (docCount >= 1) importDateWrap.classList.remove("hidden");
    else importDateWrap.classList.add("hidden");
    importStartBtn.disabled =
      importQueue.length === 0 || importRunning || importPausedForAuth || importIndex >= importQueue.length;
    importCloseBtn.textContent = importRunning || importPausedForAuth ? "Cancel" : "Close";
  }

  function syncImportControls() {
    var locked = importRunning || importPausedForAuth;
    importTagsInput.disabled = locked;
    importTitleInput.disabled = locked;
    importDateInput.disabled = locked;
    importFilesBtn.disabled = locked;
    importFolderBtn.disabled = locked;
    var colBtns = importColSeg.querySelectorAll("button");
    for (var i = 0; i < colBtns.length; i++) {
      colBtns[i].disabled = locked;
    }
    importCloseBtn.disabled = importReauthBusy;
    if (importRunning) {
      importStartBtn.textContent = "Importing " + Math.min(importIndex + 1, importQueue.length) + "/" + importQueue.length + "…";
    } else if (importPausedForAuth) {
      importStartBtn.textContent = "Paused";
    } else {
      importStartBtn.textContent = "Import";
    }
    renderImportQueueSummary();
  }

  function updateImportProgress(statusText, state) {
    var total = importQueue.length;
    var done = Math.min(importIndex, total);
    var pct = total > 0 ? Math.round((done / total) * 100) : 0;
    var mode = state || (importRunning ? "running" : importPausedForAuth ? "paused" : importCancelled ? "cancelled" : "done");
    importCurrentFile.textContent = statusText || "";
    importProgressPct.textContent = pct + "%";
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
    if (mode === "running" || mode === "refreshing") {
      importSpinner.classList.remove("hidden");
    } else {
      importSpinner.classList.add("hidden");
    }
    if (mode === "running" && done === 0) {
      importProgressFill.className = "rc-progress-fill indeterminate";
      importProgressFill.style.width = "";
    } else if (mode === "running") {
      importProgressFill.className = "rc-progress-fill active";
      importProgressFill.style.width = pct + "%";
    } else if (mode === "refreshing") {
      importProgressFill.className = "rc-progress-fill active";
      importProgressFill.style.width = "100%";
    } else if (mode === "done") {
      importProgressFill.className = "rc-progress-fill " + (importFailedCount > 0 ? "warn" : "ok");
      importProgressFill.style.width = "100%";
    } else {
      importProgressFill.className = "rc-progress-fill warn";
      importProgressFill.style.width = pct + "%";
    }
  }

  function appendImportStatusRow(filename, badgeText, detail, kind) {
    importFailuresEl.classList.remove("hidden");
    var row = document.createElement("div");
    var rowCls = "rc-import-status-row rc-mono ";
    var badgeCls = "badge";
    if (kind === "ok") {
      rowCls += "rc-import-ok";
      badgeCls = "badge badge-ok";
    } else if (kind === "dup") {
      rowCls += "rc-import-dup";
      badgeCls = "badge";
    } else if (kind === "warn") {
      rowCls += "rc-import-warn";
      badgeCls = "badge badge-warn";
    } else {
      rowCls += "rc-import-failure-row";
      badgeCls = "badge badge-err";
    }
    row.className = rowCls;
    if (badgeText) {
      var badge = document.createElement("span");
      badge.className = badgeCls;
      badge.textContent = badgeText;
      row.appendChild(badge);
      row.appendChild(document.createTextNode(" "));
    }
    row.appendChild(document.createTextNode(detail ? filename + " — " + detail : filename));
    importFailuresEl.appendChild(row);
    importFailuresEl.scrollTop = importFailuresEl.scrollHeight;
  }

  function appendImportFailure(filename, reason) {
    appendImportStatusRow(filename, "failed", reason, "err");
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
    importCurrentFile.textContent = "";
    importProgressPct.textContent = "0%";
    importSpinner.classList.add("hidden");
    importProgressFill.className = "rc-progress-fill";
    importProgressFill.style.width = "0%";
    clearChildren(importFailuresEl);
    importFailuresEl.classList.add("hidden");
    importProgressWrap.classList.add("hidden");
    importReauthPanel.classList.add("hidden");

    for (var i = 0; i < files.length; i++) {
      var f = files[i];
      if (!f) continue;
      if (isEmlFile(f) || isSupportedDocFile(f)) importQueue.push(f);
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
      selectionAnchorId = null;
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
    importTitleInput.value = "";
    importDateInput.value = "";
    importFilesInput.value = "";
    importFolderInput.value = "";
    importCurrentFile.textContent = "";
    importProgressPct.textContent = "0%";
    importSpinner.classList.add("hidden");
    importProgressFill.className = "rc-progress-fill";
    importProgressFill.style.width = "0%";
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
    updateImportProgress("Preparing " + importQueue.length + (importQueue.length === 1 ? " file…" : " files…"), "running");
    syncImportControls();

    var qs = "collection=" + encodeURIComponent(importCollection);
    if (tagCheck.tags.length > 0) {
      qs += "&tags=" + encodeURIComponent(tagCheck.tags.join(","));
    }

    var singleDoc = countQueuedDocs() === 1;
    var docTitle = singleDoc ? (importTitleInput.value || "").trim() : "";
    var docDate = (importDateInput.value || "").trim();

    try {
      while (importIndex < importQueue.length && !importCancelled) {
        var file = importQueue[importIndex];
        var isEml = isEmlFile(file);
        var fname = file.name || (isEml ? "email.eml" : "document");
        var sizeLimit = isEml ? maxImportRawBytes : maxDocumentUploadBytes;
        updateImportProgress(
          "Importing " + (importIndex + 1) + " of " + importQueue.length + ": " + fname + " (" + formatBytes(file.size) + ")…",
          "running"
        );
        importStartBtn.textContent = "Importing " + (importIndex + 1) + "/" + importQueue.length + "…";
        if (file.size === 0) {
          importFailedCount++;
          appendImportFailure(fname, "Empty file");
          importIndex++;
          updateImportProgress("", "running");
          continue;
        }
        if (file.size > sizeLimit) {
          importFailedCount++;
          appendImportFailure(fname, "Exceeds " + formatBytes(sizeLimit) + " limit");
          importIndex++;
          updateImportProgress("", "running");
          continue;
        }

        var controller = new AbortController();
        importAbort = controller;
        var res;
        try {
          if (isEml) {
            res = await fetch("/api/import/eml?" + qs, {
              method: "POST",
              headers: {
                "Content-Type": "message/rfc822",
                Authorization: "Bearer " + sessionToken
              },
              body: file,
              signal: controller.signal
            });
          } else {
            var meta = {
              collection: importCollection,
              tags: tagCheck.tags,
              filename: fname,
              contentType: file.type || ""
            };
            if (docTitle) meta.title = docTitle;
            if (docDate) meta.date = docDate;
            var metaB64 = cryptoApi.toBase64Url(new TextEncoder().encode(JSON.stringify(meta)));
            res = await fetch("/api/import/document", {
              method: "POST",
              headers: {
                "Content-Type": "application/octet-stream",
                "X-Gate-Meta": metaB64,
                Authorization: "Bearer " + sessionToken
              },
              body: file,
              signal: controller.signal
            });
          }
        } catch (err) {
          if (err && err.name === "AbortError") {
            break;
          }
          importFailedCount++;
          appendImportFailure(fname, (err && err.message) || "Network error");
          importIndex++;
          updateImportProgress("", "running");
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
          updateImportProgress(
            "Paused — session expired (" + (importQueue.length - importIndex) + " remaining)",
            "paused"
          );
          break;
        }

        var data = await res.json().catch(function () { return {}; });
        if (res.status === 201 && data.status === "imported") {
          importImportedCount++;
          importRefreshNeeded = true;
          if (isEml) {
            var attCnt = Number(data.attachmentCount) || 0;
            appendImportStatusRow(
              fname,
              "imported",
              attCnt > 0 ? attCnt + (attCnt === 1 ? " attachment" : " attachments") : "",
              "ok"
            );
          } else if (data.markdown_status) {
            if (data.markdown_status === "ok" || data.markdown_status === "inline_text") {
              appendImportStatusRow(fname, data.markdown_status, "", "ok");
            } else if (data.markdown_status === "truncated") {
              appendImportStatusRow(
                fname,
                "truncated",
                "Markdown truncated to fit size cap",
                "warn"
              );
            } else {
              appendImportStatusRow(
                fname,
                data.markdown_status,
                "Saved original only",
                "warn"
              );
            }
          } else {
            appendImportStatusRow(fname, "imported", "", "ok");
          }
        } else if (res.status === 200 && data.status === "duplicate") {
          importDuplicateCount++;
          appendImportStatusRow(fname, "duplicate", "Already in " + importCollection, "dup");
        } else {
          importFailedCount++;
          appendImportFailure(fname, data.error || "HTTP " + res.status);
        }
        importIndex++;
        updateImportProgress("", "running");
      }
    } finally {
      importRunning = false;
      importAbort = null;
      syncImportControls();
    }

    if (importPausedForAuth) return;
    if (importCancelled) {
      updateImportProgress("Cancelled after " + importIndex + " of " + importQueue.length, "cancelled");
      setBanner(importStatus, "Import cancelled.", "banner-warn");
      if (importRefreshNeeded) await refreshItems();
      return;
    }

    if (importRefreshNeeded) {
      updateImportProgress("Refreshing item list…", "refreshing");
      await refreshItems();
    }
    updateImportProgress(
      "Completed " + importQueue.length + (importQueue.length === 1 ? " file" : " files"),
      "done"
    );
    setBanner(
      importStatus,
      "Done: " + importImportedCount + " imported, " + importDuplicateCount + " duplicate, " + importFailedCount + " failed.",
      importFailedCount > 0 ? "banner-warn" : "banner-ok"
    );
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
      selectionAnchorId = null;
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
        fetchAnonymizerProfile();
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
  privacyBtn.addEventListener("click", openPrivacyModal);
  piiBannerBtn.addEventListener("click", openPrivacyModal);
  privacyAddCustomBtn.addEventListener("click", function () { addCustomRuleRow("", ""); });
  privacyCancelBtn.addEventListener("click", closePrivacyModal);
  privacySaveBtn.addEventListener("click", savePrivacyProfile);
  privacyModalScrim.addEventListener("click", function (ev) {
    if (ev.target === privacyModalScrim) closePrivacyModal();
  });
  [
    privacyNames,
    privacyEmails,
    privacyPhones,
    privacyAddresses,
    privacyBanks,
    privacyGlobalEmails,
    privacyGlobalPhones,
    privacyGlobalBanks,
    privacyTestInput
  ].forEach(function (el) {
    el.addEventListener("input", updatePrivacyLivePreview);
    el.addEventListener("change", updatePrivacyLivePreview);
  });
  importBtn.addEventListener("click", openImportModal);
  loadCancelBtn.addEventListener("click", function () { cancelLoadAll = true; });
  bulkCancelBtn.addEventListener("click", function () {
    bulkCancelRequested = true;
    bulkCancelBtn.disabled = true;
    bulkCancelBtn.textContent = "Cancelling…";
  });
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
  selectAllCb.addEventListener("change", function () {
    toggleSelectAllVisible(getFilteredItems());
  });
  bulkAddBtn.addEventListener("click", function () { runBulkTags("add"); });
  bulkRemBtn.addEventListener("click", function () { runBulkTags("remove"); });
  bulkDelBtn.addEventListener("click", runBulkDelete);
  bulkClearBtn.addEventListener("click", function () {
    selectedIds.clear();
    selectionAnchorId = null;
    confirmBulkDelete = false;
    syncSelectionUi(getFilteredItems());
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
      } else if (!privacyModalScrim.classList.contains("hidden")) {
        closePrivacyModal();
      } else if (!importModalScrim.classList.contains("hidden")) {
        if (!importRunning && !importPausedForAuth) closeImportModal();
      } else if (inInput) {
        ev.target.blur();
      } else if (mobileInspectorOpen) {
        mobileInspectorOpen = false;
        itemsSection.classList.remove("mobile-inspector-open");
      } else if (selectedIds.size > 0) {
        selectedIds.clear();
        selectionAnchorId = null;
        confirmBulkDelete = false;
        syncSelectionUi(getFilteredItems());
      }
      return;
    }
    if (inInput || !editModalScrim.classList.contains("hidden") || !privacyModalScrim.classList.contains("hidden") || !importModalScrim.classList.contains("hidden")) return;
    if ((ev.metaKey || ev.ctrlKey) && !ev.altKey && (ev.key === "a" || ev.key === "A")) {
      var visAll = getFilteredItems();
      if (!visAll.length) return;
      ev.preventDefault();
      toggleSelectAllVisible(visAll);
      return;
    }
    if (ev.ctrlKey || ev.metaKey || ev.altKey) return;

    var visible = getFilteredItems();
    var idx = visible.findIndex(function (it) { return it.id === activeId; });
    if (ev.shiftKey && (ev.key === "ArrowDown" || ev.key === "J" || ev.key === "j")) {
      if (!visible.length) return;
      ev.preventDefault();
      var nextDown = idx < 0 ? 0 : Math.min(visible.length - 1, idx + 1);
      if (activeId) selectedIds.add(activeId);
      selectedIds.add(visible[nextDown].id);
      if (!selectionAnchorId && activeId) selectionAnchorId = activeId;
      activeId = visible[nextDown].id;
      confirmBulkDelete = false;
      confirmDeleteId = null;
      renderAll();
      scrollActiveRowIntoView();
    } else if (ev.shiftKey && (ev.key === "ArrowUp" || ev.key === "K" || ev.key === "k")) {
      if (!visible.length) return;
      ev.preventDefault();
      var nextUp = idx < 0 ? 0 : Math.max(0, idx - 1);
      if (activeId) selectedIds.add(activeId);
      selectedIds.add(visible[nextUp].id);
      if (!selectionAnchorId && activeId) selectionAnchorId = activeId;
      activeId = visible[nextUp].id;
      confirmBulkDelete = false;
      confirmDeleteId = null;
      renderAll();
      scrollActiveRowIntoView();
    } else if (ev.key === "/") {
      ev.preventDefault();
      searchInput.focus();
    } else if (ev.key === "j" || ev.key === "ArrowDown") {
      if (!visible.length) return;
      ev.preventDefault();
      activeId = visible[(idx + 1) % visible.length].id;
      confirmDeleteId = null;
      renderAll();
      scrollActiveRowIntoView();
    } else if (ev.key === "k" || ev.key === "ArrowUp") {
      if (!visible.length) return;
      ev.preventDefault();
      activeId = visible[(idx - 1 + visible.length) % visible.length].id;
      confirmDeleteId = null;
      renderAll();
      scrollActiveRowIntoView();
    } else if (ev.key === "x") {
      if (!activeId) return;
      ev.preventDefault();
      confirmBulkDelete = false;
      if (selectedIds.has(activeId)) selectedIds.delete(activeId);
      else selectedIds.add(activeId);
      selectionAnchorId = activeId;
      syncSelectionUi(visible);
    } else if (ev.key === "e") {
      if (!activeId) return;
      ev.preventDefault();
      openEditModal(findItemById(activeId));
    } else if (ev.key === "r") {
      ev.preventDefault();
      refreshItems();
    } else if (ev.key === "p") {
      ev.preventDefault();
      openPrivacyModal();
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
