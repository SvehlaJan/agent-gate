export const APPROVE_JS = `(function () {
  "use strict";

  var cryptoApi = window.AgentGateCrypto;
  var anonymizerApi = window.AgentGateAnonymizer;
  var pathParts = window.location.pathname.split("/").filter(Boolean);
  var requestId = pathParts.length >= 2 ? decodeURIComponent(pathParts[1]) : "";

  var unlockSection = document.getElementById("unlock-section");
  var unlockForm = document.getElementById("unlock-form");
  var passInput = document.getElementById("passphrase");
  var unlockBtn = document.getElementById("unlock-submit");
  var unlockStatus = document.getElementById("unlock-status");

  var reviewSection = document.getElementById("review-section");
  var reqTitle = document.getElementById("req-title");
  var reqHeading = document.getElementById("req-heading");
  var reqTags = document.getElementById("req-tags");
  var reqReason = document.getElementById("req-reason");
  var inboxRawWarn = document.getElementById("inbox-raw-warn");
  var rawModePanel = document.getElementById("raw-mode-panel");
  var modeMarkdownRadio = document.getElementById("mode-markdown-radio");
  var modeRawRadio = document.getElementById("mode-raw-radio");
  var dateRangeBar = document.getElementById("date-range-bar");
  var dateRangePill = document.getElementById("date-range-pill");
  var dateRangeNote = document.getElementById("date-range-note");
  var clearDateFilterBtn = document.getElementById("clear-date-filter-btn");
  var extraTermsBar = document.getElementById("extra-terms-bar");
  var extraTermsInput = document.getElementById("extra-terms-input");
  var vaultControls = document.getElementById("vault-controls");
  var reviewStatus = document.getElementById("review-status");
  var searchInput = document.getElementById("search-input");
  var showAllToggle = document.getElementById("show-all-toggle");
  var selectAllBtn = document.getElementById("select-all-btn");
  var clearBtn = document.getElementById("clear-btn");
  var itemsContainer = document.getElementById("items-container");
  var loadOlderBtn = document.getElementById("load-older-btn");
  var stickyBar = document.getElementById("sticky-bar");
  var hiddenSelectedBadge = document.getElementById("hidden-selected-badge");
  var approveBtn = document.getElementById("approve-btn");
  var denyBtn = document.getElementById("deny-btn");
  var doneSection = document.getElementById("done-section");
  var doneStatus = document.getElementById("done-status");

  // Closure RAM only (no cookies, no Web Storage).
  var sessionToken = null;
  var pendingWrapKey = null;
  var pendingWrappedPriv = null;
  var privateKey = null;
  var requestKind = null; // "vault" | "inbox_raw"
  var requestTagList = [];
  var requestRaw = false;
  var releaseMode = "markdown";
  var requestSince = null;
  var requestUntil = null;
  var dateFilterActive = false;
  var vaultStateInitialized = false;
  var effectiveProfile = null;
  var loadedItems = [];
  var selectedIds = new Set();
  var unanonymizedIds = new Set();
  var itemKeys = new Map();
  var inboxRawSelections = new Map(); // id -> { includeBody, includeHtml, attIndices: Set }
  var nextBefore = null;
  var showingAll = false;
  var submitting = false;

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

  function wipeSensitiveState() {
    clearChildren(itemsContainer);
    reqHeading.textContent = "";
    reqTags.textContent = "";
    reqReason.textContent = "";
    extraTermsInput.value = "";
    itemKeys.forEach(function (buf) {
      if (buf && typeof buf.fill === "function") buf.fill(0);
    });
    itemKeys.clear();
    selectedIds.clear();
    unanonymizedIds.clear();
    inboxRawSelections.clear();
    loadedItems = [];
    sessionToken = null;
    pendingWrapKey = null;
    pendingWrappedPriv = null;
    privateKey = null;
    effectiveProfile = null;
    requestKind = null;
    vaultStateInitialized = false;
    nextBefore = null;
    passInput.value = "";
    reviewSection.classList.add("hidden");
    stickyBar.classList.add("hidden");
    hiddenSelectedBadge.textContent = "";
    hiddenSelectedBadge.classList.add("hidden");
    unlockSection.classList.add("hidden");
  }

  function promptReunlock(message) {
    sessionToken = null;
    pendingWrapKey = null;
    pendingWrappedPriv = null;
    privateKey = null;
    passInput.value = "";
    unlockBtn.disabled = false;
    setBanner(unlockStatus, message, "banner-warn");
    unlockSection.classList.remove("hidden");
  }

  function formatBytes(n) {
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
    return (n / 1048576).toFixed(2) + " MB";
  }

  function parseExtraTerms() {
    var raw = (extraTermsInput.value || "").trim();
    if (!raw) return [];
    return raw
      .split(/[\\n,]+/)
      .map(function (s) { return s.trim(); })
      .filter(Boolean)
      .slice(0, 20);
  }

  function matchesRequestTags(tags) {
    if (requestTagList.length === 0) return true;
    for (var i = 0; i < tags.length; i++) {
      if (requestTagList.indexOf(tags[i]) !== -1) return true;
    }
    return false;
  }

  function getItemDateMs(item) {
    var s = item.summary || {};
    var raw = s.forwarded_date || s.date || "";
    var ts = raw ? Date.parse(raw) : NaN;
    return isFinite(ts) ? ts : item.created_at;
  }

  function parseBoundMs(iso, endOfDay) {
    if (!iso) return null;
    var ts = Date.parse(iso);
    if (!isFinite(ts)) return null;
    if (endOfDay && /^\\d{4}-\\d{2}-\\d{2}$/.test(iso)) {
      return ts + 86400000 - 1;
    }
    return ts;
  }

  function getFilteredItems() {
    var q = (searchInput.value || "").trim().toLowerCase();
    var sinceMs = dateFilterActive ? parseBoundMs(requestSince, false) : null;
    var untilMs = dateFilterActive ? parseBoundMs(requestUntil, true) : null;
    return loadedItems.filter(function (item) {
      if (sinceMs !== null || untilMs !== null) {
        var ms = getItemDateMs(item);
        if (sinceMs !== null && ms < sinceMs) return false;
        if (untilMs !== null && ms > untilMs) return false;
      }
      if (!q) return true;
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

  function getInboxRawApprovedItemsPayload() {
    var out = [];
    inboxRawSelections.forEach(function (sel, id) {
      var attIndices = [];
      sel.attIndices.forEach(function (idx) { attIndices.push(idx); });
      if (sel.includeBody || sel.includeHtml || attIndices.length > 0) {
        out.push({
          id: id,
          includeBody: Boolean(sel.includeBody),
          includeHtml: Boolean(sel.includeHtml),
          attachmentIndices: attIndices
        });
      }
    });
    return out;
  }

  function updateApproveButton() {
    if (requestKind === "inbox_raw") {
      var partsItems = getInboxRawApprovedItemsPayload();
      hiddenSelectedBadge.textContent = "";
      hiddenSelectedBadge.classList.add("hidden");
      approveBtn.textContent = "Approve (" + partsItems.length + ")";
      approveBtn.disabled = submitting || partsItems.length === 0;
      denyBtn.disabled = submitting;
      return;
    }

    var count = selectedIds.size;
    var visibleIds = new Set(getFilteredItems().map(function (it) { return it.id; }));
    var hiddenCount = 0;
    selectedIds.forEach(function (id) {
      if (!visibleIds.has(id)) hiddenCount++;
    });
    if (hiddenCount > 0) {
      hiddenSelectedBadge.textContent =
        "+" + hiddenCount + " hidden selected (will still be released if you approve)";
      hiddenSelectedBadge.classList.remove("hidden");
    } else {
      hiddenSelectedBadge.textContent = "";
      hiddenSelectedBadge.classList.add("hidden");
    }
    approveBtn.textContent = "Approve (" + count + ")";
    approveBtn.disabled = submitting || count === 0;
    denyBtn.disabled = submitting;
  }

  function appendHighlightedText(parent, rawText, profile, ctx, extraTerms) {
    if (!rawText) return 0;
    if (!anonymizerApi || !profile) {
      parent.appendChild(document.createTextNode(rawText));
      return 0;
    }
    var result = anonymizerApi.anonymizeText(rawText, profile, ctx, extraTerms);
    var spans = result.spans || [];
    if (spans.length === 0) {
      parent.appendChild(document.createTextNode(rawText));
      return 0;
    }
    var cursor = 0;
    for (var i = 0; i < spans.length; i++) {
      var sp = spans[i];
      if (sp.start > cursor) {
        parent.appendChild(document.createTextNode(rawText.slice(cursor, sp.start)));
      }
      var mark = document.createElement("mark");
      mark.className = "rc-pii-mark";
      mark.textContent = sp.placeholder;
      mark.title = sp.category;
      parent.appendChild(mark);
      cursor = sp.end;
    }
    if (cursor < rawText.length) {
      parent.appendChild(document.createTextNode(rawText.slice(cursor)));
    }
    return result.count || spans.length;
  }

  function renderPreviewHost(item, previewHost) {
    clearChildren(previewHost);
    var data = item.previewData;
    var shouldAnonymize =
      releaseMode === "markdown" && !unanonymizedIds.has(item.id);
    var ctx = anonymizerApi ? anonymizerApi.createAnonymizerContext() : null;
    var extraTerms = shouldAnonymize ? parseExtraTerms() : [];

    var headerRow = document.createElement("div");
    headerRow.className = "muted";
    headerRow.textContent = shouldAnonymize
      ? "Preview (anonymized Markdown — highlighted tokens will be redacted)"
      : "Preview (un-anonymized original content)";
    previewHost.appendChild(headerRow);

    if (data.textSource === "html_stripped") {
      var note = document.createElement("div");
      note.className = "muted";
      note.textContent = "Preview extracted from HTML (plain text only)";
      previewHost.appendChild(note);
    }

    var textNode = document.createElement("div");
    if (shouldAnonymize) {
      appendHighlightedText(
        textNode,
        data.text || "(Empty message body)",
        effectiveProfile,
        ctx,
        extraTerms
      );
    } else {
      textNode.textContent = data.text || "(Empty message body)";
    }
    previewHost.appendChild(textNode);

    if (Array.isArray(data.attachments) && data.attachments.length > 0) {
      var ul = document.createElement("ul");
      ul.className = "att-list";
      data.attachments.forEach(function (att) {
        var li = document.createElement("li");
        var status = att.markdown_status ? " · " + att.markdown_status : "";
        li.textContent =
          att.filename + " (" + att.content_type + ", " + formatBytes(att.size) + status + ")";
        ul.appendChild(li);
      });
      previewHost.appendChild(ul);
    }
  }

  function refreshOpenPreviews() {
    var hosts = itemsContainer.querySelectorAll(".preview-box");
    hosts.forEach(function (host) {
      var id = host.getAttribute("data-item-id");
      if (!id || host.classList.contains("hidden")) return;
      for (var i = 0; i < loadedItems.length; i++) {
        if (loadedItems[i].id === id && loadedItems[i].previewData) {
          renderPreviewHost(loadedItems[i], host);
          break;
        }
      }
    });
  }

  async function loadPreview(item, btn, previewHost) {
    if (item.decryptError) return;
    if (!previewHost.classList.contains("hidden")) {
      item.previewOpen = false;
      previewHost.classList.add("hidden");
      btn.textContent = "Preview";
      return;
    }
    if (item.previewData) {
      item.previewOpen = true;
      renderPreviewHost(item, previewHost);
      previewHost.classList.remove("hidden");
      btn.textContent = "Hide preview";
      return;
    }
    if (!sessionToken || !privateKey) {
      promptReunlock("Session expired — unlock again to load previews. Your selections are preserved.");
      return;
    }

    btn.disabled = true;
    try {
      var res = await fetch("/api/items/" + encodeURIComponent(item.id) + "/body", {
        headers: { Authorization: "Bearer " + sessionToken }
      });
      if (res.status === 401) {
        promptReunlock("Session expired — unlock again to continue. Your selections are preserved.");
        btn.disabled = false;
        return;
      }
      if (!res.ok) {
        var errBody = await res.json().catch(function () { return {}; });
        setBanner(reviewStatus, errBody.error || "Failed to load preview.", "banner-err");
        btn.disabled = false;
        return;
      }
      var data = await res.json();
      var keyRaw = itemKeys.get(item.id);
      if (!keyRaw) {
        keyRaw = await cryptoApi.unwrapItemKey(privateKey, data.wrappedKey);
        itemKeys.set(item.id, keyRaw);
      }
      var content = await cryptoApi.decryptVaultBody(keyRaw, item.id, data.body);
      var rawMd = typeof content.markdown === "string" ? content.markdown : "";
      var rawText = content.text || "";
      var rawHtml = content.html || "";
      var previewText = rawMd || rawText;
      var textSource = rawMd ? "markdown" : "plain";
      if (!previewText.trim() && rawHtml.trim().length > 0) {
        previewText = cryptoApi.stripHtmlToText(rawHtml, 65536);
        textSource = "html_stripped";
      } else if (!rawMd && rawText.trim().length < 200 && rawHtml.trim().length > 0) {
        previewText = cryptoApi.stripHtmlToText(rawHtml, 65536);
        textSource = "html_stripped";
      }

      item.previewData = {
        text: previewText || null,
        textSource: textSource,
        attachments: Array.isArray(content.attachments) ? content.attachments : []
      };
      item.previewOpen = true;
      renderPreviewHost(item, previewHost);
      previewHost.classList.remove("hidden");
      btn.textContent = "Hide preview";
    } catch (err) {
      setBanner(reviewStatus, "Preview decryption failed: " + (err && err.message ? err.message : "error"), "banner-err");
    } finally {
      btn.disabled = false;
    }
  }

  function renderInboxRawItems() {
    clearChildren(itemsContainer);
    if (loadedItems.length === 0) {
      var empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "No requested inbox items.";
      itemsContainer.appendChild(empty);
      updateApproveButton();
      return;
    }

    loadedItems.forEach(function (item) {
      var row = document.createElement("div");
      row.className = item.deleted ? "item-row item-row-deleted" : "item-row";

      var subj = document.createElement("div");
      subj.className = "item-subject";
      if (item.deleted) {
        subj.textContent = "Item deleted since request was created (" + item.id + ")";
        row.appendChild(subj);
        itemsContainer.appendChild(row);
        return;
      }

      subj.textContent = item.subject || "(no subject)";
      var meta = document.createElement("div");
      meta.className = "item-meta";
      var dateLabel = item.date ? item.date.slice(0, 10) : "";
      meta.textContent = [item.kind === "document" ? "DOC" : "EMAIL", item.sender || "", dateLabel]
        .filter(Boolean)
        .join(" · ");
      row.appendChild(subj);
      row.appendChild(meta);

      if (Array.isArray(item.tags) && item.tags.length > 0) {
        var badges = document.createElement("div");
        badges.className = "badges";
        item.tags.forEach(function (t) {
          var b = document.createElement("span");
          b.className = "badge";
          b.textContent = t;
          badges.appendChild(b);
        });
        row.appendChild(badges);
      }

      var sel = inboxRawSelections.get(item.id);
      if (!sel) {
        sel = { includeBody: false, includeHtml: false, attIndices: new Set() };
        inboxRawSelections.set(item.id, sel);
      }

      var partsList = document.createElement("div");
      partsList.className = "rc-raw-parts-list";

      if (item.hasText) {
        var bodyLabel = document.createElement("label");
        bodyLabel.className = "toggle-label";
        var bodyCb = document.createElement("input");
        bodyCb.type = "checkbox";
        bodyCb.checked = sel.includeBody;
        bodyCb.addEventListener("change", function () {
          sel.includeBody = bodyCb.checked;
          updateApproveButton();
        });
        bodyLabel.appendChild(bodyCb);
        bodyLabel.appendChild(document.createTextNode("Un-anonymized text / Markdown"));
        partsList.appendChild(bodyLabel);
      }

      if (item.hasHtml) {
        var htmlLabel = document.createElement("label");
        htmlLabel.className = "toggle-label";
        var htmlCb = document.createElement("input");
        htmlCb.type = "checkbox";
        htmlCb.checked = sel.includeHtml;
        htmlCb.addEventListener("change", function () {
          sel.includeHtml = htmlCb.checked;
          updateApproveButton();
        });
        htmlLabel.appendChild(htmlCb);
        htmlLabel.appendChild(document.createTextNode("Raw HTML"));
        partsList.appendChild(htmlLabel);
      }

      (item.attachments || []).forEach(function (att) {
        var attLabel = document.createElement("label");
        attLabel.className = "toggle-label";
        var attCb = document.createElement("input");
        attCb.type = "checkbox";
        attCb.checked = sel.attIndices.has(att.index);
        attCb.addEventListener("change", function () {
          if (attCb.checked) sel.attIndices.add(att.index);
          else sel.attIndices.delete(att.index);
          updateApproveButton();
        });
        var st = att.markdown_status ? " · " + att.markdown_status : "";
        attLabel.appendChild(attCb);
        attLabel.appendChild(
          document.createTextNode(
            "Attachment: " + att.filename + " (" + att.content_type + ", " + formatBytes(att.size) + st + ")"
          )
        );
        partsList.appendChild(attLabel);
      });

      row.appendChild(partsList);
      itemsContainer.appendChild(row);
    });

    loadOlderBtn.classList.add("hidden");
    updateApproveButton();
  }

  function renderVaultItems() {
    clearChildren(itemsContainer);
    if (requestSince || requestUntil) {
      dateRangeBar.classList.remove("hidden");
      dateRangePill.textContent =
        "Requested range: " + (requestSince || "…") + " → " + (requestUntil || "…");
      dateRangeNote.textContent = dateFilterActive
        ? "Filtered within the newest " + loadedItems.length + " loaded vault items — click Load older to check earlier imports."
        : "Date filter cleared — showing all loaded vault items.";
      clearDateFilterBtn.classList.toggle("hidden", !dateFilterActive);
    } else {
      dateRangeBar.classList.add("hidden");
    }

    extraTermsBar.classList.toggle("hidden", releaseMode !== "markdown");

    var visible = getFilteredItems();

    if (visible.length === 0) {
      var empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = loadedItems.length === 0
        ? "No matching vault items."
        : "No loaded items match your filter.";
      itemsContainer.appendChild(empty);
    }

    visible.forEach(function (item) {
      var row = document.createElement("div");
      row.className = "item-row";

      var head = document.createElement("div");
      head.className = "item-head";

      var cb = document.createElement("input");
      cb.type = "checkbox";
      cb.disabled = Boolean(item.decryptError);
      cb.checked = !item.decryptError && selectedIds.has(item.id);
      cb.addEventListener("change", function () {
        if (item.decryptError) return;
        if (cb.checked) selectedIds.add(item.id);
        else selectedIds.delete(item.id);
        updateApproveButton();
      });

      var main = document.createElement("div");
      main.className = "item-main";

      var subj = document.createElement("div");
      subj.className = "item-subject";
      subj.textContent = item.summary.subject || "(no subject)";

      var meta = document.createElement("div");
      meta.className = "item-meta";
      var senderLabel = item.summary.forwarded_from || item.summary.from || "";
      var dateLabel = item.summary.date ? item.summary.date.slice(0, 10) : "";
      meta.textContent = [item.summary.kind === "document" ? "DOC" : "", senderLabel, dateLabel]
        .filter(Boolean)
        .join(" · ");

      var badges = document.createElement("div");
      badges.className = "badges";
      (item.tags || []).forEach(function (t) {
        var b = document.createElement("span");
        b.className = "badge";
        b.textContent = t;
        badges.appendChild(b);
      });
      if (!matchesRequestTags(item.tags || [])) {
        var off = document.createElement("span");
        off.className = "badge badge-offtag";
        off.textContent = "off-tag";
        badges.appendChild(off);
      }

      main.appendChild(subj);
      main.appendChild(meta);
      var atts = item.summary.attachments || [];
      if (atts.length > 0) {
        var attSummary = document.createElement("div");
        attSummary.className = "item-meta";
        attSummary.textContent = atts
          .map(function (a) { return a.filename + " (" + formatBytes(a.size) + ")"; })
          .join(", ");
        main.appendChild(attSummary);
      }
      main.appendChild(badges);

      if (!item.decryptError && releaseMode === "markdown") {
        var optOutWrap = document.createElement("label");
        optOutWrap.className = "toggle-label rc-optout-label";
        var optOutCb = document.createElement("input");
        optOutCb.type = "checkbox";
        optOutCb.checked = unanonymizedIds.has(item.id);
        optOutCb.addEventListener("change", function () {
          if (optOutCb.checked) unanonymizedIds.add(item.id);
          else unanonymizedIds.delete(item.id);
          refreshOpenPreviews();
        });
        optOutWrap.appendChild(optOutCb);
        optOutWrap.appendChild(document.createTextNode("Do not anonymize this item"));
        main.appendChild(optOutWrap);
      }

      head.appendChild(cb);
      head.appendChild(main);
      row.appendChild(head);

      if (!item.decryptError) {
        var previewBtn = document.createElement("button");
        previewBtn.type = "button";
        previewBtn.className = "small";
        previewBtn.textContent = item.previewOpen && item.previewData ? "Hide preview" : "Preview";

        var previewHost = document.createElement("div");
        previewHost.setAttribute("data-item-id", item.id);
        if (item.previewOpen && item.previewData) {
          previewHost.className = "preview-box";
          renderPreviewHost(item, previewHost);
        } else {
          previewHost.className = "preview-box hidden";
        }
        previewBtn.addEventListener("click", function () {
          loadPreview(item, previewBtn, previewHost);
        });

        head.appendChild(previewBtn);
        row.appendChild(previewHost);
      }

      itemsContainer.appendChild(row);
    });

    if (nextBefore) {
      loadOlderBtn.classList.remove("hidden");
    } else {
      loadOlderBtn.classList.add("hidden");
    }
    updateApproveButton();
  }

  function renderItems() {
    if (requestKind === "inbox_raw") {
      renderInboxRawItems();
    } else {
      renderVaultItems();
    }
  }

  async function fetchApprovePage(append) {
    if (!sessionToken) return;
    var qs = [];
    if (showingAll) qs.push("all=1");
    if (append && nextBefore) qs.push("before=" + encodeURIComponent(nextBefore));
    var url = "/api/approve/" + encodeURIComponent(requestId) + (qs.length ? "?" + qs.join("&") : "");

    var res = await fetch(url, {
      headers: { Authorization: "Bearer " + sessionToken }
    });
    if (res.status === 401) {
      promptReunlock("Session expired — unlock again to continue. Your selections are preserved.");
      return;
    }
    if (res.status === 404 || res.status === 410) {
      wipeSensitiveState();
      setBanner(
        doneStatus,
        res.status === 404
          ? "This access request was not found."
          : "This access request has expired or was already resolved.",
        "banner-warn"
      );
      doneSection.classList.remove("hidden");
      return;
    }
    if (!res.ok) {
      var errBody = await res.json().catch(function () { return {}; });
      setBanner(reviewStatus, errBody.error || "Failed to load request.", "banner-err");
      return;
    }

    var data = await res.json();
    requestKind = data.kind === "inbox_raw" ? "inbox_raw" : "vault";
    reqHeading.textContent = "Agent: " + data.agentId;
    reqReason.textContent = data.reason;

    if (requestKind === "inbox_raw") {
      // Skip RSA private-key unwrapping completely for inbox_raw requests.
      pendingWrapKey = null;
      pendingWrappedPriv = null;
      reqTitle.textContent = "Raw Inbox Access Request";
      reqTags.textContent = (data.items || []).length + " requested inbox item(s)";
      inboxRawWarn.classList.remove("hidden");
      rawModePanel.classList.add("hidden");
      dateRangeBar.classList.add("hidden");
      extraTermsBar.classList.add("hidden");
      vaultControls.classList.add("hidden");
      loadedItems = Array.isArray(data.items) ? data.items : [];
      nextBefore = null;
      unlockSection.classList.add("hidden");
      reviewSection.classList.remove("hidden");
      stickyBar.classList.remove("hidden");
      reviewStatus.classList.add("hidden");
      renderInboxRawItems();
      return;
    }

    // kind === "vault"
    if (!privateKey && pendingWrapKey && pendingWrappedPriv) {
      privateKey = await cryptoApi.unwrapVaultPrivateKey(
        pendingWrapKey,
        pendingWrappedPriv
      );
      pendingWrapKey = null;
      pendingWrappedPriv = null;
    }
    reqTitle.textContent = "Vault Access Request";
    inboxRawWarn.classList.add("hidden");
    vaultControls.classList.remove("hidden");

    requestTagList = Array.isArray(data.tags) ? data.tags : [];
    requestRaw = Boolean(data.raw);
    if (!vaultStateInitialized) {
      releaseMode = "markdown";
      modeMarkdownRadio.checked = true;
      modeRawRadio.checked = false;
      requestSince = data.since || null;
      requestUntil = data.until || null;
      dateFilterActive = Boolean(requestSince || requestUntil);
      if (anonymizerApi && data.anonymizerProfile) {
        effectiveProfile = anonymizerApi.buildEffectiveProfile(
          data.anonymizerProfile,
          data.autoSeededEmails || []
        );
      }
      vaultStateInitialized = true;
    }
    if (!append) {
      loadedItems = [];
    }
    rawModePanel.classList.toggle("hidden", !requestRaw);

    reqTags.textContent = requestTagList.length > 0
      ? "Requested tags: " + requestTagList.join(", ")
      : "Requested tags: entire vault";

    var existingIds = new Set(loadedItems.map(function (it) { return it.id; }));
    for (var i = 0; i < data.items.length; i++) {
      var raw = data.items[i];
      if (existingIds.has(raw.id)) continue;
      try {
        var keyRaw = itemKeys.get(raw.id);
        if (!keyRaw) {
          keyRaw = await cryptoApi.unwrapItemKey(privateKey, raw.wrappedKey);
          itemKeys.set(raw.id, keyRaw);
        }
        var summary = await cryptoApi.decryptVaultSummary(keyRaw, raw.id, raw.summary);
        loadedItems.push({
          id: raw.id,
          tags: raw.tags || [],
          created_at: raw.created_at,
          summary: summary,
          previewData: null,
          previewOpen: false
        });
      } catch (err) {
        loadedItems.push({
          id: raw.id,
          tags: raw.tags || [],
          created_at: raw.created_at,
          decryptError: true,
          summary: {
            subject: "[Decryption failed — summary corrupted]",
            from: "",
            forwarded_from: null,
            date: "",
            attachments: []
          },
          previewData: null,
          previewOpen: false
        });
      }
    }

    nextBefore = data.next_before || null;
    unlockSection.classList.add("hidden");
    reviewSection.classList.remove("hidden");
    stickyBar.classList.remove("hidden");
    reviewStatus.classList.add("hidden");
    renderVaultItems();
  }

  async function submitDecision(decision) {
    if (submitting) return;
    if (!sessionToken) {
      promptReunlock("Session expired — unlock again to submit. Your selections are preserved.");
      return;
    }

    var body = { decision: decision };
    if (decision === "approve") {
      if (requestKind === "inbox_raw") {
        var partsPayload = getInboxRawApprovedItemsPayload();
        if (partsPayload.length === 0) return;
        body.items = partsPayload;
      } else {
        if (!privateKey || selectedIds.size === 0) return;
        body.releaseMode = releaseMode;
        if (releaseMode === "markdown") {
          var terms = parseExtraTerms();
          if (terms.length > 0) body.extraTerms = terms;
        }
        var list = [];
        selectedIds.forEach(function (id) {
          var keyRaw = itemKeys.get(id);
          if (keyRaw) {
            list.push({
              id: id,
              itemKey: cryptoApi.toBase64Url(keyRaw),
              anonymize: !unanonymizedIds.has(id)
            });
          }
        });
        body.items = list;
      }
    }

    submitting = true;
    updateApproveButton();
    setBanner(
      reviewStatus,
      decision === "approve" ? "Submitting approval..." : "Submitting denial...",
      "banner-warn"
    );

    try {
      var res = await fetch("/api/approve/" + encodeURIComponent(requestId), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer " + sessionToken
        },
        body: JSON.stringify(body)
      });

      if (res.status === 401) {
        submitting = false;
        updateApproveButton();
        promptReunlock("Session expired — unlock again to submit. Your selections are preserved.");
        return;
      }

      var data = await res.json().catch(function () { return {}; });
      if (!res.ok) {
        submitting = false;
        updateApproveButton();
        var msg = data.error || ("Decision failed (HTTP " + res.status + ")");
        if (data.traceId) msg += " [traceId: " + data.traceId + "]";
        setBanner(reviewStatus, msg, "banner-err");
        return;
      }

      var approvedCount = data.itemCount || 0;
      wipeSensitiveState();
      setBanner(
        doneStatus,
        decision === "approve"
          ? "Approved and released " + approvedCount + " item(s). Sensitive data cleared from this page."
          : "Request denied. Sensitive data cleared from this page.",
        "banner-ok"
      );
      doneSection.classList.remove("hidden");
    } catch (err) {
      submitting = false;
      updateApproveButton();
      setBanner(reviewStatus, "Network error: " + (err && err.message ? err.message : "unknown"), "banner-err");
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
    setBanner(unlockStatus, "Unlocking (600,000 PBKDF2 iterations)...", "banner-warn");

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
      pendingWrapKey = derived.wrapKey;
      pendingWrappedPriv = verifyData.wrapped_private_key_json;
      passInput.value = "";
      unlockStatus.classList.add("hidden");

      if (loadedItems.length > 0) {
        if (requestKind === "vault" && !privateKey && pendingWrapKey && pendingWrappedPriv) {
          privateKey = await cryptoApi.unwrapVaultPrivateKey(
            pendingWrapKey,
            pendingWrappedPriv
          );
        }
        pendingWrapKey = null;
        pendingWrappedPriv = null;
        unlockSection.classList.add("hidden");
        reviewSection.classList.remove("hidden");
        stickyBar.classList.remove("hidden");
        renderItems();
      } else {
        await fetchApprovePage(false);
      }
    } catch (err) {
      setBanner(unlockStatus, "Unlock error: " + (err && err.message ? err.message : "unknown"), "banner-err");
      unlockBtn.disabled = false;
    } finally {
      if (authKeyBytes) authKeyBytes.fill(0);
    }
  });

  function onReleaseModeChange() {
    releaseMode = modeRawRadio.checked ? "raw" : "markdown";
    extraTermsBar.classList.toggle("hidden", releaseMode !== "markdown");
    renderVaultItems();
  }

  modeMarkdownRadio.addEventListener("change", onReleaseModeChange);
  modeRawRadio.addEventListener("change", onReleaseModeChange);
  clearDateFilterBtn.addEventListener("click", function () {
    dateFilterActive = false;
    renderVaultItems();
  });
  extraTermsInput.addEventListener("input", refreshOpenPreviews);
  searchInput.addEventListener("input", renderItems);
  showAllToggle.addEventListener("change", function () {
    showingAll = showAllToggle.checked;
    fetchApprovePage(false);
  });
  selectAllBtn.addEventListener("click", function () {
    getFilteredItems().forEach(function (it) {
      if (!it.decryptError) selectedIds.add(it.id);
    });
    renderVaultItems();
  });
  clearBtn.addEventListener("click", function () {
    getFilteredItems().forEach(function (it) { selectedIds.delete(it.id); });
    renderVaultItems();
  });
  loadOlderBtn.addEventListener("click", function () {
    fetchApprovePage(true);
  });
  approveBtn.addEventListener("click", function () {
    submitDecision("approve");
  });
  denyBtn.addEventListener("click", function () {
    submitDecision("deny");
  });
})();
`;
