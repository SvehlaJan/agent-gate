export const APPROVE_JS = `(function () {
  "use strict";

  var cryptoApi = window.AgentGateCrypto;
  var pathParts = window.location.pathname.split("/").filter(Boolean);
  var requestId = pathParts.length >= 2 ? decodeURIComponent(pathParts[1]) : "";

  var unlockSection = document.getElementById("unlock-section");
  var unlockForm = document.getElementById("unlock-form");
  var passInput = document.getElementById("passphrase");
  var unlockBtn = document.getElementById("unlock-submit");
  var unlockStatus = document.getElementById("unlock-status");

  var reviewSection = document.getElementById("review-section");
  var reqHeading = document.getElementById("req-heading");
  var reqTags = document.getElementById("req-tags");
  var reqReason = document.getElementById("req-reason");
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
  var privateKey = null;
  var requestTagList = [];
  var loadedItems = [];
  var selectedIds = new Set();
  var itemKeys = new Map();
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
    itemKeys.forEach(function (buf) {
      if (buf && typeof buf.fill === "function") buf.fill(0);
    });
    itemKeys.clear();
    selectedIds.clear();
    loadedItems = [];
    sessionToken = null;
    privateKey = null;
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

  function matchesRequestTags(tags) {
    if (requestTagList.length === 0) return true;
    for (var i = 0; i < tags.length; i++) {
      if (requestTagList.indexOf(tags[i]) !== -1) return true;
    }
    return false;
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

  function updateApproveButton() {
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

  function renderPreviewHost(item, previewHost) {
    clearChildren(previewHost);
    var data = item.previewData;
    if (data.textSource === "html_stripped") {
      var note = document.createElement("div");
      note.className = "muted";
      note.textContent = "Preview extracted from HTML (plain text only)";
      previewHost.appendChild(note);
    }
    var textNode = document.createElement("div");
    textNode.textContent = data.text || "(Empty message body)";
    previewHost.appendChild(textNode);

    if (Array.isArray(data.attachments) && data.attachments.length > 0) {
      var ul = document.createElement("ul");
      ul.className = "att-list";
      data.attachments.forEach(function (att) {
        var li = document.createElement("li");
        li.textContent = att.filename + " (" + att.content_type + ", " + formatBytes(att.size) + ")";
        ul.appendChild(li);
      });
      previewHost.appendChild(ul);
    }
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
      var rawText = content.text || "";
      var rawHtml = content.html || "";
      var previewText = rawText;
      var textSource = "plain";
      if (rawText.trim().length < 200 && rawHtml.trim().length > 0) {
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

  function renderItems() {
    clearChildren(itemsContainer);
    var visible = getFilteredItems();

    if (visible.length === 0) {
      var empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = loadedItems.length === 0
        ? "No matching vault items."
        : "No loaded items match your search filter.";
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
      meta.textContent = [senderLabel, dateLabel].filter(Boolean).join(" · ");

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

      var atts = item.summary.attachments || [];
      if (atts.length > 0) {
        var attSummary = document.createElement("div");
        attSummary.className = "item-meta";
        attSummary.textContent = atts
          .map(function (a) { return a.filename + " (" + formatBytes(a.size) + ")"; })
          .join(", ");
        main.appendChild(subj);
        main.appendChild(meta);
        main.appendChild(attSummary);
      } else {
        main.appendChild(subj);
        main.appendChild(meta);
      }
      main.appendChild(badges);

      head.appendChild(cb);
      head.appendChild(main);
      row.appendChild(head);

      if (!item.decryptError) {
        var previewBtn = document.createElement("button");
        previewBtn.type = "button";
        previewBtn.className = "small";
        previewBtn.textContent = item.previewOpen && item.previewData ? "Hide preview" : "Preview";

        var previewHost = document.createElement("div");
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

  async function fetchApprovePage(append) {
    if (!sessionToken || !privateKey) return;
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
    requestTagList = Array.isArray(data.tags) ? data.tags : [];
    reqHeading.textContent = "Agent: " + data.agentId;
    reqTags.textContent = requestTagList.length > 0
      ? "Requested tags: " + requestTagList.join(", ")
      : "Requested tags: entire vault";
    reqReason.textContent = data.reason;

    if (!append) {
      loadedItems = [];
    }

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
    renderItems();
  }

  async function submitDecision(decision) {
    if (submitting) return;
    if (!sessionToken || !privateKey) {
      promptReunlock("Session expired — unlock again to submit. Your selections are preserved.");
      return;
    }
    if (decision === "approve" && selectedIds.size === 0) {
      return;
    }

    submitting = true;
    updateApproveButton();
    setBanner(reviewStatus, decision === "approve" ? "Submitting approval..." : "Submitting denial...", "banner-warn");

    try {
      var body = { decision: decision };
      if (decision === "approve") {
        var list = [];
        selectedIds.forEach(function (id) {
          var keyRaw = itemKeys.get(id);
          if (keyRaw) {
            list.push({ id: id, itemKey: cryptoApi.toBase64Url(keyRaw) });
          }
        });
        body.items = list;
      }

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

      if (loadedItems.length > 0) {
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

  searchInput.addEventListener("input", renderItems);
  showAllToggle.addEventListener("change", function () {
    showingAll = showAllToggle.checked;
    fetchApprovePage(false);
  });
  selectAllBtn.addEventListener("click", function () {
    getFilteredItems().forEach(function (it) {
      if (!it.decryptError) selectedIds.add(it.id);
    });
    renderItems();
  });
  clearBtn.addEventListener("click", function () {
    getFilteredItems().forEach(function (it) { selectedIds.delete(it.id); });
    renderItems();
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
