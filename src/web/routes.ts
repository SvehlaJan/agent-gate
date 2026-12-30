import { validateAnonymizerProfile } from "../anonymizer";
import { ANONYMIZER_JS } from "../assets/anonymizer-js";
import { APPROVE_JS } from "../assets/approve-js";
import { CRYPTO_JS } from "../assets/crypto-js";
import { ITEMS_JS } from "../assets/items-js";
import { SETUP_JS } from "../assets/setup-js";
import { APP_CSS } from "../assets/styles";
import { type BlobStore, R2BlobStore } from "../blobs";
import { LIMITS, parseConfig } from "../config";
import {
  fromBase64Url,
  importAesKey,
  openInboxBody,
  openVaultBody,
  openVaultSummary,
  sealAnonymizerProfile,
  sha256Base64Url,
  sha256TimingSafeEqual,
  signSessionToken,
  validateSetupPayload,
} from "../crypto";
import { parseStrictIso8601 } from "../date";
import { type ImportEmlParams, importRawEml } from "../email";
import { importDocument } from "../ingest/document";
import { sanitizeAttachmentFilename } from "../ingest/forward";
import {
  type ToMarkdownFn,
  createWorkersAiToMarkdown,
  resolveDocumentContentType,
} from "../ingest/markdown";
import type { GateDO } from "../gate-do";
import { computeIpTag, logEvent } from "../log";
import {
  anonymizeFullItem,
  buildDecryptedInboxPreview,
  loadAnonymizerProfile,
  resolvePrimaryMarkdown,
  resolveRawSender,
} from "../release";
import { sendThrottledErrorAlert } from "../telegram";
import type {
  AppConfig,
  CanonicalAttachment,
  Collection,
  CommitReleaseItem,
  DownloadableSpec,
  Env,
  InboxRawRequestParams,
  ItemContent,
  ItemDeleteInfo,
  ItemKind,
  ItemMetadata,
  ReleaseMode,
  SealedBodyEnvelope,
  SealedPayload,
  SealedSummaryEnvelope,
} from "../types";
import {
  assetResponse,
  checkMutatingOriginAndContentType,
  getClientIpBucket,
  jsonErr,
  jsonOk,
  readJsonBodyLimited,
  readRawBodyLimited,
  renderHtmlPage,
  verifyBearerSession,
} from "./http";

const SETUP_PAGE_BODY = `
<main class="rc-page">
  <div class="rc-auth-center">
    <div class="rc-auth-card">
      <div class="rc-auth-head">
        <div class="rc-brand"><span class="rc-glyph">◈</span>agent-gate <span class="rc-mono muted">/ setup</span></div>
      </div>
      <div class="rc-auth-body">
        <div id="setup-status" class="banner hidden" role="status"></div>
        <section id="setup-token-card">
          <label for="setup-token">Setup Token (temporary)</label>
          <input id="setup-token" class="rc-input-field" type="password" autocomplete="off" data-1p-ignore placeholder="Paste SETUP_TOKEN">
          <p class="muted">Enter this outside your password manager entry. It will not be saved as your vault passphrase.</p>
        </section>
        <form id="setup-form">
          <label for="username">Username</label>
          <input id="username" class="rc-input-field" name="username" type="text" value="gate" readonly autocomplete="username">
          <label for="passphrase">Vault Passphrase</label>
          <input id="passphrase" class="rc-input-field" name="password" type="password" autocomplete="new-password" required placeholder="Generate with your password manager">
          <button id="setup-submit" type="submit" class="primary rc-btn-lg">Generate &amp; Save Vault Key</button>
        </form>
      </div>
    </div>
  </div>
</main>`;

const APPROVE_PAGE_BODY = `
<main class="rc-page rc-approve-pad">
  <section id="unlock-section" class="rc-auth-center">
    <div class="rc-auth-card">
      <div class="rc-auth-head">
        <div class="rc-brand"><span class="rc-glyph">◈</span>agent-gate <span class="rc-mono muted">/ approve</span></div>
      </div>
      <div class="rc-auth-body">
        <div id="unlock-status" class="banner hidden" role="status"></div>
        <form id="unlock-form">
          <label for="username">Username</label>
          <input id="username" class="rc-input-field" name="username" type="text" value="gate" readonly autocomplete="username">
          <label for="passphrase">Vault Passphrase</label>
          <input id="passphrase" class="rc-input-field" name="password" type="password" autocomplete="current-password" required placeholder="Unlock with your password manager">
          <button id="unlock-submit" type="submit" class="primary rc-btn-lg">Unlock Vault</button>
        </form>
      </div>
    </div>
  </section>

  <section id="review-section" class="rc-window rc-window-narrow hidden">
    <div class="rc-approve-head">
      <div class="rc-brand"><span class="rc-glyph">◈</span><span id="req-title">Access Request</span> <span id="req-heading" class="rc-tag rc-mono"></span></div>
      <div id="req-tags" class="rc-mono muted"></div>
    </div>
    <div class="rc-approve-body">
      <div class="banner banner-warn">
        <strong>Untrusted agent-provided reason:</strong>
        <div id="req-reason" class="reason-box"></div>
        <div>Approved items are disclosed to the agent, its LLM provider, and its local transcripts.</div>
      </div>

      <div id="inbox-raw-warn" class="banner banner-err hidden">
        <strong>Raw inbox disclosure:</strong> Unchecked parts are withheld. Selected text, raw HTML, and attachments bypass anonymization.
      </div>

      <div id="raw-mode-panel" class="rc-raw-mode-panel hidden">
        <div class="banner banner-warn">
          <strong>Agent requested RAW un-anonymized files &amp; HTML.</strong> Choose how to release selected items:
        </div>
        <div class="rc-raw-mode-options">
          <label class="toggle-label">
            <input id="mode-markdown-radio" type="radio" name="release-mode" value="markdown" checked>
            Anonymized Markdown only (recommended)
          </label>
          <label class="toggle-label">
            <input id="mode-raw-radio" type="radio" name="release-mode" value="raw">
            Raw files &amp; HTML (discloses original PII)
          </label>
        </div>
      </div>

      <div id="date-range-bar" class="rc-date-range-bar hidden">
        <span id="date-range-pill" class="badge badge-offtag rc-mono"></span>
        <span id="date-range-note" class="muted"></span>
        <button id="clear-date-filter-btn" type="button" class="rc-btn-xs">Clear date filter / Show all</button>
      </div>

      <div id="extra-terms-bar" class="hidden">
        <label for="extra-terms-input">Extra terms to redact (this release only, comma or newline separated)</label>
        <textarea id="extra-terms-input" class="rc-input-field rc-textarea" rows="2" placeholder="Optional third-party names or identifiers"></textarea>
      </div>

      <div id="review-status" class="banner hidden" role="status"></div>

      <div id="vault-controls" class="controls">
        <input id="search-input" class="rc-input-field" type="search" placeholder="Filter loaded items (subject, sender, filename)">
        <label class="toggle-label">
          <input id="show-all-toggle" type="checkbox">
          Show all vault items
        </label>
        <button id="select-all-btn" type="button">Select All</button>
        <button id="clear-btn" type="button">Clear</button>
      </div>

      <div id="items-container"></div>
      <div class="controls">
        <button id="load-older-btn" type="button" class="hidden">Load older</button>
      </div>
    </div>
  </section>

  <section id="done-section" class="rc-auth-center hidden">
    <div class="rc-auth-card">
      <div class="rc-auth-body">
        <div id="done-status" class="banner" role="status"></div>
      </div>
    </div>
  </section>
</main>
<div id="sticky-bar" class="sticky-bar hidden">
  <div class="sticky-bar-stack">
    <div id="hidden-selected-badge" class="banner banner-warn hidden-selected-banner hidden" role="status"></div>
    <div class="sticky-bar-inner">
      <button id="deny-btn" type="button" class="danger rc-btn-lg">Deny</button>
      <button id="approve-btn" type="button" class="primary rc-btn-lg" disabled>Approve (0)</button>
    </div>
  </div>
</div>`;

const ITEMS_PAGE_BODY = `
<main class="rc-page rc-page-full">
  <section id="unlock-section" class="rc-auth-center">
    <div class="rc-auth-card">
      <div class="rc-auth-head">
        <div class="rc-brand"><span class="rc-glyph">◈</span>agent-gate <span class="rc-mono muted">/ items</span></div>
        <span class="rc-mono muted">ZK · RAM only</span>
      </div>
      <div class="rc-auth-body">
        <div id="unlock-status" class="banner hidden" role="status"></div>
        <form id="unlock-form">
          <label for="username">Username</label>
          <input id="username" class="rc-input-field" name="username" type="text" value="gate" readonly autocomplete="username">
          <label for="passphrase">Vault Passphrase</label>
          <input id="passphrase" class="rc-input-field" name="password" type="password" autocomplete="current-password" required placeholder="Unlock with your password manager">
          <button id="unlock-submit" type="submit" class="primary rc-btn-lg">Unlock</button>
        </form>
      </div>
    </div>
  </section>

  <section id="items-section" class="rc-window rc-window-full hidden">
    <div class="rc-cmd-bar">
      <div class="rc-cmd-search">
        <span class="rc-glyph" aria-hidden="true">◈</span>
        <input id="search-input" class="rc-cmd-input" type="search" placeholder="Search subject, sender, #tag, or filename…" aria-label="Search items">
        <kbd class="rc-kbd" aria-hidden="true">/</kbd>
      </div>
      <div class="rc-cmd-controls">
        <div id="collection-seg" class="rc-seg" role="group" aria-label="Collection">
          <button type="button" data-col="" class="active">All</button>
          <button type="button" data-col="inbox">Inbox</button>
          <button type="button" data-col="vault">Vault</button>
        </div>
        <select id="year-select" class="rc-btn" aria-label="Filter by year">
          <option value="">All yrs</option>
        </select>
        <button id="sort-toggle-btn" type="button" class="rc-btn">Orig ↓</button>
        <button id="refresh-btn" type="button" class="rc-btn">Refresh</button>
        <button id="privacy-btn" type="button" class="rc-btn">Privacy</button>
        <button id="import-btn" type="button" class="rc-btn">Import</button>
        <button id="load-all-btn" type="button" class="rc-btn">Load all</button>
        <button id="lock-btn" type="button" class="rc-btn">Lock</button>
      </div>
    </div>

    <div id="tag-chips" class="rc-chip-strip" role="group" aria-label="Tags"></div>

    <div id="pii-unconfigured-banner" class="rc-pii-banner hidden" role="status">
      <span>PII profile not set — only your forwarding email, cards, national IDs, and secrets are redacted.</span>
      <button id="pii-banner-btn" type="button" class="rc-btn-xs">Configure</button>
    </div>

    <div id="load-progress" class="rc-progress-wrap hidden" role="status">
      <span id="load-progress-label" class="rc-mono">Loading…</span>
      <div class="rc-progress-track"><div id="load-progress-fill" class="rc-progress-fill"></div></div>
      <button id="load-cancel-btn" type="button" class="rc-btn-xs">Cancel</button>
    </div>

    <div id="bulk-progress" class="rc-progress-wrap hidden" role="status" aria-live="polite">
      <span id="bulk-progress-spinner" class="rc-spinner" aria-hidden="true"></span>
      <span id="bulk-progress-label" class="rc-mono">Deleting…</span>
      <div class="rc-progress-track"><div id="bulk-progress-fill" class="rc-progress-fill"></div></div>
      <span id="bulk-progress-pct" class="rc-mono muted"></span>
      <button id="bulk-cancel-btn" type="button" class="rc-btn-xs">Cancel</button>
    </div>

    <div id="ops-status" class="banner rc-inline-status hidden" role="status"></div>

    <div class="rc-split">
      <div id="list-pane" class="rc-list-pane">
        <div id="list-toolbar" class="rc-list-toolbar">
          <label class="rc-select-all-label">
            <input id="select-all-cb" type="checkbox" aria-label="Select all visible items">
            <span id="list-toolbar-count" class="rc-mono">0 items</span>
          </label>
          <span id="list-toolbar-note" class="rc-mono muted hidden"></span>
        </div>
        <div id="items-container"></div>
        <div class="rc-list-footer">
          <button id="load-older-btn" type="button" class="hidden">Load older</button>
        </div>
      </div>
      <div id="inspector-pane" class="rc-inspector-pane">
        <button id="mobile-back-btn" type="button" class="rc-mobile-back">← Back to list</button>
        <div id="inspector-content" class="rc-insp-empty">Select an item to inspect</div>
      </div>
    </div>

    <footer class="rc-bottom-bar">
      <button id="ks-toggle-btn" type="button" class="rc-ks-btn rc-ks-on">
        <span class="rc-ks-dot" aria-hidden="true"></span>
        <span id="ks-label">Agents ON</span>
      </button>
      <div id="bulk-bar" class="rc-bulk-bar hidden">
        <span id="bulk-count" class="rc-mono">0 selected</span>
        <input id="bulk-tag-input" class="rc-input-field rc-bulk-input" type="text" placeholder="tag…" aria-label="Bulk tag">
        <button id="bulk-add-btn" type="button" class="rc-btn-xs">+ Add</button>
        <button id="bulk-rem-btn" type="button" class="rc-btn-xs">− Rem</button>
        <button id="bulk-del-btn" type="button" class="rc-btn-xs danger-solid">Delete</button>
        <button id="bulk-clear-btn" type="button" class="rc-btn-xs">Clear</button>
      </div>
      <div id="shortcut-hints" class="rc-hints">
        <span class="rc-hint"><kbd class="rc-kbd">j/k</kbd> Move</span>
        <span class="rc-hint"><kbd class="rc-kbd">X</kbd>/<kbd class="rc-kbd">⇧Click</kbd> Select</span>
        <span class="rc-hint"><kbd class="rc-kbd">⌘A</kbd> All</span>
        <span class="rc-hint"><kbd class="rc-kbd">E</kbd> Edit</span>
        <span class="rc-hint"><kbd class="rc-kbd">R</kbd> Refresh</span>
        <span class="rc-hint"><kbd class="rc-kbd">P</kbd> Privacy</span>
        <span class="rc-hint"><kbd class="rc-kbd">I</kbd> Import</span>
        <span class="rc-hint"><kbd class="rc-kbd">/</kbd> Search</span>
        <span class="rc-hint"><kbd class="rc-kbd">L</kbd> Lock</span>
      </div>
    </footer>
  </section>

  <div id="edit-modal-scrim" class="rc-modal-scrim hidden" role="dialog" aria-modal="true" aria-labelledby="edit-modal-title">
    <div class="rc-modal">
      <div class="rc-modal-head">
        <div>
          <div id="edit-modal-title" class="item-subject">Edit tags &amp; original date</div>
          <div id="edit-modal-subtitle" class="muted"></div>
        </div>
        <kbd class="rc-kbd" aria-hidden="true">Esc</kbd>
      </div>
      <form id="edit-form">
        <div class="rc-modal-body">
          <div id="edit-status" class="banner hidden" role="status"></div>
          <div>
            <label for="edit-tags-input">Tags (comma-separated, max 5)</label>
            <input id="edit-tags-input" class="rc-input-field" type="text" placeholder="tax, invoice">
          </div>
          <div>
            <label id="edit-date-label" for="edit-date-input">Original forwarded date (UTC)</label>
            <input id="edit-date-input" class="rc-input-field rc-mono" type="date">
            <div id="edit-date-note" class="muted rc-mono"></div>
          </div>
        </div>
        <div class="rc-modal-foot">
          <button id="edit-cancel-btn" type="button">Cancel</button>
          <button id="edit-save-btn" type="submit" class="primary">Save changes ↵</button>
        </div>
      </form>
    </div>
  </div>

  <div id="import-modal-scrim" class="rc-modal-scrim hidden" role="dialog" aria-modal="true" aria-labelledby="import-modal-title">
    <div class="rc-modal">
      <div class="rc-modal-head">
        <div>
          <div id="import-modal-title" class="item-subject">Import emails &amp; documents</div>
          <div class="muted">Upload .eml emails or standalone documents (PDF, Office, TXT/MD/CSV/ICS, images)</div>
        </div>
        <kbd class="rc-kbd" aria-hidden="true">Esc</kbd>
      </div>
      <div class="rc-modal-body">
        <div id="import-status" class="banner hidden" role="status"></div>
        <div>
          <label>Collection</label>
          <div id="import-col-seg" class="rc-seg" role="group" aria-label="Import collection">
            <button type="button" data-col="inbox" class="active">Inbox</button>
            <button type="button" data-col="vault">Vault</button>
          </div>
        </div>
        <div>
          <label for="import-tags-input">Tags for batch (comma-separated, max 5)</label>
          <input id="import-tags-input" class="rc-input-field" type="text" placeholder="alza, purchases">
        </div>
        <div id="import-title-wrap" class="hidden">
          <label for="import-title-input">Document title (optional, single document only)</label>
          <input id="import-title-input" class="rc-input-field" type="text" placeholder="Defaults to filename">
        </div>
        <div id="import-date-wrap" class="hidden">
          <label for="import-date-input">Document date (UTC, optional)</label>
          <input id="import-date-input" class="rc-input-field rc-mono" type="date">
        </div>
        <div id="import-dropzone" class="rc-dropzone">
          <div>Drop .eml files, documents, or a folder here</div>
          <div class="rc-dropzone-actions">
            <button id="import-files-btn" type="button" class="rc-btn">Choose files</button>
            <button id="import-folder-btn" type="button" class="rc-btn">Choose folder</button>
          </div>
          <input id="import-files-input" type="file" accept=".eml,message/rfc822,.pdf,.docx,.odt,.xlsx,.xlsm,.xlsb,.xls,.ods,.numbers,.csv,.txt,.md,.ics,.json,.xml,.html,.htm,.png,.jpg,.jpeg,.webp,.gif,.bmp,.svg" multiple class="hidden">
          <input id="import-folder-input" type="file" webkitdirectory multiple class="hidden">
        </div>
        <div id="import-queue-summary" class="rc-mono muted">No files selected.</div>
        <div id="import-progress-wrap" class="rc-import-progress hidden" role="status" aria-live="polite">
          <div class="rc-import-progress-head">
            <span id="import-spinner" class="rc-spinner hidden" aria-hidden="true"></span>
            <span id="import-current-file" class="rc-import-current rc-mono"></span>
            <span id="import-progress-pct" class="rc-mono muted">0%</span>
          </div>
          <div class="rc-progress-track"><div id="import-progress-fill" class="rc-progress-fill"></div></div>
          <div id="import-progress-label" class="rc-mono muted">0 / 0</div>
        </div>
        <div id="import-reauth-panel" class="rc-import-reauth hidden">
          <div class="banner banner-warn">Session expired — unlock to resume remaining files.</div>
          <form id="import-reauth-form">
            <input type="text" name="username" value="gate" readonly autocomplete="username" class="rc-input-field">
            <input id="import-reauth-pass" name="password" type="password" autocomplete="current-password" required placeholder="Vault passphrase" class="rc-input-field">
            <button id="import-reauth-btn" type="submit" class="primary">Unlock &amp; Resume</button>
          </form>
        </div>
        <div id="import-failures" class="rc-import-failures hidden"></div>
      </div>
      <div class="rc-modal-foot">
        <button id="import-close-btn" type="button">Close</button>
        <button id="import-start-btn" type="button" class="primary" disabled>Import</button>
      </div>
    </div>
  </div>

  <div id="privacy-modal-scrim" class="rc-modal-scrim hidden" role="dialog" aria-modal="true" aria-labelledby="privacy-modal-title">
    <div class="rc-modal rc-modal-wide">
      <div class="rc-modal-head">
        <div>
          <div id="privacy-modal-title" class="item-subject">Personal PII Anonymizer</div>
          <div class="muted">Encrypted at rest with INBOX_KEY; applied to both inbox and vault Markdown releases.</div>
        </div>
        <kbd class="rc-kbd" aria-hidden="true">Esc</kbd>
      </div>
      <div class="rc-modal-body rc-modal-scroll">
        <div id="privacy-status" class="banner hidden" role="status"></div>
        <div id="privacy-stem-warn" class="banner banner-warn hidden" role="status"></div>
        <div>
          <label for="privacy-names">Names &amp; stems (one per line)</label>
          <textarea id="privacy-names" class="rc-input-field rc-textarea" rows="3" placeholder="Jan* Novák*"></textarea>
          <div class="muted">Multi-word stems allowed, e.g. Jan* Novák*. For fleeting vowels, add both Pavel and Pavl*.</div>
        </div>
        <div>
          <label for="privacy-emails">Emails (one per line)</label>
          <div id="privacy-auto-emails" class="rc-pii-chips"></div>
          <textarea id="privacy-emails" class="rc-input-field rc-textarea" rows="2" placeholder="me@example.com"></textarea>
          <div class="muted">Auto-seeded forwarding emails are shown above; +tag subaddresses match automatically.</div>
        </div>
        <div>
          <label for="privacy-phones">Phones (one per line)</label>
          <textarea id="privacy-phones" class="rc-input-field rc-textarea" rows="2" placeholder="+420 123 456 789"></textarea>
          <div class="muted">Format-agnostic with non-digit boundaries and generic +CC / 00CC prefix matching.</div>
        </div>
        <div>
          <label for="privacy-addresses">Addresses (one per line)</label>
          <textarea id="privacy-addresses" class="rc-input-field rc-textarea" rows="2" placeholder="Korunní 42*"></textarea>
        </div>
        <div>
          <label for="privacy-banks">Bank accounts &amp; IBANs (one per line)</label>
          <textarea id="privacy-banks" class="rc-input-field rc-textarea" rows="2" placeholder="19-2000145399/0800"></textarea>
          <div class="muted">CZ/SK domestic &harr; IBAN and PL IBAN &harr; 26-digit NRB twins match automatically.</div>
        </div>
        <div>
          <div class="rc-custom-head">
            <label>Custom rules (e.g. slashless RČ, personal IČO / DIČ / NIP)</label>
            <button id="privacy-add-custom-btn" type="button" class="rc-btn-xs">+ Add rule</button>
          </div>
          <div id="privacy-custom-rows" class="rc-custom-list"></div>
        </div>
        <div class="rc-pii-toggles">
          <label class="toggle-label"><input id="privacy-global-emails" type="checkbox"> Redact all emails</label>
          <label class="toggle-label"><input id="privacy-global-phones" type="checkbox"> Redact all phones</label>
          <label class="toggle-label"><input id="privacy-global-banks" type="checkbox"> Redact all bank accounts / IBANs</label>
        </div>
        <div class="rc-pii-scratchpad">
          <div class="rc-custom-head">
            <label for="privacy-test-input">Test Anonymizer</label>
            <span id="privacy-test-count" class="rc-tag rc-mono">0 matches</span>
          </div>
          <textarea id="privacy-test-input" class="rc-input-field rc-textarea" rows="3" placeholder="Paste sample text, URLs, card numbers, RČ, or PESEL to preview redactions…"></textarea>
          <div id="privacy-test-output" class="rc-pii-preview rc-mono"></div>
        </div>
      </div>
      <div class="rc-modal-foot">
        <button id="privacy-cancel-btn" type="button">Cancel</button>
        <button id="privacy-save-btn" type="button" class="primary">Save profile</button>
      </div>
    </div>
  </div>
</main>`;

const TAG_RE = /^[a-z0-9-]{1,32}$/;
const REQUEST_ID_RE = /^[A-Za-z0-9_-]{16,64}$/;
const PATCH_ITEM_ALLOWED_KEYS = new Set(["tags", "forwarded_date", "summary"]);
const SUMMARY_ALLOWED_KEYS = new Set(["iv", "ct"]);
const BULK_TAGS_ALLOWED_KEYS = new Set(["ids", "add", "remove"]);
const BULK_DELETE_ALLOWED_KEYS = new Set(["ids"]);
const DOC_META_ALLOWED_KEYS = new Set([
  "collection",
  "tags",
  "filename",
  "contentType",
  "title",
  "date",
]);
const metaUtf8Decoder = new TextDecoder("utf-8", { fatal: true });

function parseGateMetaHeader(
  rawHeader: string | null,
):
  | {
      ok: true;
      collection: Collection;
      tags: string[];
      filename: string;
      contentType: string;
      title?: string;
      date: string | null;
    }
  | { ok: false; message: string } {
  if (!rawHeader || rawHeader.trim().length === 0) {
    return { ok: false, message: "Missing X-Gate-Meta header" };
  }
  if (rawHeader.length > Math.ceil((LIMITS.X_GATE_META_MAX_BYTES * 4) / 3) + 4) {
    return { ok: false, message: "X-Gate-Meta header exceeds 4 KB limit" };
  }
  let decoded: string;
  try {
    const bytes = fromBase64Url(rawHeader.trim());
    if (bytes.byteLength === 0 || bytes.byteLength > LIMITS.X_GATE_META_MAX_BYTES) {
      return { ok: false, message: "X-Gate-Meta header exceeds 4 KB limit" };
    }
    decoded = metaUtf8Decoder.decode(bytes);
  } catch {
    return { ok: false, message: "X-Gate-Meta header must be valid base64url UTF-8 JSON" };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(decoded);
  } catch {
    return { ok: false, message: "X-Gate-Meta header contains malformed JSON" };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, message: "X-Gate-Meta must be a JSON object" };
  }
  const obj = parsed as Record<string, unknown>;
  for (const k of Object.keys(obj)) {
    if (!DOC_META_ALLOWED_KEYS.has(k)) {
      return { ok: false, message: "X-Gate-Meta contains unrecognized field" };
    }
  }

  if (obj.collection !== "inbox" && obj.collection !== "vault") {
    return { ok: false, message: "collection must be 'inbox' or 'vault'" };
  }

  let tags: string[] = [];
  if (obj.tags !== undefined) {
    const tRes = normalizeAndValidateTags(obj.tags, LIMITS.MAX_TAGS);
    if (!tRes.ok) return tRes;
    tags = tRes.tags;
  }

  if (typeof obj.filename !== "string" || obj.filename.trim().length === 0) {
    return { ok: false, message: "filename is required" };
  }
  if (obj.filename.length > LIMITS.MAX_FILENAME_CHARS) {
    return { ok: false, message: `filename exceeds ${LIMITS.MAX_FILENAME_CHARS} chars` };
  }
  const safeFilename = sanitizeAttachmentFilename(obj.filename, 0);

  if (obj.contentType !== undefined && typeof obj.contentType !== "string") {
    return { ok: false, message: "contentType must be a string" };
  }
  const mimeRes = resolveDocumentContentType(
    typeof obj.contentType === "string" ? obj.contentType : undefined,
    safeFilename,
  );
  if (!mimeRes.ok) {
    return { ok: false, message: mimeRes.message };
  }

  let title: string | undefined;
  if (obj.title !== undefined && obj.title !== null) {
    if (typeof obj.title !== "string") {
      return { ok: false, message: "title must be a string" };
    }
    const trimmed = obj.title.replace(/[\x00-\x1f\x7f]/g, "").trim();
    if (trimmed.length > LIMITS.MAX_SUBJECT_CHARS) {
      return { ok: false, message: `title exceeds ${LIMITS.MAX_SUBJECT_CHARS} chars` };
    }
    if (trimmed.length > 0) title = trimmed;
  }

  let date: string | null = null;
  if (obj.date !== undefined && obj.date !== null && obj.date !== "") {
    if (typeof obj.date !== "string") {
      return { ok: false, message: "date must be an ISO-8601 string or null" };
    }
    const parsedMs = parseStrictIso8601(obj.date.trim());
    if (parsedMs === null) {
      return { ok: false, message: "date must be a valid strict ISO-8601 string" };
    }
    const minMs = Date.UTC(LIMITS.MIN_FORWARDED_DATE_YEAR, 0, 1);
    const maxMs = Date.now() + LIMITS.FORWARDED_DATE_FUTURE_SKEW_MS;
    if (parsedMs < minMs || parsedMs > maxMs) {
      return { ok: false, message: "date is out of allowed bounds (>= 1990, <= now + 48h)" };
    }
    date = new Date(parsedMs).toISOString();
  }

  return {
    ok: true,
    collection: obj.collection,
    tags,
    filename: safeFilename,
    contentType: mimeRes.contentType,
    title,
    date,
  };
}

function normalizeAndValidateTags(
  raw: unknown,
  maxTags: number = LIMITS.MAX_TAGS,
): { ok: true; tags: string[] } | { ok: false; message: string } {
  if (!Array.isArray(raw)) {
    return { ok: false, message: "tags must be an array of strings" };
  }
  const seen = new Set<string>();
  const tags: string[] = [];
  for (const entry of raw) {
    if (typeof entry !== "string") {
      return { ok: false, message: "each tag must be a string" };
    }
    const tag = entry.trim().toLowerCase();
    if (!TAG_RE.test(tag)) {
      return { ok: false, message: "tags must match ^[a-z0-9-]{1,32}$" };
    }
    if (!seen.has(tag)) {
      seen.add(tag);
      tags.push(tag);
    }
  }
  if (tags.length > maxTags) {
    return { ok: false, message: `at most ${maxTags} tags are allowed` };
  }
  return { ok: true, tags };
}

function validateBulkIds(
  raw: unknown,
  maxIds: number,
): { ok: true; ids: string[] } | { ok: false; message: string } {
  if (!Array.isArray(raw) || raw.length < 1 || raw.length > maxIds) {
    return {
      ok: false,
      message: `ids must be an array of 1..${maxIds} item ID strings`,
    };
  }
  const seen = new Set<string>();
  const ids: string[] = [];
  for (const entry of raw) {
    if (typeof entry !== "string" || entry.trim().length === 0) {
      return { ok: false, message: "each id must be a non-empty string" };
    }
    const id = entry.trim();
    if (!seen.has(id)) {
      seen.add(id);
      ids.push(id);
    }
  }
  return { ok: true, ids };
}

function validateResealedSummary(
  raw: unknown,
): { ok: true; summary: SealedPayload } | { ok: false; message: string } {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, message: "summary must be an object with iv and ct" };
  }
  const obj = raw as Record<string, unknown>;
  for (const k of Object.keys(obj)) {
    if (!SUMMARY_ALLOWED_KEYS.has(k)) {
      return { ok: false, message: "summary contains unrecognized field" };
    }
  }
  if (typeof obj.iv !== "string" || typeof obj.ct !== "string") {
    return { ok: false, message: "summary.iv and summary.ct must be base64url strings" };
  }
  let ivBytes: Uint8Array;
  let ctBytes: Uint8Array;
  try {
    ivBytes = fromBase64Url(obj.iv);
    ctBytes = fromBase64Url(obj.ct);
  } catch {
    return { ok: false, message: "summary.iv or summary.ct is invalid base64url" };
  }
  if (ivBytes.byteLength !== 12) {
    return { ok: false, message: "summary.iv must decode to exactly 12 bytes" };
  }
  if (
    ctBytes.byteLength < 16 ||
    ctBytes.byteLength > LIMITS.MAX_VAULT_SUMMARY_CT_BYTES
  ) {
    return {
      ok: false,
      message: `summary.ct must decode to 16..${LIMITS.MAX_VAULT_SUMMARY_CT_BYTES} bytes`,
    };
  }
  return { ok: true, summary: { iv: obj.iv, ct: obj.ct } };
}

export interface WebDeps {
  blobStore?: BlobStore;
  fetchFn?: typeof fetch;
  toMarkdownFn?: ToMarkdownFn;
}

function getSetupToken(config: AppConfig): string | null {
  const token = config.setupToken?.trim() ?? "";
  return token.length >= LIMITS.MIN_SETUP_TOKEN_CHARS ? token : null;
}

function getGateStub(env: Env, config: AppConfig): DurableObjectStub<GateDO> {
  return env.GATE_DO.get(env.GATE_DO.idFromName("gate"), {
    locationHint: config.doLocationHint,
  }) as DurableObjectStub<GateDO>;
}

export async function handleWebRequest(
  request: Request,
  url: URL,
  env: Env,
  traceId: string,
  deps?: WebDeps,
): Promise<Response | null> {
  const { pathname } = url;
  const fetchFn = deps?.fetchFn ?? fetch;

  // Worker-served static assets (guaranteed no-store + nosniff; never Workers Static Assets).
  if (pathname.startsWith("/assets/")) {
    if (request.method !== "GET") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "GET", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    if (pathname === "/assets/app.css") {
      return assetResponse(APP_CSS, "text/css; charset=utf-8");
    }
    if (pathname === "/assets/crypto.js") {
      return assetResponse(CRYPTO_JS, "application/javascript; charset=utf-8");
    }
    if (pathname === "/assets/anonymizer.js") {
      return assetResponse(ANONYMIZER_JS, "application/javascript; charset=utf-8");
    }
    if (pathname === "/assets/setup.js") {
      return assetResponse(SETUP_JS, "application/javascript; charset=utf-8");
    }
    if (pathname === "/assets/approve.js") {
      return assetResponse(APPROVE_JS, "application/javascript; charset=utf-8");
    }
    if (pathname === "/assets/items.js") {
      return assetResponse(ITEMS_JS, "application/javascript; charset=utf-8");
    }
    return null;
  }

  const isBulkTagsPath = pathname === "/api/items/bulk-tags";
  const isBulkDeletePath = pathname === "/api/items/bulk-delete";
  const isInboxBodyPath =
    pathname.startsWith("/api/items/") && pathname.endsWith("/inbox-body");
  const isVaultBodyPath =
    pathname.startsWith("/api/items/") && pathname.endsWith("/body");
  const isItemPath =
    pathname.startsWith("/api/items/") &&
    !isBulkTagsPath &&
    !isBulkDeletePath &&
    !isVaultBodyPath &&
    !isInboxBodyPath &&
    pathname.slice("/api/items/".length).length > 0 &&
    !pathname.slice("/api/items/".length).includes("/");

  const isKnownWebRoute =
    pathname === "/setup" ||
    pathname === "/api/setup" ||
    pathname === "/api/auth/kdf" ||
    pathname === "/api/auth/verify" ||
    pathname === "/items" ||
    pathname === "/api/items" ||
    pathname === "/api/anonymizer-profile" ||
    pathname === "/api/import/eml" ||
    pathname === "/api/import/document" ||
    pathname === "/api/agents-enabled" ||
    isBulkTagsPath ||
    isBulkDeletePath ||
    isInboxBodyPath ||
    isVaultBodyPath ||
    isItemPath ||
    pathname.startsWith("/approve/") ||
    pathname.startsWith("/api/approve/");

  if (!isKnownWebRoute) {
    return null;
  }

  const startedAt = Date.now();
  let config: AppConfig;
  try {
    config = parseConfig(env);
  } catch {
    logEvent(
      { logEnabled: env.LOG_ENABLED?.trim().toLowerCase() !== "false" },
      {
        traceId,
        event: "http.error",
        outcome: "reject",
        errorCode: "internal_error",
        status: 500,
        durationMs: Date.now() - startedAt,
      },
    );
    return jsonErr("Internal server error", traceId, 500);
  }

  const doStub = getGateStub(env, config);
  const ipTag = await computeIpTag(config.sessionSecret, request);
  const ipBucket = getClientIpBucket(request);

  // GET /setup
  if (pathname === "/setup") {
    if (request.method !== "GET") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "GET", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    if (await doStub.isSetupCompleted()) {
      return jsonErr("Setup already completed", traceId, 403);
    }
    if (!getSetupToken(config)) {
      return jsonErr("SETUP_TOKEN is not configured or too short", traceId, 503);
    }
    return renderHtmlPage({
      title: "agent-gate — Setup",
      bodyHtml: SETUP_PAGE_BODY,
      scripts: ["/assets/crypto.js", "/assets/setup.js"],
    });
  }

  // POST /api/setup
  if (pathname === "/api/setup") {
    if (request.method !== "POST") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "POST", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const guard = checkMutatingOriginAndContentType(request, config, true);
    if (!guard.ok) {
      logEvent(config, {
        traceId,
        event: "setup.complete",
        outcome: "reject",
        errorCode: guard.errorCode,
        status: guard.status,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr(guard.message, traceId, guard.status);
    }

    const bodyRes = await readJsonBodyLimited(request);
    if (!bodyRes.ok) {
      logEvent(config, {
        traceId,
        event: "setup.complete",
        outcome: "reject",
        errorCode: bodyRes.errorCode,
        status: bodyRes.status,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr(bodyRes.message, traceId, bodyRes.status);
    }

    if (await doStub.isSetupCompleted()) {
      logEvent(config, {
        traceId,
        event: "setup.complete",
        outcome: "reject",
        errorCode: "already_setup",
        status: 403,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr("Setup already completed", traceId, 403);
    }

    const expectedToken = getSetupToken(config);
    if (!expectedToken) {
      logEvent(config, {
        traceId,
        event: "setup.complete",
        outcome: "reject",
        errorCode: "setup_token_missing",
        status: 503,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr("SETUP_TOKEN is not configured or too short", traceId, 503);
    }

    if (await doStub.isAuthRateLimited(ipBucket)) {
      logEvent(config, {
        traceId,
        event: "setup.complete",
        outcome: "reject",
        errorCode: "rate_limited",
        status: 429,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr("Too many failed attempts; try again later", traceId, 429);
    }

    const rawObj =
      bodyRes.value && typeof bodyRes.value === "object" && !Array.isArray(bodyRes.value)
        ? (bodyRes.value as Record<string, unknown>)
        : {};
    const providedToken =
      typeof rawObj.setupToken === "string" ? rawObj.setupToken.trim() : "";
    const tokenOk = await sha256TimingSafeEqual(providedToken, expectedToken);
    if (!tokenOk) {
      await doStub.recordAuthFailure(ipBucket);
      logEvent(config, {
        traceId,
        event: "setup.complete",
        outcome: "reject",
        errorCode: "invalid_setup_token",
        status: 401,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr("Invalid setup token", traceId, 401);
    }

    const validated = await validateSetupPayload(bodyRes.value);
    if (!validated.ok) {
      logEvent(config, {
        traceId,
        event: "setup.complete",
        outcome: "reject",
        errorCode: validated.errorCode,
        status: 400,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr(validated.message, traceId, 400);
    }

    const authKeyHash = await sha256Base64Url(validated.authKeyBytes);
    validated.authKeyBytes.fill(0);

    const saved = await doStub.completeSetup({
      publicKeyJwk: validated.publicKeyJwk,
      kdfParams: validated.kdfParams,
      authKeyHash,
      wrappedPrivateKey: validated.wrappedPrivateKey,
    });
    if (!saved.ok) {
      logEvent(config, {
        traceId,
        event: "setup.complete",
        outcome: "reject",
        errorCode: saved.errorCode,
        status: 403,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr("Setup already completed", traceId, 403);
    }

    await doStub.clearAuthFailure(ipBucket);
    logEvent(config, {
      traceId,
      event: "setup.complete",
      outcome: "ok",
      status: 200,
      ipTag,
      durationMs: Date.now() - startedAt,
    });
    return jsonOk({ ok: true });
  }

  // GET /api/auth/kdf
  if (pathname === "/api/auth/kdf") {
    if (request.method !== "GET") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "GET", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const kdf = await doStub.getKdfParams();
    if (!kdf) {
      return jsonErr("Vault is not configured yet", traceId, 503);
    }
    return jsonOk(kdf);
  }

  // POST /api/auth/verify
  if (pathname === "/api/auth/verify") {
    if (request.method !== "POST") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "POST", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const guard = checkMutatingOriginAndContentType(request, config, true);
    if (!guard.ok) {
      logEvent(config, {
        traceId,
        event: "auth.verify",
        outcome: "reject",
        errorCode: guard.errorCode,
        status: guard.status,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr(guard.message, traceId, guard.status);
    }

    const bodyRes = await readJsonBodyLimited(request);
    if (!bodyRes.ok) {
      return jsonErr(bodyRes.message, traceId, bodyRes.status);
    }

    const authConfig = await doStub.getAuthConfig();
    if (!authConfig) {
      return jsonErr("Vault is not configured yet", traceId, 503);
    }

    if (await doStub.isAuthRateLimited(ipBucket)) {
      logEvent(config, {
        traceId,
        event: "auth.verify",
        outcome: "reject",
        errorCode: "rate_limited",
        status: 429,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr("Too many failed attempts; try again later", traceId, 429);
    }

    const rawObj =
      bodyRes.value && typeof bodyRes.value === "object" && !Array.isArray(bodyRes.value)
        ? (bodyRes.value as Record<string, unknown>)
        : {};
    let authKeyBytes: Uint8Array | null = null;
    try {
      if (typeof rawObj.authKey === "string") {
        authKeyBytes = fromBase64Url(rawObj.authKey);
      }
    } catch {
      authKeyBytes = null;
    }

    if (!authKeyBytes || authKeyBytes.byteLength !== 32) {
      authKeyBytes?.fill(0);
      await doStub.recordAuthFailure(ipBucket);
      logEvent(config, {
        traceId,
        event: "auth.verify",
        outcome: "reject",
        errorCode: "invalid_auth_key",
        status: 401,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr("Invalid credentials", traceId, 401);
    }

    const providedHash = await sha256Base64Url(authKeyBytes);
    authKeyBytes.fill(0);
    const match = await sha256TimingSafeEqual(providedHash, authConfig.authKeyHash);
    if (!match) {
      await doStub.recordAuthFailure(ipBucket);
      logEvent(config, {
        traceId,
        event: "auth.verify",
        outcome: "reject",
        errorCode: "invalid_credentials",
        status: 401,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr("Invalid credentials", traceId, 401);
    }

    await doStub.clearAuthFailure(ipBucket);
    const sessionToken = await signSessionToken(
      config.sessionSecret,
      Date.now() + LIMITS.SESSION_TTL_MS,
    );
    logEvent(config, {
      traceId,
      event: "auth.verify",
      outcome: "ok",
      status: 200,
      ipTag,
      durationMs: Date.now() - startedAt,
    });
    return jsonOk({
      sessionToken,
      wrapped_private_key_json: authConfig.wrappedPrivateKey,
    });
  }

  // GET /approve/:requestId (static shell only; leaks nothing before auth)
  if (pathname.startsWith("/approve/")) {
    if (request.method !== "GET") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "GET", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const reqId = pathname.slice("/approve/".length);
    if (!reqId || reqId.includes("/")) return null;
    return renderHtmlPage({
      title: "agent-gate — Approve Request",
      bodyHtml: APPROVE_PAGE_BODY,
      scripts: ["/assets/crypto.js", "/assets/anonymizer.js", "/assets/approve.js"],
    });
  }

  // GET / POST /api/approve/:requestId
  if (pathname.startsWith("/api/approve/")) {
    const requestId = pathname.slice("/api/approve/".length);
    if (!requestId || requestId.includes("/")) return null;

    if (request.method === "GET") {
      const session = await verifyBearerSession(request, config);
      if (!session.ok) {
        return jsonErr("Unauthorized", traceId, 401);
      }
      if (!REQUEST_ID_RE.test(requestId)) {
        return jsonErr("Access request not found", traceId, 404);
      }
      const all = url.searchParams.get("all") === "1" || url.searchParams.get("all") === "true";
      const before = url.searchParams.get("before") || undefined;
      const ctx = await doStub.getApproveContext({ requestId, all, before });
      if (ctx.status === "not_found") {
        return jsonErr("Access request not found", traceId, 404);
      }
      if (ctx.status === "gone") {
        return jsonErr("Access request has expired or was already resolved", traceId, 410);
      }

      if (ctx.kind === "inbox_raw") {
        const sealedRows = await doStub.getSealedInboxBodyRows(ctx.requestedIds);
        const byId = new Map(sealedRows.map((r) => [r.id, r]));
        const inboxKey = await importAesKey(config.inboxKeyBytes, ["decrypt"]);
        const outItems = [];
        for (const id of ctx.requestedIds) {
          const row = byId.get(id);
          if (!row) {
            outItems.push({ id, deleted: true });
            continue;
          }
          const envelope = JSON.parse(row.body_json) as SealedBodyEnvelope;
          const contentJson = await openInboxBody(inboxKey, row.id, envelope);
          const content = JSON.parse(contentJson) as ItemContent;
          const kind: ItemKind = content.kind ?? row.metadata?.kind ?? "email";
          const primary = resolvePrimaryMarkdown(content);
          const hasText =
            typeof primary.markdown === "string" && primary.markdown.length > 0;
          const hasHtml =
            typeof content.html === "string" && content.html.trim().length > 0;
          outItems.push({
            id: row.id,
            deleted: false,
            kind,
            date: new Date(row.effective_date_ms).toISOString(),
            tags: row.tags,
            sender: resolveRawSender(
              content.forwarded_from,
              content.headers?.from ?? row.metadata?.from,
            ),
            subject: content.headers?.subject ?? row.metadata?.subject ?? "",
            hasText,
            hasHtml,
            markdownStatus: primary.markdownStatus,
            attachments: (content.attachments ?? []).map((att) => ({
              index: att.index,
              filename: att.filename,
              content_type: att.content_type,
              size: att.size,
              markdown_status: att.markdown_status,
            })),
          });
        }
        return jsonOk({
          kind: "inbox_raw",
          agentId: ctx.agentId,
          reason: ctx.reason,
          createdAt: ctx.createdAt,
          items: outItems,
        });
      }

      const loaded = await loadAnonymizerProfile(doStub, config);
      return jsonOk({
        kind: "vault",
        agentId: ctx.agentId,
        reason: ctx.reason,
        tags: ctx.tags,
        since: ctx.since,
        until: ctx.until,
        raw: ctx.raw,
        createdAt: ctx.createdAt,
        anonymizerProfile: loaded.profile,
        autoSeededEmails: config.allowedSenders,
        items: ctx.items,
        next_before: ctx.next_before,
      });
    }

    if (request.method === "POST") {
      const guard = checkMutatingOriginAndContentType(request, config, true);
      if (!guard.ok) {
        return jsonErr(guard.message, traceId, guard.status);
      }
      const session = await verifyBearerSession(request, config);
      if (!session.ok) {
        return jsonErr("Unauthorized", traceId, 401);
      }
      if (!REQUEST_ID_RE.test(requestId)) {
        return jsonErr("Access request not found", traceId, 404);
      }
      const bodyRes = await readJsonBodyLimited(request);
      if (!bodyRes.ok) {
        return jsonErr(bodyRes.message, traceId, bodyRes.status);
      }
      const rawObj =
        bodyRes.value && typeof bodyRes.value === "object" && !Array.isArray(bodyRes.value)
          ? (bodyRes.value as Record<string, unknown>)
          : {};
      if (rawObj.decision !== "approve" && rawObj.decision !== "deny") {
        return jsonErr("decision must be 'approve' or 'deny'", traceId, 400);
      }

      if (rawObj.decision === "deny") {
        const result = await doStub.denyAccessRequest(requestId);
        if (!result.ok) {
          logEvent(config, {
            traceId,
            event: "access.decision",
            outcome: "reject",
            errorCode: result.errorCode,
            requestId,
            status: result.status,
            ipTag,
            durationMs: Date.now() - startedAt,
          });
          return jsonErr(result.message, traceId, result.status);
        }
        logEvent(config, {
          traceId,
          event: "access.decision",
          outcome: "ok",
          requestId,
          itemCount: 0,
          status: 200,
          ipTag,
          durationMs: Date.now() - startedAt,
        });
        return jsonOk(result);
      }

      const meta = await doStub.getPendingRequestMeta(requestId);
      if (meta.status === "not_found") {
        return jsonErr("Access request not found", traceId, 404);
      }
      if (meta.status === "gone") {
        return jsonErr("Access request is no longer pending", traceId, 410);
      }
      if (meta.status === "disabled") {
        return jsonErr("Agents are disabled", traceId, 403);
      }

      const encoder = new TextEncoder();

      if (meta.kind === "vault") {
        const rawMode = rawObj.releaseMode ?? "markdown";
        if (rawMode !== "markdown" && rawMode !== "raw") {
          return jsonErr("releaseMode must be 'markdown' or 'raw'", traceId, 400);
        }
        const releaseMode: ReleaseMode = rawMode;
        if (releaseMode === "raw" && !meta.includeRaw) {
          logEvent(config, {
            traceId,
            event: "access.decision",
            outcome: "reject",
            errorCode: "raw_not_requested",
            requestId,
            status: 400,
            ipTag,
            durationMs: Date.now() - startedAt,
          });
          return jsonErr(
            "Raw release is not allowed for a Markdown-only request",
            traceId,
            400,
          );
        }

        let extraTerms: string[] = [];
        if (rawObj.extraTerms !== undefined) {
          if (
            !Array.isArray(rawObj.extraTerms) ||
            rawObj.extraTerms.length > 20
          ) {
            return jsonErr("extraTerms must be an array of up to 20 strings", traceId, 400);
          }
          for (const t of rawObj.extraTerms) {
            if (typeof t !== "string") {
              return jsonErr("extraTerms entries must be strings", traceId, 400);
            }
            const trimmed = t.trim();
            if (!trimmed) continue;
            if (trimmed.length > 128 || /[\x00-\x1f\x7f]/.test(trimmed)) {
              return jsonErr("Invalid extraTerms entry", traceId, 400);
            }
            extraTerms.push(trimmed);
          }
        }

        const submitted = rawObj.items;
        if (!Array.isArray(submitted) || submitted.length === 0) {
          return jsonErr("Select at least one vault item to approve", traceId, 400);
        }
        if (submitted.length > LIMITS.MAX_RELEASE_ITEMS) {
          return jsonErr(
            `At most ${LIMITS.MAX_RELEASE_ITEMS} items may be approved per request`,
            traceId,
            400,
          );
        }

        const parsedEntries: Array<{
          id: string;
          itemKey: string;
          anonymize: boolean;
        }> = [];
        const seenIds = new Set<string>();
        for (const entry of submitted) {
          if (
            !entry ||
            typeof entry !== "object" ||
            Array.isArray(entry)
          ) {
            return jsonErr("Each item must be an object", traceId, 400);
          }
          const e = entry as Record<string, unknown>;
          if (
            typeof e.id !== "string" ||
            !e.id.trim() ||
            typeof e.itemKey !== "string"
          ) {
            return jsonErr(
              "Each item must include a valid id and base64url itemKey",
              traceId,
              400,
            );
          }
          if (seenIds.has(e.id)) {
            return jsonErr("Duplicate item IDs are not allowed", traceId, 400);
          }
          seenIds.add(e.id);
          if (e.anonymize !== undefined && typeof e.anonymize !== "boolean") {
            return jsonErr("anonymize must be a boolean", traceId, 400);
          }
          parsedEntries.push({
            id: e.id,
            itemKey: e.itemKey,
            anonymize: e.anonymize !== false,
          });
        }

        const sealedVaultRows = await doStub.getSealedVaultItems(
          parsedEntries.map((e) => e.id),
        );
        const rowById = new Map(sealedVaultRows.map((r) => [r.id, r]));
        const loadedProfile =
          releaseMode === "markdown"
            ? await loadAnonymizerProfile(doStub, config)
            : null;

        const commitItems: CommitReleaseItem[] = [];
        let totalBytes = 0;
        let redactionCount = 0;

        for (const entry of parsedEntries) {
          const row = rowById.get(entry.id);
          if (!row) {
            return jsonErr("Selected item does not exist in vault", traceId, 400);
          }

          let itemKeyRaw: Uint8Array | null = null;
          try {
            try {
              itemKeyRaw = fromBase64Url(entry.itemKey);
            } catch {
              return jsonErr("itemKey is not valid base64url", traceId, 400);
            }
            if (itemKeyRaw.byteLength !== 32) {
              return jsonErr("itemKey must be exactly 32 bytes", traceId, 400);
            }

            let content: ItemContent;
            let effectiveForwardedDate: string | null = null;
            try {
              const aesKey = await importAesKey(itemKeyRaw, ["decrypt"]);
              const bodyEnv = JSON.parse(row.body_json) as SealedBodyEnvelope;
              const contentJson = await openVaultBody(aesKey, row.id, bodyEnv);
              content = JSON.parse(contentJson) as ItemContent;
              effectiveForwardedDate = content.forwarded_date ?? null;
              if (row.summary_json !== null) {
                try {
                  const sumEnv = JSON.parse(
                    row.summary_json,
                  ) as SealedSummaryEnvelope;
                  const sumJson = await openVaultSummary(aesKey, row.id, sumEnv);
                  const sumObj = JSON.parse(sumJson) as ItemMetadata;
                  if (sumObj && "forwarded_date" in sumObj) {
                    effectiveForwardedDate = sumObj.forwarded_date ?? null;
                  }
                } catch {
                  // Keep body forwarded_date if summary cannot be parsed.
                }
              }
            } catch {
              logEvent(config, {
                traceId,
                event: "access.decision",
                outcome: "reject",
                errorCode: "invalid_item_key",
                requestId,
                status: 400,
                ipTag,
                durationMs: Date.now() - startedAt,
              });
              return jsonErr(
                "Submitted itemKey failed to decrypt vault item body",
                traceId,
                400,
              );
            }

            const kind: ItemKind = content.kind ?? "email";
            const rawSender = resolveRawSender(
              content.forwarded_from,
              content.headers?.from,
            );
            const primary = resolvePrimaryMarkdown(content);
            const dateStr = effectiveForwardedDate ?? content.headers?.date;
            const parsedDate = dateStr ? Date.parse(dateStr) : Number.NaN;
            const effDateIso = Number.isFinite(parsedDate)
              ? new Date(parsedDate).toISOString()
              : new Date(row.created_at).toISOString();
            const hasHtml =
              typeof content.html === "string" && content.html.trim().length > 0;

            const canonicalAtts: CanonicalAttachment[] = (
              content.attachments ?? []
            ).map((att) => {
              const out: CanonicalAttachment = {
                index: att.index,
                filename: att.filename,
                content_type: att.content_type,
                size: att.size,
              };
              if (att.markdown_status !== undefined) {
                out.markdown_status = att.markdown_status;
              }
              if (typeof att.markdown === "string") {
                out.markdown = att.markdown;
              } else {
                out.markdown = null;
              }
              if (att.markdown_truncated) {
                out.markdown_truncated = true;
              }
              return out;
            });

            let outSender = rawSender;
            let outSubject = content.headers?.subject ?? "";
            let outMarkdown = primary.markdown;
            let outAtts = canonicalAtts;
            let outHtml: string | null | undefined;
            let outSpecs: DownloadableSpec[] = [];
            let outKey: string | null = null;

            if (releaseMode === "markdown") {
              if (entry.anonymize && loadedProfile) {
                const anon = anonymizeFullItem(
                  {
                    sender: rawSender,
                    subject: outSubject,
                    markdown: primary.markdown,
                    attachments: canonicalAtts,
                  },
                  loadedProfile.effectiveProfile,
                  extraTerms,
                );
                outSender = anon.sender;
                outSubject = anon.subject;
                outMarkdown = anon.markdown;
                outAtts = anon.attachments;
                redactionCount += anon.redactionCount;
              }
              // Immediately zero itemKeyRaw on Markdown-only vault approval (ADR-0007).
              itemKeyRaw.fill(0);
              itemKeyRaw = null;
            } else {
              outHtml = content.html ?? null;
              outSpecs = (content.attachments ?? []).map((att) => ({
                index: att.index,
                filename: att.filename,
                content_type: att.content_type,
                size: att.size,
                blob_key: att.blob_key,
                iv: att.iv,
              }));
              outKey = entry.itemKey;
            }

            let itemBytes =
              encoder.encode(outMarkdown ?? "").byteLength +
              encoder.encode(outHtml ?? "").byteLength +
              encoder.encode(outSubject).byteLength +
              encoder.encode(outSender ?? "").byteLength;
            for (const att of outAtts) {
              itemBytes += encoder.encode(att.markdown ?? "").byteLength;
            }
            totalBytes += itemBytes;
            if (totalBytes > LIMITS.MAX_RELEASE_TEXT_BYTES) {
              return jsonErr(
                "Approved release content exceeds the 4 MB limit",
                traceId,
                400,
              );
            }

            const commitItem: CommitReleaseItem = {
              id: row.id,
              kind,
              date: effDateIso,
              ingested_at: new Date(row.created_at).toISOString(),
              tags: row.tags,
              sender: outSender,
              subject: outSubject,
              markdown: outMarkdown,
              markdown_truncated: primary.markdownTruncated,
              has_html: hasHtml,
              attachments: outAtts,
              downloadable_specs: outSpecs,
              itemKeyB64Url: outKey,
            };
            if (primary.markdownStatus !== undefined) {
              commitItem.markdown_status = primary.markdownStatus;
            }
            if (releaseMode === "raw") {
              commitItem.html = outHtml;
            }
            commitItems.push(commitItem);
          } finally {
            itemKeyRaw?.fill(0);
          }
        }

        const result = await doStub.commitRelease({
          requestId,
          kind: "vault",
          releaseMode,
          items: commitItems,
        });
        if (!result.ok) {
          logEvent(config, {
            traceId,
            event: "access.decision",
            outcome: "reject",
            errorCode: result.errorCode,
            requestId,
            status: result.status,
            ipTag,
            durationMs: Date.now() - startedAt,
          });
          return jsonErr(result.message, traceId, result.status);
        }
        logEvent(config, {
          traceId,
          event: "access.decision",
          outcome: "ok",
          requestId,
          itemCount: result.decision === "approved" ? result.itemCount : 0,
          redactionCount,
          status: 200,
          ipTag,
          durationMs: Date.now() - startedAt,
        });
        return jsonOk(result);
      }

      // meta.kind === "inbox_raw"
      const allowedParams = (meta.requestParams ?? {
        ids: [],
      }) as InboxRawRequestParams;
      const allowedIds = new Set(allowedParams.ids ?? []);
      const submitted = rawObj.items;
      if (!Array.isArray(submitted) || submitted.length === 0) {
        return jsonErr("Select at least one inbox item and part to approve", traceId, 400);
      }
      if (submitted.length > LIMITS.INBOX_RAW_REQUEST_MAX_ITEMS) {
        return jsonErr(
          `At most ${LIMITS.INBOX_RAW_REQUEST_MAX_ITEMS} items may be approved per request`,
          traceId,
          400,
        );
      }

      const selections: Array<{
        id: string;
        includeBody: boolean;
        includeHtml: boolean;
        attachmentIndices: number[];
      }> = [];
      const seenIds = new Set<string>();
      for (const entry of submitted) {
        if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
          return jsonErr("Each item must be an object", traceId, 400);
        }
        const e = entry as Record<string, unknown>;
        if (typeof e.id !== "string" || !e.id.trim()) {
          return jsonErr("Each item must include a valid id", traceId, 400);
        }
        if (seenIds.has(e.id)) {
          return jsonErr("Duplicate item IDs are not allowed", traceId, 400);
        }
        if (!allowedIds.has(e.id)) {
          return jsonErr(
            "Submitted item ID was not part of this inbox_raw request",
            traceId,
            400,
          );
        }
        seenIds.add(e.id);
        const includeBody = e.includeBody === true;
        const includeHtml = e.includeHtml === true;
        if (e.includeBody !== undefined && typeof e.includeBody !== "boolean") {
          return jsonErr("includeBody must be a boolean", traceId, 400);
        }
        if (e.includeHtml !== undefined && typeof e.includeHtml !== "boolean") {
          return jsonErr("includeHtml must be a boolean", traceId, 400);
        }
        const attIndices: number[] = [];
        const seenAtt = new Set<number>();
        if (e.attachmentIndices !== undefined) {
          if (!Array.isArray(e.attachmentIndices)) {
            return jsonErr("attachmentIndices must be an array of integers", traceId, 400);
          }
          for (const idx of e.attachmentIndices) {
            if (typeof idx !== "number" || !Number.isInteger(idx) || idx < 0) {
              return jsonErr("attachmentIndices entries must be non-negative integers", traceId, 400);
            }
            if (!seenAtt.has(idx)) {
              seenAtt.add(idx);
              attIndices.push(idx);
            }
          }
        }
        if (!includeBody && !includeHtml && attIndices.length === 0) {
          return jsonErr(
            "Select at least one part (body, raw HTML, or attachment) per approved item",
            traceId,
            400,
          );
        }
        selections.push({
          id: e.id,
          includeBody,
          includeHtml,
          attachmentIndices: attIndices,
        });
      }

      const sealedInboxRows = await doStub.getSealedInboxBodyRows(
        selections.map((s) => s.id),
      );
      const inboxById = new Map(sealedInboxRows.map((r) => [r.id, r]));
      const inboxKey = await importAesKey(config.inboxKeyBytes, ["decrypt"]);
      const commitItems: CommitReleaseItem[] = [];
      let totalBytes = 0;

      for (const sel of selections) {
        const row = inboxById.get(sel.id);
        if (!row) {
          return jsonErr("Selected inbox item no longer exists", traceId, 400);
        }
        const envelope = JSON.parse(row.body_json) as SealedBodyEnvelope;
        const contentJson = await openInboxBody(inboxKey, row.id, envelope);
        const content = JSON.parse(contentJson) as ItemContent;
        const kind: ItemKind = content.kind ?? row.metadata?.kind ?? "email";
        const primary = resolvePrimaryMarkdown(content);
        const hasHtml =
          typeof content.html === "string" && content.html.trim().length > 0;

        const attByIdx = new Map(
          (content.attachments ?? []).map((att) => [att.index, att]),
        );
        const outAtts: CanonicalAttachment[] = [];
        const outSpecs: DownloadableSpec[] = [];
        for (const idx of sel.attachmentIndices) {
          const att = attByIdx.get(idx);
          if (!att) {
            return jsonErr(
              `Attachment index ${idx} does not exist on item ${row.id}`,
              traceId,
              400,
            );
          }
          const ca: CanonicalAttachment = {
            index: att.index,
            filename: att.filename,
            content_type: att.content_type,
            size: att.size,
          };
          if (att.markdown_status !== undefined) {
            ca.markdown_status = att.markdown_status;
          }
          outAtts.push(ca);
          outSpecs.push({
            index: att.index,
            filename: att.filename,
            content_type: att.content_type,
            size: att.size,
            blob_key: att.blob_key,
            iv: att.iv,
          });
        }

        const outMarkdown = sel.includeBody ? primary.markdown : undefined;
        const outHtml = sel.includeHtml ? (content.html ?? null) : undefined;
        const subject = content.headers?.subject ?? row.metadata?.subject ?? "";
        const sender = resolveRawSender(
          content.forwarded_from,
          content.headers?.from ?? row.metadata?.from,
        );

        totalBytes +=
          encoder.encode(outMarkdown ?? "").byteLength +
          encoder.encode(outHtml ?? "").byteLength +
          encoder.encode(subject).byteLength +
          encoder.encode(sender ?? "").byteLength;
        if (totalBytes > LIMITS.MAX_RELEASE_TEXT_BYTES) {
          return jsonErr(
            "Approved release content exceeds the 4 MB limit",
            traceId,
            400,
          );
        }

        const item: CommitReleaseItem = {
          id: row.id,
          kind,
          date: new Date(row.effective_date_ms).toISOString(),
          ingested_at: new Date(row.created_at).toISOString(),
          tags: row.tags,
          sender,
          subject,
          has_html: hasHtml,
          attachments: outAtts,
          downloadable_specs: outSpecs,
          itemKeyB64Url: null,
        };
        if (primary.markdownStatus !== undefined) {
          item.markdown_status = primary.markdownStatus;
        }
        if (sel.includeBody) {
          item.markdown = outMarkdown;
          item.markdown_truncated = primary.markdownTruncated;
        }
        if (sel.includeHtml) {
          item.html = outHtml;
        }
        commitItems.push(item);
      }

      const result = await doStub.commitRelease({
        requestId,
        kind: "inbox_raw",
        releaseMode: "raw",
        items: commitItems,
      });
      if (!result.ok) {
        logEvent(config, {
          traceId,
          event: "access.decision",
          outcome: "reject",
          errorCode: result.errorCode,
          requestId,
          status: result.status,
          ipTag,
          durationMs: Date.now() - startedAt,
        });
        return jsonErr(result.message, traceId, result.status);
      }
      logEvent(config, {
        traceId,
        event: "access.decision",
        outcome: "ok",
        requestId,
        itemCount: result.decision === "approved" ? result.itemCount : 0,
        status: 200,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonOk(result);
    }

    return new Response(null, {
      status: 405,
      headers: { Allow: "GET, POST", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
    });
  }

  // GET /api/items/:id/inbox-body (inbox-only body preview; decrypted in stateless Worker)
  if (isInboxBodyPath) {
    const itemId = pathname.slice("/api/items/".length, -"/inbox-body".length);
    if (!itemId || itemId.includes("/")) return null;
    if (request.method !== "GET") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "GET", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const session = await verifyBearerSession(request, config);
    if (!session.ok) {
      return jsonErr("Unauthorized", traceId, 401);
    }
    const rows = await doStub.getSealedInboxBodyRows([itemId]);
    if (rows.length === 0) {
      return jsonErr("Inbox item not found", traceId, 404);
    }
    const inboxKey = await importAesKey(config.inboxKeyBytes, ["decrypt"]);
    const body = await buildDecryptedInboxPreview(rows[0], inboxKey);
    return jsonOk(body);
  }

  // GET /api/items/:id/body (vault-only body preview)
  if (isVaultBodyPath) {
    const itemId = pathname.slice("/api/items/".length, -"/body".length);
    if (!itemId || itemId.includes("/")) return null;
    if (request.method !== "GET") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "GET", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const session = await verifyBearerSession(request, config);
    if (!session.ok) {
      return jsonErr("Unauthorized", traceId, 401);
    }
    const body = await doStub.getVaultItemBody(itemId);
    if (!body) {
      return jsonErr("Vault item not found", traceId, 404);
    }
    return jsonOk(body);
  }

  // GET /items (static shell only; leaks nothing before auth)
  if (pathname === "/items") {
    if (request.method !== "GET") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "GET", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    return renderHtmlPage({
      title: "agent-gate — Items",
      bodyHtml: ITEMS_PAGE_BODY,
      scripts: ["/assets/crypto.js", "/assets/anonymizer.js", "/assets/items.js"],
    });
  }

  // GET /api/items?collection=&tag=&before=&limit=
  if (pathname === "/api/items") {
    if (request.method !== "GET") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "GET", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const session = await verifyBearerSession(request, config);
    if (!session.ok) {
      return jsonErr("Unauthorized", traceId, 401);
    }

    const rawCollection = url.searchParams.get("collection");
    let collection: Collection | undefined;
    if (rawCollection !== null && rawCollection !== "") {
      if (rawCollection !== "inbox" && rawCollection !== "vault") {
        return jsonErr("collection must be 'inbox' or 'vault'", traceId, 400);
      }
      collection = rawCollection;
    }

    const rawTag = url.searchParams.get("tag");
    let tag: string | undefined;
    if (rawTag !== null && rawTag.trim() !== "") {
      const normalized = rawTag.trim().toLowerCase();
      if (!TAG_RE.test(normalized)) {
        return jsonErr("Invalid tag format", traceId, 400);
      }
      tag = normalized;
    }

    const before = url.searchParams.get("before") || undefined;
    const rawLimit = url.searchParams.get("limit");
    let limit: number | undefined;
    if (rawLimit !== null && rawLimit !== "") {
      if (!/^\d+$/.test(rawLimit)) {
        return jsonErr("limit must be a positive integer", traceId, 400);
      }
      const parsed = Number(rawLimit);
      if (parsed < 1 || parsed > LIMITS.APPROVE_PAGE_SIZE) {
        return jsonErr(
          `limit must be between 1 and ${LIMITS.APPROVE_PAGE_SIZE}`,
          traceId,
          400,
        );
      }
      limit = parsed;
    }

    const result = await doStub.listAllItems({ collection, tag, before, limit });
    return jsonOk({
      ...result,
      maxRawEmailBytes: config.maxRawEmailBytes,
      maxDocumentUploadBytes: LIMITS.MAX_DOCUMENT_UPLOAD_BYTES,
    });
  }

  // POST /api/items/bulk-tags (MUST match before /api/items/:id)
  if (isBulkTagsPath) {
    if (request.method !== "POST") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "POST", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const guard = checkMutatingOriginAndContentType(request, config, true);
    if (!guard.ok) {
      return jsonErr(guard.message, traceId, guard.status);
    }
    const session = await verifyBearerSession(request, config);
    if (!session.ok) {
      return jsonErr("Unauthorized", traceId, 401);
    }
    const bodyRes = await readJsonBodyLimited(request);
    if (!bodyRes.ok) {
      return jsonErr(bodyRes.message, traceId, bodyRes.status);
    }
    const rawObj =
      bodyRes.value && typeof bodyRes.value === "object" && !Array.isArray(bodyRes.value)
        ? (bodyRes.value as Record<string, unknown>)
        : null;
    if (!rawObj) {
      return jsonErr("Expected JSON object", traceId, 400);
    }
    for (const k of Object.keys(rawObj)) {
      if (!BULK_TAGS_ALLOWED_KEYS.has(k)) {
        return jsonErr("Unrecognized field in request body", traceId, 400);
      }
    }
    const idsRes = validateBulkIds(rawObj.ids, LIMITS.BULK_TAGS_MAX_IDS);
    if (!idsRes.ok) {
      return jsonErr(idsRes.message, traceId, 400);
    }
    let addTags: string[] = [];
    if (rawObj.add !== undefined) {
      const addRes = normalizeAndValidateTags(rawObj.add, LIMITS.MAX_TAGS);
      if (!addRes.ok) return jsonErr(addRes.message, traceId, 400);
      addTags = addRes.tags;
    }
    let removeTags: string[] = [];
    if (rawObj.remove !== undefined) {
      const remRes = normalizeAndValidateTags(rawObj.remove, 50);
      if (!remRes.ok) return jsonErr(remRes.message, traceId, 400);
      removeTags = remRes.tags;
    }
    if (addTags.length === 0 && removeTags.length === 0) {
      return jsonErr("Specify at least one tag in add or remove", traceId, 400);
    }
    const removeSet = new Set(removeTags);
    if (addTags.some((t) => removeSet.has(t))) {
      return jsonErr("add and remove must not overlap", traceId, 400);
    }

    const result = await doStub.bulkUpdateTags({
      ids: idsRes.ids,
      add: addTags,
      remove: removeTags,
    });
    logEvent(config, {
      traceId,
      event: "items.bulk_tags",
      outcome: "ok",
      itemCount: idsRes.ids.length,
      updatedCount: result.updatedIds.length,
      skippedCount: result.skippedMaxTagsIds.length,
      status: 200,
      ipTag,
      durationMs: Date.now() - startedAt,
    });
    return jsonOk(result);
  }

  // POST /api/items/bulk-delete (MUST match before /api/items/:id; deleteMany + 200-blob cap)
  if (isBulkDeletePath) {
    if (request.method !== "POST") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "POST", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const guard = checkMutatingOriginAndContentType(request, config, true);
    if (!guard.ok) {
      return jsonErr(guard.message, traceId, guard.status);
    }
    const session = await verifyBearerSession(request, config);
    if (!session.ok) {
      return jsonErr("Unauthorized", traceId, 401);
    }
    const bodyRes = await readJsonBodyLimited(request);
    if (!bodyRes.ok) {
      return jsonErr(bodyRes.message, traceId, bodyRes.status);
    }
    const rawObj =
      bodyRes.value && typeof bodyRes.value === "object" && !Array.isArray(bodyRes.value)
        ? (bodyRes.value as Record<string, unknown>)
        : null;
    if (!rawObj) {
      return jsonErr("Expected JSON object", traceId, 400);
    }
    for (const k of Object.keys(rawObj)) {
      if (!BULK_DELETE_ALLOWED_KEYS.has(k)) {
        return jsonErr("Unrecognized field in request body", traceId, 400);
      }
    }
    const idsRes = validateBulkIds(rawObj.ids, LIMITS.BULK_DELETE_MAX_IDS);
    if (!idsRes.ok) {
      return jsonErr(idsRes.message, traceId, 400);
    }

    const lookup = await doStub.getItemsDeleteInfo(idsRes.ids);
    const failedIds: string[] = [];
    const deferredIds: string[] = [];
    const readyToDeleteIds: string[] = [];
    const blobStore = deps?.blobStore ?? new R2BlobStore(env.BLOBS);
    const blobStart = Date.now();
    const R2_DELETE_CONCURRENCY = 6;
    let blobsDeleted = 0;
    let cursor = 0;

    while (cursor < lookup.found.length) {
      const wave: ItemDeleteInfo[] = [];
      let plannedBlobs = blobsDeleted;
      while (cursor < lookup.found.length) {
        const info = lookup.found[cursor];
        if (
          plannedBlobs > 0 &&
          plannedBlobs + info.attachmentCount > LIMITS.BULK_DELETE_MAX_BLOBS
        ) {
          break;
        }
        wave.push(info);
        plannedBlobs += info.attachmentCount;
        cursor++;
      }
      if (wave.length === 0) {
        for (let j = cursor; j < lookup.found.length; j++) {
          deferredIds.push(lookup.found[j].id);
        }
        break;
      }

      for (let i = 0; i < wave.length; i += R2_DELETE_CONCURRENCY) {
        const slice = wave.slice(i, i + R2_DELETE_CONCURRENCY);
        const results = await Promise.all(
          slice.map(async (info) => {
            if (info.attachmentCount === 0) {
              return { info, ok: true };
            }
            const keys: string[] = [];
            for (let k = 0; k < info.attachmentCount; k++) {
              keys.push(`${info.collection}/${info.id}/${k}`);
            }
            try {
              await blobStore.deleteMany(keys);
              return { info, ok: true };
            } catch {
              return { info, ok: false };
            }
          }),
        );
        for (const r of results) {
          if (r.ok) {
            readyToDeleteIds.push(r.info.id);
            blobsDeleted += r.info.attachmentCount;
          } else {
            failedIds.push(r.info.id);
          }
        }
      }
    }
    const blobMs = Date.now() - blobStart;

    const delRes = await doStub.deleteItems(readyToDeleteIds);
    const deletedIds = delRes.deletedIds;
    if (delRes.missingIds.length > 0) {
      lookup.missingIds.push(...delRes.missingIds);
    }

    if (failedIds.length > 0) {
      await sendThrottledErrorAlert(
        config,
        doStub,
        { event: "items.bulk_delete", errorCode: "blob_delete_failed" },
        fetchFn,
      );
    }

    const tagsSummary = delRes.tagsSummary;
    logEvent(config, {
      traceId,
      event: "items.bulk_delete",
      outcome: failedIds.length > 0 ? "reject" : "ok",
      errorCode: failedIds.length > 0 ? "blob_delete_failed" : undefined,
      deletedCount: deletedIds.length,
      failedCount: failedIds.length,
      attachmentCount: blobsDeleted,
      blobMs,
      status: 200,
      ipTag,
      durationMs: Date.now() - startedAt,
    });
    return jsonOk({
      deletedIds,
      failedIds,
      missingIds: lookup.missingIds,
      deferredIds,
      tagsSummary,
    });
  }

  // PATCH / DELETE /api/items/:id
  if (isItemPath) {
    const itemId = pathname.slice("/api/items/".length);
    if (request.method === "PATCH") {
      const guard = checkMutatingOriginAndContentType(request, config, true);
      if (!guard.ok) {
        return jsonErr(guard.message, traceId, guard.status);
      }
      const session = await verifyBearerSession(request, config);
      if (!session.ok) {
        return jsonErr("Unauthorized", traceId, 401);
      }
      const bodyRes = await readJsonBodyLimited(request);
      if (!bodyRes.ok) {
        return jsonErr(bodyRes.message, traceId, bodyRes.status);
      }
      const rawObj =
        bodyRes.value && typeof bodyRes.value === "object" && !Array.isArray(bodyRes.value)
          ? (bodyRes.value as Record<string, unknown>)
          : null;
      if (!rawObj) {
        return jsonErr("Expected JSON object", traceId, 400);
      }
      for (const k of Object.keys(rawObj)) {
        if (!PATCH_ITEM_ALLOWED_KEYS.has(k)) {
          return jsonErr("Unrecognized field in request body", traceId, 400);
        }
      }

      const hasTags = "tags" in rawObj;
      const hasForwardedDate = "forwarded_date" in rawObj;
      const hasSummary = "summary" in rawObj;
      if (!hasTags && !hasForwardedDate && !hasSummary) {
        return jsonErr("At least one of tags, forwarded_date, or summary is required", traceId, 400);
      }

      let tags: string[] | undefined;
      if (hasTags) {
        const tRes = normalizeAndValidateTags(rawObj.tags, LIMITS.MAX_TAGS);
        if (!tRes.ok) return jsonErr(tRes.message, traceId, 400);
        tags = tRes.tags;
      }

      let forwardedDate: string | null | undefined;
      if (hasForwardedDate) {
        if (rawObj.forwarded_date === null) {
          forwardedDate = null;
        } else if (typeof rawObj.forwarded_date === "string") {
          const parsedMs = parseStrictIso8601(rawObj.forwarded_date.trim());
          if (parsedMs === null) {
            return jsonErr("forwarded_date must be a valid strict ISO-8601 string or null", traceId, 400);
          }
          const minMs = Date.UTC(LIMITS.MIN_FORWARDED_DATE_YEAR, 0, 1);
          const maxMs = Date.now() + LIMITS.FORWARDED_DATE_FUTURE_SKEW_MS;
          if (parsedMs < minMs || parsedMs > maxMs) {
            return jsonErr("forwarded_date is out of allowed bounds (>= 1990, <= now + 48h)", traceId, 400);
          }
          forwardedDate = new Date(parsedMs).toISOString();
        } else {
          return jsonErr("forwarded_date must be an ISO-8601 string or null", traceId, 400);
        }
      }

      let summary: SealedPayload | undefined;
      if (hasSummary) {
        const sRes = validateResealedSummary(rawObj.summary);
        if (!sRes.ok) return jsonErr(sRes.message, traceId, 400);
        summary = sRes.summary;
      }

      const result = await doStub.updateItem({
        id: itemId,
        tags,
        hasForwardedDate,
        forwardedDate,
        summary,
      });
      if (!result.ok) {
        logEvent(config, {
          traceId,
          event: "items.update",
          outcome: "reject",
          errorCode: result.errorCode,
          itemId,
          status: result.status,
          ipTag,
          durationMs: Date.now() - startedAt,
        });
        return jsonErr(result.message, traceId, result.status);
      }
      logEvent(config, {
        traceId,
        event: "items.update",
        outcome: "ok",
        itemId: result.id,
        collection: result.collection,
        tagCount: result.tags.length,
        status: 200,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonOk(result);
    }

    if (request.method !== "DELETE") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "PATCH, DELETE", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const guard = checkMutatingOriginAndContentType(request, config, false);
    if (!guard.ok) {
      return jsonErr(guard.message, traceId, guard.status);
    }
    const session = await verifyBearerSession(request, config);
    if (!session.ok) {
      return jsonErr("Unauthorized", traceId, 401);
    }

    const info = await doStub.getItemDeleteInfo(itemId);
    if (!info) {
      return jsonErr("Item not found", traceId, 404);
    }

    const blobStore = deps?.blobStore ?? new R2BlobStore(env.BLOBS);
    const blobStart = Date.now();
    if (info.attachmentCount > 0) {
      const keys: string[] = [];
      for (let i = 0; i < info.attachmentCount; i++) {
        keys.push(`${info.collection}/${info.id}/${i}`);
      }
      try {
        await blobStore.deleteMany(keys);
      } catch {
        const blobMs = Date.now() - blobStart;
        logEvent(config, {
          traceId,
          event: "items.delete",
          outcome: "reject",
          errorCode: "blob_delete_failed",
          itemId: info.id,
          collection: info.collection,
          attachmentCount: info.attachmentCount,
          blobMs,
          status: 500,
          ipTag,
          durationMs: Date.now() - startedAt,
        });
        await sendThrottledErrorAlert(
          config,
          doStub,
          { event: "items.delete", errorCode: "blob_delete_failed" },
          fetchFn,
        );
        return jsonErr("Failed to delete attachment blobs; item left intact for retry", traceId, 500);
      }
    }
    const blobMs = Date.now() - blobStart;

    const deleted = await doStub.deleteItem(info.id);
    if (!deleted) {
      return jsonErr("Item not found", traceId, 404);
    }
    const tagsSummary = await doStub.tagsList();
    logEvent(config, {
      traceId,
      event: "items.delete",
      outcome: "ok",
      itemId: info.id,
      collection: info.collection,
      deletedCount: 1,
      attachmentCount: info.attachmentCount,
      blobMs,
      status: 200,
      ipTag,
      durationMs: Date.now() - startedAt,
    });
    return jsonOk({ ok: true, id: info.id, tagsSummary });
  }

  // POST /api/import/eml (authenticated raw RFC 5322 import; narrow non-JSON exception)
  if (pathname === "/api/import/eml") {
    if (request.method !== "POST") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "POST", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const guard = checkMutatingOriginAndContentType(request, config, false);
    if (!guard.ok) {
      return jsonErr(guard.message, traceId, guard.status, { errorCode: guard.errorCode });
    }
    const rawCt = request.headers.get("Content-Type") ?? "";
    const mediaType = rawCt.split(";")[0].trim().toLowerCase();
    if (mediaType !== "message/rfc822") {
      return jsonErr("Content-Type must be message/rfc822", traceId, 415, {
        errorCode: "unsupported_media_type",
      });
    }
    const session = await verifyBearerSession(request, config);
    if (!session.ok) {
      return jsonErr("Unauthorized", traceId, 401);
    }

    for (const key of url.searchParams.keys()) {
      if (key !== "collection" && key !== "tags") {
        return jsonErr("Unrecognized query parameter", traceId, 400);
      }
    }
    const rawCollection = url.searchParams.get("collection");
    if (rawCollection !== "inbox" && rawCollection !== "vault") {
      return jsonErr("collection must be 'inbox' or 'vault'", traceId, 400);
    }
    const collection: Collection = rawCollection;

    let tags: string[] = [];
    const rawTags = url.searchParams.get("tags");
    if (rawTags !== null && rawTags.trim() !== "") {
      const splitTags = rawTags
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const tRes = normalizeAndValidateTags(splitTags, LIMITS.MAX_TAGS);
      if (!tRes.ok) {
        return jsonErr(tRes.message, traceId, 400);
      }
      tags = tRes.tags;
    }

    let importParams: ImportEmlParams;
    {
      const bodyRes = await readRawBodyLimited(request, config.maxRawEmailBytes);
      if (!bodyRes.ok) {
        logEvent(config, {
          traceId,
          event: "items.import",
          outcome: "reject",
          errorCode: bodyRes.errorCode,
          collection,
          tagCount: tags.length,
          status: bodyRes.status,
          ipTag,
          durationMs: Date.now() - startedAt,
        });
        return jsonErr(bodyRes.message, traceId, bodyRes.status, {
          errorCode: bodyRes.errorCode,
        });
      }
      const blobStore = deps?.blobStore ?? new R2BlobStore(env.BLOBS);
      const toMarkdownFn =
        deps?.toMarkdownFn ??
        (env.AI ? createWorkersAiToMarkdown(env.AI) : undefined);
      let rawBytes: Uint8Array | null = bodyRes.bytes;
      importParams = {
        rawBytes,
        collection,
        tags,
        config,
        doStub,
        blobStore,
        toMarkdownFn,
        traceId,
      };
      rawBytes = null;
    }

    let result: Awaited<ReturnType<typeof importRawEml>>;
    try {
      result = await importRawEml(importParams);
    } catch {
      logEvent(config, {
        traceId,
        event: "items.import",
        outcome: "reject",
        errorCode: "internal_error",
        collection,
        tagCount: tags.length,
        status: 500,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      await sendThrottledErrorAlert(
        config,
        doStub,
        { event: "items.import", errorCode: "internal_error" },
        fetchFn,
      );
      return jsonErr("Internal server error", traceId, 500, {
        errorCode: "internal_error",
      });
    }

    if (!result.ok) {
      logEvent(config, {
        traceId,
        event: "items.import",
        outcome: "reject",
        errorCode: result.errorCode,
        collection,
        tagCount: tags.length,
        ...result.sizes,
        status: result.status,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      if (result.status >= 500) {
        await sendThrottledErrorAlert(
          config,
          doStub,
          { event: "items.import", errorCode: result.errorCode, sizes: result.sizes },
          fetchFn,
        );
      }
      return jsonErr(result.message, traceId, result.status, {
        errorCode: result.errorCode,
      });
    }

    if (result.status === "duplicate") {
      logEvent(config, {
        traceId,
        event: "items.import",
        outcome: "ok",
        errorCode: "duplicate_message_id",
        collection,
        tagCount: tags.length,
        ...result.sizes,
        status: 200,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonOk({ status: "duplicate", collection }, 200);
    }

    logEvent(config, {
      traceId,
      event: "items.import",
      outcome: "ok",
      itemId: result.id,
      collection,
      tagCount: result.tags.length,
      attachmentCount: result.attachmentCount,
      ...result.sizes,
      status: 201,
      ipTag,
      durationMs: Date.now() - startedAt,
    });
    return jsonOk(
      {
        status: "imported",
        id: result.id,
        collection: result.collection,
        tags: result.tags,
        attachmentCount: result.attachmentCount,
      },
      201,
    );
  }

  // POST /api/import/document (authenticated standalone upload; metadata in X-Gate-Meta header)
  if (pathname === "/api/import/document") {
    if (request.method !== "POST") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "POST", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const guard = checkMutatingOriginAndContentType(request, config, false);
    if (!guard.ok) {
      return jsonErr(guard.message, traceId, guard.status, { errorCode: guard.errorCode });
    }
    const rawCt = request.headers.get("Content-Type") ?? "";
    const mediaType = rawCt.split(";")[0].trim().toLowerCase();
    if (mediaType !== "application/octet-stream") {
      return jsonErr("Content-Type must be application/octet-stream", traceId, 415, {
        errorCode: "unsupported_media_type",
      });
    }
    const session = await verifyBearerSession(request, config);
    if (!session.ok) {
      return jsonErr("Unauthorized", traceId, 401);
    }
    if (url.search !== "") {
      return jsonErr("Query parameters are not allowed; send metadata in X-Gate-Meta", traceId, 400);
    }
    const metaRes = parseGateMetaHeader(request.headers.get("X-Gate-Meta"));
    if (!metaRes.ok) {
      return jsonErr(metaRes.message, traceId, 400, { errorCode: "invalid_meta" });
    }

    const bodyRes = await readRawBodyLimited(
      request,
      LIMITS.MAX_DOCUMENT_UPLOAD_BYTES,
      {
        oversizeCode: "oversize_document",
        oversizeMessage: "Document exceeds 10 MB limit",
        emptyMessage: "Empty document body",
      },
    );
    if (!bodyRes.ok) {
      logEvent(config, {
        traceId,
        event: "items.import_document",
        outcome: "reject",
        errorCode: bodyRes.errorCode,
        collection: metaRes.collection,
        tagCount: metaRes.tags.length,
        status: bodyRes.status,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr(bodyRes.message, traceId, bodyRes.status, {
        errorCode: bodyRes.errorCode,
      });
    }

    const blobStore = deps?.blobStore ?? new R2BlobStore(env.BLOBS);
    const toMarkdownFn =
      deps?.toMarkdownFn ??
      (env.AI ? createWorkersAiToMarkdown(env.AI) : undefined);

    let result: Awaited<ReturnType<typeof importDocument>>;
    try {
      result = await importDocument({
        rawBytes: bodyRes.bytes,
        collection: metaRes.collection,
        tags: metaRes.tags,
        filename: metaRes.filename,
        contentType: metaRes.contentType,
        title: metaRes.title,
        date: metaRes.date,
        config,
        doStub,
        blobStore,
        toMarkdownFn,
        traceId,
      });
    } catch {
      logEvent(config, {
        traceId,
        event: "items.import_document",
        outcome: "reject",
        errorCode: "internal_error",
        collection: metaRes.collection,
        tagCount: metaRes.tags.length,
        status: 500,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      await sendThrottledErrorAlert(
        config,
        doStub,
        { event: "items.import_document", errorCode: "internal_error" },
        fetchFn,
      );
      return jsonErr("Internal server error", traceId, 500, {
        errorCode: "internal_error",
      });
    }

    if (!result.ok) {
      logEvent(config, {
        traceId,
        event: "items.import_document",
        outcome: "reject",
        errorCode: result.errorCode,
        collection: metaRes.collection,
        tagCount: metaRes.tags.length,
        ...result.sizes,
        status: result.status,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      if (result.status >= 500) {
        await sendThrottledErrorAlert(
          config,
          doStub,
          { event: "items.import_document", errorCode: result.errorCode, sizes: result.sizes },
          fetchFn,
        );
      }
      return jsonErr(result.message, traceId, result.status, {
        errorCode: result.errorCode,
      });
    }

    if (result.status === "duplicate") {
      logEvent(config, {
        traceId,
        event: "items.import_document",
        outcome: "ok",
        errorCode: "duplicate_message_id",
        collection: metaRes.collection,
        tagCount: metaRes.tags.length,
        ...result.sizes,
        status: 200,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonOk({ ok: true, status: "duplicate", collection: metaRes.collection }, 200);
    }

    logEvent(config, {
      traceId,
      event: "items.import_document",
      outcome: "ok",
      itemId: result.id,
      collection: result.collection,
      tagCount: result.tags.length,
      attachmentCount: 1,
      ...result.sizes,
      status: 201,
      ipTag,
      durationMs: Date.now() - startedAt,
    });
    return jsonOk(
      {
        ok: true,
        status: "imported",
        id: result.id,
        collection: result.collection,
        tags: result.tags,
        markdown_status: result.markdown_status,
      },
      201,
    );
  }

  // GET / PUT /api/anonymizer-profile (stateless Worker seals/opens with INBOX_KEY)
  if (pathname === "/api/anonymizer-profile") {
    if (request.method === "GET") {
      const session = await verifyBearerSession(request, config);
      if (!session.ok) {
        return jsonErr("Unauthorized", traceId, 401);
      }
      try {
        const loaded = await loadAnonymizerProfile(doStub, config);
        return jsonOk({
          profile: loaded.profile,
          configured: loaded.configured,
          autoSeededEmails: config.allowedSenders,
        });
      } catch {
        logEvent(config, {
          traceId,
          event: "http.error",
          outcome: "reject",
          errorCode: "corrupt_profile",
          status: 500,
          ipTag,
          durationMs: Date.now() - startedAt,
        });
        return jsonErr("Stored anonymizer profile could not be decrypted", traceId, 500);
      }
    }

    if (request.method === "PUT") {
      const guard = checkMutatingOriginAndContentType(request, config, true);
      if (!guard.ok) {
        return jsonErr(guard.message, traceId, guard.status);
      }
      const session = await verifyBearerSession(request, config);
      if (!session.ok) {
        return jsonErr("Unauthorized", traceId, 401);
      }
      const bodyRes = await readJsonBodyLimited(request);
      if (!bodyRes.ok) {
        return jsonErr(bodyRes.message, traceId, bodyRes.status);
      }
      const validated = validateAnonymizerProfile(bodyRes.value);
      if (!validated.ok) {
        logEvent(config, {
          traceId,
          event: "anonymizer.update",
          outcome: "reject",
          errorCode: "invalid_profile",
          status: 400,
          ipTag,
          durationMs: Date.now() - startedAt,
        });
        return jsonErr(validated.error, traceId, 400);
      }
      const key = await importAesKey(config.inboxKeyBytes, ["encrypt"]);
      const envelope = await sealAnonymizerProfile(
        key,
        JSON.stringify(validated.profile),
      );
      await doStub.setAnonymizerProfileEnvelope(envelope);
      logEvent(config, {
        traceId,
        event: "anonymizer.update",
        outcome: "ok",
        status: 200,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonOk({
        ok: true,
        profile: validated.profile,
        configured: true,
        autoSeededEmails: config.allowedSenders,
      });
    }

    return new Response(null, {
      status: 405,
      headers: { Allow: "GET, PUT", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
    });
  }

  // PUT /api/agents-enabled (Kill Switch)
  if (pathname === "/api/agents-enabled") {
    if (request.method !== "PUT") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "PUT", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const guard = checkMutatingOriginAndContentType(request, config, true);
    if (!guard.ok) {
      return jsonErr(guard.message, traceId, guard.status);
    }
    const session = await verifyBearerSession(request, config);
    if (!session.ok) {
      return jsonErr("Unauthorized", traceId, 401);
    }
    const bodyRes = await readJsonBodyLimited(request);
    if (!bodyRes.ok) {
      return jsonErr(bodyRes.message, traceId, bodyRes.status);
    }
    const rawObj =
      bodyRes.value && typeof bodyRes.value === "object" && !Array.isArray(bodyRes.value)
        ? (bodyRes.value as Record<string, unknown>)
        : {};
    if (typeof rawObj.enabled !== "boolean") {
      return jsonErr("enabled must be a boolean", traceId, 400);
    }
    await doStub.setAgentsEnabled(rawObj.enabled);
    logEvent(config, {
      traceId,
      event: "agents.toggle",
      outcome: "ok",
      status: 200,
      ipTag,
      durationMs: Date.now() - startedAt,
    });
    return jsonOk({ ok: true, enabled: rawObj.enabled });
  }

  return null;
}
