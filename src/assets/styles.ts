export const APP_CSS = `:root {
  color-scheme: dark light;
  --outer: #08090c;
  --shell: #111318;
  --pane: #0e1015;
  --elev: #191c23;
  --hover: rgba(255, 255, 255, 0.045);
  --active: rgba(255, 255, 255, 0.085);
  --border: rgba(255, 255, 255, 0.08);
  --border-strong: rgba(255, 255, 255, 0.16);
  --fg: #f3f4f6;
  --fg-2: #cbd5e1;
  --muted: #848d9c;
  --accent: #ff6363;
  --accent-soft: rgba(255, 99, 99, 0.14);
  --accent-fg: #ffffff;
  --warn: #f59e0b;
  --warn-bg: rgba(245, 158, 11, 0.12);
  --warn-fg: #fcd34d;
  --ok: #22c55e;
  --ok-bg: rgba(34, 197, 94, 0.12);
  --ok-fg: #4ade80;
  --danger: #ff4f5e;
  --danger-bg: rgba(255, 79, 94, 0.15);
  --danger-fg: #fda4af;
  --shadow: 0 20px 50px rgba(0, 0, 0, 0.58), inset 0 1px 0 rgba(255, 255, 255, 0.06);
  --radius: 10px;
  --ctrl-h: 28px;
  --row-h: 34px;
}

@media (prefers-color-scheme: light) {
  :root {
    --outer: #eceef2;
    --shell: #ffffff;
    --pane: #f8f9fb;
    --elev: #f1f3f7;
    --hover: rgba(15, 23, 42, 0.035);
    --active: rgba(15, 23, 42, 0.075);
    --border: rgba(15, 23, 42, 0.1);
    --border-strong: rgba(15, 23, 42, 0.18);
    --fg: #111827;
    --fg-2: #334155;
    --muted: #5d6675;
    --accent: #e04343;
    --accent-soft: rgba(224, 67, 67, 0.1);
    --accent-fg: #ffffff;
    --warn: #d97706;
    --warn-bg: #fffbeb;
    --warn-fg: #92400e;
    --ok: #16a34a;
    --ok-bg: #f0fdf4;
    --ok-fg: #15803d;
    --danger: #dc2626;
    --danger-bg: #fef2f2;
    --danger-fg: #991b1b;
    --shadow: 0 18px 40px rgba(15, 23, 42, 0.12);
  }
}

* {
  box-sizing: border-box;
}

html,
body {
  margin: 0;
  min-height: 100%;
  font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, sans-serif;
  background: var(--outer);
  color: var(--fg);
  line-height: 1.4;
  -webkit-font-smoothing: antialiased;
}

.rc-mono {
  font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Monaco, Consolas, monospace;
  font-variant-numeric: tabular-nums;
}

.hidden {
  display: none !important;
}

.muted {
  color: var(--muted);
  font-size: 0.82rem;
}

/* Shell Wrappers */
.rc-page {
  min-height: 100vh;
  padding: 16px;
  display: flex;
  flex-direction: column;
  align-items: center;
}

.rc-page-full {
  height: 100vh;
  padding: 12px;
}

.rc-window {
  position: relative;
  width: 100%;
  max-width: 1320px;
  background: var(--shell);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  box-shadow: var(--shadow);
  overflow: hidden;
  display: flex;
  flex-direction: column;
}

.rc-window-full {
  flex: 1;
  min-height: 0;
}

.rc-window-narrow {
  max-width: 780px;
}

.rc-auth-center {
  flex: 1;
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px 0;
}

.rc-auth-card {
  width: 100%;
  max-width: 400px;
  background: var(--shell);
  border: 1px solid var(--border-strong);
  border-radius: 12px;
  box-shadow: var(--shadow);
  overflow: hidden;
}

.rc-auth-head {
  padding: 14px 18px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.rc-auth-body {
  padding: 18px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.rc-brand {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-weight: 700;
  font-size: 0.92rem;
  letter-spacing: -0.01em;
}

.rc-glyph {
  width: 22px;
  height: 22px;
  border-radius: 6px;
  background: var(--accent-soft);
  border: 1px solid var(--accent);
  color: var(--accent);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 0.78rem;
  font-weight: 700;
  flex-shrink: 0;
}

/* Uniform Controls */
label {
  display: block;
  font-size: 0.78rem;
  font-weight: 600;
  color: var(--muted);
  margin-bottom: 4px;
}

.rc-input-field {
  width: 100%;
  height: 34px;
  padding: 0 10px;
  border: 1px solid var(--border-strong);
  border-radius: 7px;
  background: var(--pane);
  color: var(--fg);
  font-size: 0.88rem;
  outline: none;
}

.rc-input-field:focus {
  border-color: var(--accent);
  box-shadow: 0 0 0 2px var(--accent-soft);
}

.rc-input-field[readonly] {
  opacity: 0.72;
}

button,
.rc-btn {
  appearance: none;
  height: var(--ctrl-h);
  padding: 0 10px;
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--elev);
  color: var(--fg-2);
  font-size: 0.78rem;
  font-weight: 500;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  cursor: pointer;
  white-space: nowrap;
  transition: border-color 110ms ease, background-color 110ms ease, color 110ms ease;
}

button:hover:not(:disabled),
.rc-btn:hover:not(:disabled) {
  border-color: var(--border-strong);
  color: var(--fg);
}

button:disabled,
.rc-btn:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

button.primary,
.rc-btn-primary {
  background: var(--accent);
  border-color: var(--accent);
  color: var(--accent-fg);
  font-weight: 600;
}

button.primary:hover:not(:disabled),
.rc-btn-primary:hover:not(:disabled) {
  opacity: 0.92;
  color: var(--accent-fg);
}

button.danger,
.rc-btn-danger {
  background: var(--danger-bg);
  border-color: var(--danger);
  color: var(--danger-fg);
  font-weight: 600;
}

button.danger-solid,
.rc-btn-danger-solid {
  background: var(--danger);
  border-color: var(--danger);
  color: #ffffff;
  font-weight: 600;
}

.rc-btn-lg {
  height: 36px;
  font-size: 0.86rem;
}

select.rc-btn {
  padding-right: 6px;
}

.rc-kbd {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 19px;
  height: 19px;
  padding: 0 4px;
  border-radius: 4px;
  font-size: 0.72rem;
  font-weight: 600;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  background: var(--elev);
  color: var(--muted);
  border: 1px solid var(--border-strong);
  line-height: 1;
}

/* Banners */
.banner {
  border-radius: 7px;
  padding: 8px 11px;
  border: 1px solid var(--border);
  font-size: 0.82rem;
}

.banner-warn {
  background: var(--warn-bg);
  border-color: var(--warn);
  color: var(--warn-fg);
}

.banner-err {
  background: var(--danger-bg);
  border-color: var(--danger);
  color: var(--danger-fg);
}

.banner-ok {
  background: var(--ok-bg);
  border-color: var(--ok);
  color: var(--ok-fg);
}

.rc-inline-status {
  margin: 0 12px 8px;
}

/* Command Bar & Facet Strip */
.rc-cmd-bar {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 14px;
  border-bottom: 1px solid var(--border);
  background: var(--shell);
}

.rc-cmd-search {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: 1;
  min-width: 0;
}

.rc-cmd-input {
  width: 100%;
  min-width: 100px;
  height: var(--ctrl-h);
  background: transparent;
  border: none;
  outline: none;
  color: var(--fg);
  font-size: 0.9rem;
}

.rc-cmd-input::placeholder {
  color: var(--muted);
}

.rc-cmd-controls {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.rc-seg {
  display: inline-flex;
  align-items: center;
  height: var(--ctrl-h);
  padding: 2px;
  border-radius: 6px;
  background: var(--pane);
  border: 1px solid var(--border);
}

.rc-seg button {
  height: 22px;
  padding: 0 8px;
  border-radius: 4px;
  border: none;
  background: transparent;
  color: var(--muted);
  font-size: 0.75rem;
  font-weight: 600;
}

.rc-seg button:hover {
  color: var(--fg);
  border-color: transparent;
}

.rc-seg button.active {
  background: var(--elev);
  color: var(--fg);
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.2);
}

.rc-chip-strip {
  display: flex;
  align-items: center;
  gap: 4px;
  overflow-x: auto;
  padding: 6px 12px;
  border-bottom: 1px solid var(--border);
  background: var(--pane);
  white-space: nowrap;
}

.rc-chip {
  height: 24px;
  padding: 0 8px;
  border-radius: 5px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--muted);
  font-size: 0.75rem;
  font-weight: 500;
  gap: 5px;
}

.rc-chip:hover {
  background: var(--hover);
  color: var(--fg);
  border-color: transparent;
}

.rc-chip.active {
  background: var(--accent-soft);
  border-color: var(--accent);
  color: var(--fg);
  font-weight: 600;
}

/* Progress Bar (Load All) */
.rc-progress-wrap {
  padding: 6px 14px;
  border-bottom: 1px solid var(--border);
  background: var(--pane);
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: 0.76rem;
  color: var(--muted);
}

.rc-progress-track {
  position: relative;
  flex: 1;
  height: 5px;
  border-radius: 999px;
  background: var(--elev);
  overflow: hidden;
}

.rc-progress-fill {
  height: 100%;
  background: var(--accent);
  width: 0%;
  transition: width 120ms ease;
}

.rc-progress-fill.danger {
  background: var(--danger);
}

.rc-progress-fill.ok {
  background: var(--ok);
}

.rc-progress-fill.warn {
  background: var(--warn);
}

.rc-progress-fill.active {
  background-image: linear-gradient(
    135deg,
    rgba(255, 255, 255, 0.2) 25%,
    transparent 25%,
    transparent 50%,
    rgba(255, 255, 255, 0.2) 50%,
    rgba(255, 255, 255, 0.2) 75%,
    transparent 75%,
    transparent
  );
  background-size: 16px 16px;
  animation: rc-stripes 600ms linear infinite;
}

.rc-progress-fill.indeterminate {
  position: absolute;
  top: 0;
  left: 0;
  width: 35% !important;
  animation: rc-indeterminate 1.2s ease-in-out infinite;
}

.rc-spinner {
  width: 12px;
  height: 12px;
  border: 2px solid var(--border-strong);
  border-top-color: var(--accent);
  border-radius: 50%;
  animation: rc-spin 700ms linear infinite;
  flex-shrink: 0;
}

.rc-spinner.danger {
  border-top-color: var(--danger);
}

@keyframes rc-spin {
  to {
    transform: rotate(360deg);
  }
}

@keyframes rc-indeterminate {
  0% {
    transform: translateX(-100%);
  }
  100% {
    transform: translateX(300%);
  }
}

@keyframes rc-stripes {
  from {
    background-position: 0 0;
  }
  to {
    background-position: 16px 0;
  }
}

@media (prefers-reduced-motion: reduce) {
  .rc-spinner,
  .rc-progress-fill.active,
  .rc-progress-fill.indeterminate {
    animation: none;
  }
}

/* 54/46 Master-Detail Split */
.rc-split {
  display: grid;
  grid-template-columns: 54% 46%;
  flex: 1;
  min-height: 0;
}

.rc-list-pane {
  padding: 6px;
  border-right: 1px solid var(--border);
  overflow-y: auto;
  min-height: 0;
}

.rc-list-toolbar {
  position: sticky;
  top: -6px;
  z-index: 2;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 10px;
  margin: -6px -6px 6px -6px;
  background: var(--shell);
  border-bottom: 1px solid var(--border);
  font-size: 0.74rem;
  color: var(--muted);
}

.rc-select-all-label {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  margin: 0;
  cursor: pointer;
  font-size: 0.74rem;
  font-weight: 500;
  color: var(--fg-2);
  user-select: none;
}

.rc-select-all-label input[type="checkbox"] {
  width: 15px;
  height: 15px;
  margin: 0;
  cursor: pointer;
  accent-color: var(--accent);
}

.rc-inspector-pane {
  background: var(--pane);
  overflow-y: auto;
  padding: 14px 16px;
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-height: 0;
}

.rc-row {
  position: relative;
  display: grid;
  grid-template-columns: 18px 86px minmax(0, 1fr) auto;
  gap: 8px;
  align-items: center;
  height: var(--row-h);
  padding: 0 10px;
  border-radius: 6px;
  cursor: pointer;
  user-select: none;
  transition: background-color 80ms ease;
}

.rc-row:hover {
  background: var(--hover);
}

.rc-row.selected {
  background: var(--accent-soft);
}

.rc-row.selected:hover {
  background: var(--accent-soft);
}

.rc-row.selected.active {
  background: var(--accent-soft);
}

.rc-row.active {
  background: var(--active);
}

.rc-row.active::after {
  content: "";
  position: absolute;
  inset: 0;
  border-radius: 6px;
  pointer-events: none;
  box-shadow: inset 0 0 0 1px var(--border-strong);
}

.rc-row.vault {
  box-shadow: inset 3px 0 0 0 var(--warn);
}

.rc-row.decrypt-error {
  opacity: 0.72;
}

.rc-row input[type="checkbox"] {
  width: 15px;
  height: 15px;
  margin: 0;
  cursor: pointer;
  accent-color: var(--accent);
}

.rc-row-date {
  font-size: 0.74rem;
  color: var(--muted);
  white-space: nowrap;
}

.rc-date-fallback {
  color: var(--warn);
  font-weight: 700;
  margin-left: 1px;
}

.rc-row-subject {
  font-size: 0.82rem;
  font-weight: 500;
  color: var(--fg);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.rc-row.active .rc-row-subject {
  font-weight: 600;
}

.rc-vault-glyph {
  margin-right: 4px;
}

.rc-row-tags {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.rc-tag {
  display: inline-flex;
  align-items: center;
  height: 20px;
  padding: 0 6px;
  border-radius: 4px;
  font-size: 0.72rem;
  background: var(--elev);
  color: var(--muted);
  border: 1px solid var(--border);
  white-space: nowrap;
}

.rc-tag-warn {
  background: var(--warn-bg);
  border-color: var(--warn);
  color: var(--warn-fg);
  font-weight: 600;
}

.rc-list-footer {
  padding: 8px 10px 4px;
  display: flex;
  justify-content: center;
}

/* Inspector */
.rc-insp-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
}

.rc-insp-meta {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  margin-bottom: 6px;
}

.rc-insp-subject {
  font-size: 0.96rem;
  font-weight: 700;
  line-height: 1.3;
  word-break: break-word;
}

.rc-insp-sender {
  font-size: 0.78rem;
  color: var(--muted);
  margin-top: 3px;
  word-break: break-word;
}

.rc-insp-actions {
  display: flex;
  gap: 6px;
  flex-shrink: 0;
}

.rc-insp-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
}

.rc-insp-body {
  margin: 0;
  padding: 12px;
  border-radius: 8px;
  background: var(--shell);
  border: 1px solid var(--border);
  font-family: inherit;
  font-size: 0.84rem;
  line-height: 1.55;
  white-space: pre-wrap;
  word-break: break-word;
  color: var(--fg-2);
  flex: 1;
  min-height: 120px;
}

.rc-insp-empty {
  flex: 1;
  display: flex;
  align-items: center;
  justify-content: center;
  color: var(--muted);
  font-size: 0.85rem;
}

.rc-att-section {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.rc-att-list {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

/* Bottom Action Bar */
.rc-bottom-bar {
  margin-top: auto;
  min-height: 38px;
  padding: 6px 12px;
  background: var(--pane);
  border-top: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  font-size: 0.76rem;
}

.rc-ks-btn {
  height: 24px;
  padding: 0 8px;
  border: none;
  background: transparent;
  font-size: 0.76rem;
  font-weight: 600;
  gap: 6px;
}

.rc-ks-dot {
  width: 7px;
  height: 7px;
  border-radius: 999px;
  background: var(--ok);
}

.rc-ks-on {
  color: var(--ok-fg);
}

.rc-ks-off {
  color: var(--danger-fg);
}

.rc-ks-off .rc-ks-dot {
  background: var(--danger);
}

.rc-hints {
  display: flex;
  align-items: center;
  gap: 12px;
  color: var(--muted);
}

.rc-hint {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  white-space: nowrap;
}

.rc-bulk-bar {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.rc-bulk-input {
  width: 112px;
  height: 24px;
  padding: 0 6px;
  font-size: 0.75rem;
}

.rc-btn-xs {
  height: 24px;
  padding: 0 8px;
  font-size: 0.74rem;
}

/* Quick-Edit Modal */
.rc-modal-scrim {
  position: fixed;
  inset: 0;
  background: rgba(0, 0, 0, 0.56);
  backdrop-filter: blur(4px);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
  z-index: 40;
}

.rc-modal {
  width: 100%;
  max-width: 420px;
  max-height: calc(100vh - 32px);
  display: flex;
  flex-direction: column;
  background: var(--shell);
  border: 1px solid var(--border-strong);
  border-radius: 12px;
  box-shadow: var(--shadow);
  overflow: hidden;
}

.rc-modal-head {
  flex-shrink: 0;
  padding: 12px 16px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.rc-modal-body {
  padding: 14px 16px;
  display: flex;
  flex-direction: column;
  gap: 12px;
  overflow-y: auto;
  min-height: 0;
}

.rc-modal-foot {
  flex-shrink: 0;
  padding: 10px 16px;
  border-top: 1px solid var(--border);
  background: var(--pane);
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}

/* Approve page */
.rc-approve-head {
  padding: 12px 16px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.rc-approve-body {
  padding: 14px 16px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.reason-box {
  margin: 6px 0;
  padding: 8px 10px;
  border-left: 3px solid var(--warn);
  border-radius: 4px;
  background: var(--shell);
  color: var(--fg);
  white-space: pre-wrap;
  word-break: break-word;
  font-size: 0.85rem;
}

.controls {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
}

.toggle-label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-weight: 500;
  margin: 0;
  color: var(--fg-2);
  font-size: 0.82rem;
  cursor: pointer;
}

.item-row {
  border: 1px solid var(--border);
  border-left: 3px solid var(--warn);
  border-radius: 8px;
  padding: 10px 12px;
  margin-bottom: 8px;
  background: var(--pane);
}

.item-head {
  display: flex;
  gap: 10px;
  align-items: flex-start;
}

.item-head input[type="checkbox"] {
  margin-top: 3px;
  width: 15px;
  height: 15px;
  flex-shrink: 0;
  accent-color: var(--accent);
}

.item-main {
  flex: 1;
  min-width: 0;
}

.item-subject {
  font-weight: 600;
  font-size: 0.88rem;
  word-break: break-word;
}

.item-meta {
  font-size: 0.78rem;
  color: var(--muted);
  word-break: break-word;
  margin-top: 2px;
}

.badges {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
  margin-top: 6px;
}

.badge {
  display: inline-flex;
  align-items: center;
  height: 20px;
  font-size: 0.72rem;
  font-weight: 500;
  padding: 0 7px;
  border-radius: 4px;
  background: var(--elev);
  color: var(--muted);
  border: 1px solid var(--border);
}

.badge-offtag {
  background: var(--warn-bg);
  color: var(--warn-fg);
  border-color: var(--warn);
}

.badge-ok {
  background: var(--ok-bg);
  color: var(--ok-fg);
  border-color: var(--ok);
}

.badge-warn {
  background: var(--warn-bg);
  color: var(--warn-fg);
  border-color: var(--warn);
}

.badge-err {
  background: var(--danger-bg);
  color: var(--danger-fg);
  border-color: var(--danger);
}

.preview-box {
  margin-top: 10px;
  padding: 10px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--shell);
  white-space: pre-wrap;
  word-break: break-word;
  font-size: 0.82rem;
  max-height: 320px;
  overflow: auto;
}

.att-list {
  margin: 8px 0 0;
  padding-left: 18px;
  font-size: 0.78rem;
  color: var(--muted);
}

.sticky-bar {
  position: fixed;
  left: 0;
  right: 0;
  bottom: 0;
  background: var(--pane);
  border-top: 1px solid var(--border-strong);
  padding: 10px 16px;
  display: flex;
  justify-content: center;
}

.sticky-bar-stack {
  width: 100%;
  max-width: 780px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.hidden-selected-banner {
  margin-bottom: 0;
  padding: 6px 10px;
  font-size: 0.78rem;
  font-weight: 600;
  text-align: center;
}

.sticky-bar-inner {
  width: 100%;
  display: grid;
  grid-template-columns: 1fr 1.6fr;
  gap: 10px;
}

.rc-approve-pad {
  padding-bottom: 92px;
}

/* Mobile (<= 860px): Back-button Inspector */
@media (max-width: 860px) {
  .rc-page-full {
    height: auto;
    min-height: 100vh;
    padding: 8px;
  }

  .rc-cmd-bar {
    flex-direction: column;
    align-items: stretch;
    gap: 8px;
    padding: 10px 12px;
  }

  .rc-cmd-controls {
    justify-content: space-between;
  }

  .rc-split {
    display: flex;
    flex-direction: column;
  }

  .rc-list-pane {
    border-right: none;
  }

  .rc-inspector-pane {
    display: none;
  }

  .rc-window.mobile-inspector-open .rc-list-pane,
  .rc-window.mobile-inspector-open .rc-chip-strip,
  .rc-window.mobile-inspector-open .rc-cmd-bar {
    display: none;
  }

  .rc-window.mobile-inspector-open .rc-inspector-pane {
    display: flex;
    min-height: 70vh;
  }

  .rc-row {
    grid-template-columns: 18px minmax(0, 1fr) auto;
    height: auto;
    padding: 8px 10px;
    align-items: start;
  }

  .rc-row-date {
    display: none;
  }

  .rc-row-subject {
    white-space: normal;
  }

  .rc-hints {
    display: none;
  }
}

.rc-mobile-back {
  display: none;
  align-self: flex-start;
}

@media (max-width: 860px) {
  .rc-window.mobile-inspector-open .rc-mobile-back {
    display: inline-flex;
  }
}

/* Import modal */
.rc-dropzone {
  border: 1px dashed var(--border-strong);
  border-radius: 8px;
  padding: 16px 12px;
  background: var(--shell);
  text-align: center;
  color: var(--muted);
  font-size: 0.82rem;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 10px;
  transition: border-color 100ms ease, background-color 100ms ease;
}

.rc-dropzone.drag-over {
  border-color: var(--accent);
  background: var(--accent-soft);
  color: var(--fg);
}

.rc-dropzone-actions {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
  justify-content: center;
}

.rc-import-progress {
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: 0.78rem;
  color: var(--fg-2);
}

.rc-import-progress-head {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.rc-import-current {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 0.76rem;
  color: var(--fg);
}

.rc-import-reauth {
  border: 1px solid var(--warn);
  border-radius: 8px;
  padding: 10px;
  background: var(--pane);
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.rc-import-reauth form {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.rc-import-failures {
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--shell);
  padding: 6px 8px;
  max-height: 140px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: 0.75rem;
}

.rc-import-failure-row {
  color: var(--danger-fg);
  word-break: break-word;
}

.rc-import-status-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  word-break: break-word;
}

.rc-import-ok {
  color: var(--fg-2);
}

.rc-import-warn {
  color: var(--warn-fg);
}

.rc-import-dup {
  color: var(--muted);
}

/* Privacy / Anonymizer modal */
.rc-pii-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 6px 14px;
  border-bottom: 1px solid var(--border);
  background: var(--warn-bg);
  color: var(--warn-fg);
  font-size: 0.78rem;
}

.rc-modal-wide {
  max-width: 640px;
}

.rc-modal-scroll {
  max-height: 70vh;
  overflow-y: auto;
}

.rc-textarea {
  width: 100%;
  resize: vertical;
  min-height: 54px;
  font-family: var(--mono);
  font-size: 0.8rem;
  line-height: 1.4;
}

.rc-pii-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  margin-bottom: 6px;
}

.rc-custom-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 4px;
}

.rc-custom-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.rc-custom-row {
  display: grid;
  grid-template-columns: 150px minmax(0, 1fr) auto;
  gap: 6px;
  align-items: center;
}

.rc-pii-toggles {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  padding: 8px 10px;
  border-radius: 6px;
  background: var(--shell);
  border: 1px solid var(--border);
}

.rc-pii-scratchpad {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding-top: 6px;
  border-top: 1px solid var(--border);
}

.rc-pii-preview {
  min-height: 44px;
  max-height: 160px;
  overflow-y: auto;
  padding: 8px 10px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--shell);
  font-size: 0.78rem;
  white-space: pre-wrap;
  word-break: break-word;
}

mark.rc-pii-mark {
  background: var(--warn-bg);
  color: var(--warn-fg);
  border: 1px solid var(--warn);
  border-radius: 3px;
  padding: 0 3px;
  font-weight: 600;
}

.rc-raw-mode-panel {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px;
  border: 1px solid var(--warn);
  border-radius: 8px;
  background: var(--shell);
}

.rc-raw-mode-options {
  display: flex;
  flex-wrap: wrap;
  gap: 14px;
}

.rc-date-range-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  padding: 8px 10px;
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--shell);
  font-size: 0.78rem;
}

.rc-raw-parts-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin-top: 8px;
  padding-top: 8px;
  border-top: 1px solid var(--border);
}

.rc-optout-label {
  margin-top: 6px;
}

.item-row-deleted {
  opacity: 0.7;
  border-left-color: var(--danger);
}
`;
