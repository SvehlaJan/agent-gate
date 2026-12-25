export const APP_CSS = `:root {
  color-scheme: light dark;
  --bg: #f6f7f9;
  --card: #ffffff;
  --fg: #14171a;
  --muted: #5a6572;
  --border: #d8dee6;
  --accent: #0f5ec9;
  --accent-fg: #ffffff;
  --danger: #b42318;
  --danger-bg: #fef3f2;
  --warn-border: #d97706;
  --warn-bg: #fffbeb;
  --warn-fg: #78350f;
  --badge-bg: #eef2f6;
  --badge-fg: #334155;
  --ok-bg: #ecfdf3;
  --ok-border: #12b76a;
  --ok-fg: #065f46;
}

@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0e1116;
    --card: #161b22;
    --fg: #e6edf3;
    --muted: #9198a1;
    --border: #30363d;
    --accent: #3b82f6;
    --accent-fg: #ffffff;
    --danger: #f87171;
    --danger-bg: #2b1416;
    --warn-border: #d97706;
    --warn-bg: #291e09;
    --warn-fg: #fde68a;
    --badge-bg: #21262d;
    --badge-fg: #c9d1d9;
    --ok-bg: #0b2419;
    --ok-border: #10b981;
    --ok-fg: #a7f3d0;
  }
}

* {
  box-sizing: border-box;
}

body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--fg);
  line-height: 1.45;
}

.wrap {
  max-width: 720px;
  margin: 0 auto;
  padding: 16px 16px 96px;
}

h1 {
  font-size: 1.25rem;
  margin: 0 0 12px;
}

.card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px;
  margin-bottom: 14px;
}

label {
  display: block;
  font-size: 0.9rem;
  font-weight: 600;
  margin-bottom: 4px;
}

input[type="text"],
input[type="password"],
input[type="search"] {
  width: 100%;
  padding: 10px 12px;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--bg);
  color: var(--fg);
  font-size: 1rem;
  margin-bottom: 12px;
}

input[readonly] {
  opacity: 0.78;
}

button {
  appearance: none;
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 14px;
  font-size: 0.95rem;
  font-weight: 600;
  cursor: pointer;
  background: var(--card);
  color: var(--fg);
}

button:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}

button.primary {
  background: var(--accent);
  border-color: var(--accent);
  color: var(--accent-fg);
}

button.danger {
  background: var(--danger);
  border-color: var(--danger);
  color: #ffffff;
}

button.small {
  padding: 6px 10px;
  font-size: 0.82rem;
}

.muted {
  color: var(--muted);
  font-size: 0.87rem;
}

.banner {
  border-radius: 8px;
  padding: 10px 12px;
  margin-bottom: 12px;
  border: 1px solid var(--border);
  font-size: 0.9rem;
}

.banner-warn {
  background: var(--warn-bg);
  border-color: var(--warn-border);
  color: var(--warn-fg);
}

.banner-err {
  background: var(--danger-bg);
  border-color: var(--danger);
  color: var(--danger);
}

.banner-ok {
  background: var(--ok-bg);
  border-color: var(--ok-border);
  color: var(--ok-fg);
}

.reason-box {
  border-left: 4px solid var(--warn-border);
  background: var(--warn-bg);
  color: var(--warn-fg);
  padding: 10px 12px;
  border-radius: 6px;
  margin: 10px 0;
  white-space: pre-wrap;
  word-break: break-word;
}

.controls {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  margin-bottom: 12px;
}

.toggle-label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-weight: 500;
  margin: 0;
  font-size: 0.9rem;
}

.item-row {
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 12px;
  margin-bottom: 10px;
  background: var(--card);
}

.item-head {
  display: flex;
  gap: 10px;
  align-items: flex-start;
}

.item-head input[type="checkbox"] {
  margin-top: 3px;
  width: 18px;
  height: 18px;
  flex-shrink: 0;
}

.item-main {
  flex: 1;
  min-width: 0;
}

.item-subject {
  font-weight: 600;
  word-break: break-word;
}

.item-meta {
  font-size: 0.84rem;
  color: var(--muted);
  word-break: break-word;
  margin-top: 2px;
}

.badges {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 6px;
}

.badge {
  display: inline-block;
  font-size: 0.75rem;
  font-weight: 600;
  padding: 2px 7px;
  border-radius: 999px;
  background: var(--badge-bg);
  color: var(--badge-fg);
}

.badge-offtag {
  background: var(--warn-bg);
  color: var(--warn-fg);
  border: 1px solid var(--warn-border);
}

.preview-box {
  margin-top: 10px;
  padding: 10px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--bg);
  white-space: pre-wrap;
  word-break: break-word;
  font-size: 0.85rem;
  max-height: 320px;
  overflow: auto;
}

.att-list {
  margin: 8px 0 0;
  padding-left: 18px;
  font-size: 0.82rem;
  color: var(--muted);
}

.sticky-bar {
  position: fixed;
  left: 0;
  right: 0;
  bottom: 0;
  background: var(--card);
  border-top: 1px solid var(--border);
  padding: 12px 16px;
  display: flex;
  justify-content: center;
  gap: 12px;
}

.sticky-bar-stack {
  width: 100%;
  max-width: 720px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.hidden-selected-banner {
  margin-bottom: 0;
  padding: 6px 10px;
  font-size: 0.84rem;
  font-weight: 600;
  text-align: center;
}

.sticky-bar-inner {
  width: 100%;
  max-width: 720px;
  display: flex;
  gap: 10px;
}

.sticky-bar-inner button {
  flex: 1;
}

.hidden {
  display: none !important;
}

select {
  padding: 9px 10px;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--bg);
  color: var(--fg);
  font-size: 0.92rem;
}

.ks-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}

.badge-ok {
  background: var(--ok-bg);
  color: var(--ok-fg);
  border: 1px solid var(--ok-border);
}

.badge-danger {
  background: var(--danger-bg);
  color: var(--danger);
  border: 1px solid var(--danger);
}

.badge-inbox {
  background: var(--badge-bg);
  color: var(--badge-fg);
}

.badge-vault {
  background: var(--warn-bg);
  color: var(--warn-fg);
  border: 1px solid var(--warn-border);
}

.nav-row {
  display: flex;
  gap: 8px;
  align-items: center;
  flex-wrap: wrap;
}

.item-actions {
  display: flex;
  gap: 6px;
  flex-shrink: 0;
}
`;
