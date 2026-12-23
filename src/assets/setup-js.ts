export const SETUP_JS = `(function () {
  "use strict";

  var cryptoApi = window.AgentGateCrypto;
  var tokenInput = document.getElementById("setup-token");
  var passInput = document.getElementById("passphrase");
  var form = document.getElementById("setup-form");
  var tokenCard = document.getElementById("setup-token-card");
  var submitBtn = document.getElementById("setup-submit");
  var statusEl = document.getElementById("setup-status");

  function showStatus(text, kind) {
    statusEl.textContent = text;
    statusEl.className = "banner " + kind;
    statusEl.classList.remove("hidden");
  }

  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var setupToken = (tokenInput.value || "").trim();
    var passphrase = passInput.value || "";

    if (setupToken.length < 16) {
      showStatus("Paste the temporary SETUP_TOKEN first (at least 16 characters).", "banner-err");
      return;
    }
    if (!passphrase) {
      showStatus("Generate or enter a vault passphrase.", "banner-err");
      return;
    }

    submitBtn.disabled = true;
    showStatus("Generating RSA-OAEP-2048 vault key and deriving keys (600,000 PBKDF2 iterations)...", "banner-warn");

    var authKeyBytes = null;
    try {
      var salt = new Uint8Array(16);
      crypto.getRandomValues(salt);
      var kdfParams = {
        v: 1,
        alg: "PBKDF2-SHA256",
        salt: cryptoApi.toBase64Url(salt),
        iterations: 600000
      };

      var derived = await cryptoApi.deriveFromPassphrase(passphrase, kdfParams);
      authKeyBytes = derived.authKey;
      var generated = await cryptoApi.generateAndWrapVaultKey(derived.wrapKey);

      var res = await fetch("/api/setup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          setupToken: setupToken,
          public_key_jwk: generated.publicKeyJwk,
          kdf_params_json: kdfParams,
          authKey: cryptoApi.toBase64Url(authKeyBytes),
          wrapped_private_key_json: generated.wrappedPrivateKey
        })
      });

      var data = await res.json().catch(function () { return {}; });
      if (!res.ok) {
        var msg = data.error || ("Setup failed (HTTP " + res.status + ")");
        if (data.traceId) msg += " [traceId: " + data.traceId + "]";
        showStatus(msg, "banner-err");
        submitBtn.disabled = false;
        return;
      }

      tokenInput.value = "";
      passInput.value = "";
      tokenCard.classList.add("hidden");
      form.classList.add("hidden");
      showStatus(
        "Vault setup complete. Save the passphrase in your password manager, verify unlock on both laptop and phone before deleting SETUP_TOKEN, then run: wrangler secret delete SETUP_TOKEN.",
        "banner-ok"
      );
    } catch (err) {
      showStatus("Setup error: " + (err && err.message ? err.message : "unknown error"), "banner-err");
      submitBtn.disabled = false;
    } finally {
      if (authKeyBytes) authKeyBytes.fill(0);
    }
  });
})();
`;
