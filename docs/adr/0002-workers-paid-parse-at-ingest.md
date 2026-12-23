# Workers Paid; parse MIME at ingest

The MVP runs on Workers Paid (\$5/mo, 30 s CPU) and parses each email with `postal-mime` in the `email()` handler before sealing it.

**Why:** the spike measured real `cpuTime` on Workers Free: 9 ms for a 17 KB newsletter, **21 ms for a 104 KB HTML newsletter**, 10 ms for an invoice with an 85 KB PDF. A local benchmark put a 300 KB PDF mail at ~17 ms and a 2 MB PDF mail at ~105 ms of `postal-mime` time. Free's 10 ms cap would bounce ordinary mail. Paying removes that whole class of failures with zero design work, and keeps untrusted MIME parsing out of the zero-knowledge browser realm.

## Considered Options

- **Free plan + "seal raw, parse later" (dropped):** the Worker only verifies headers and encrypts raw MIME; vault mail is parsed in the Approver's browser. ❌ Rejected on security grounds as well as complexity: running an untrusted-input MIME parser inside the exact browser JS realm holding the unwrapped Vault Private Key expands the high-value attack surface just to save \$5/mo.
- **Hand-written lean MIME extractor** using native `atob` / `TextDecoder` and skipping attachments: fast, but a custom MIME parser is a long-term correctness liability (and attachments are needed in MVP).
- **Streaming only the header block to save CPU** (from the first spec): not a CPU win (CPU is in parsing, not reading), **but** header-first streaming up to 64 KB *is* kept for memory safety — preventing concurrent 25 MiB unauthenticated spoofs from OOM-ing the 128 MB Worker isolate before sender verification runs.

## Consequences

- Steady-state platform baseline is \$5/mo (Workers Paid), removing CPU timeouts on ordinary HTML newsletters and multi-MB attachments.
- `postal-mime` runs strictly in the stateless Worker isolate with bounded depth/parts/headers, never inside the zero-knowledge browser context.
- Workers' 128 MB isolate RAM limit still bounds raw email (`15 MB`) and attachment (`10 MB`) sizes, requiring sequential attachment encryption/upload and dropping the `raw` buffer immediately after parsing.
