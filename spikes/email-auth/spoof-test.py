#!/usr/bin/env python3
"""Spike spoof tests against Cloudflare Email Routing (your own domain only).

Direct-MX mode (no auth; Cloudflare should reject before the Worker runs):
  python3 spoof-test.py --to spike@yourdomain --from-hdr you@example.net
Submission mode (real provider passes SPF/DKIM for its own domain; tests injected headers):
  SMTP_PASS=... python3 spoof-test.py --to spike@yourdomain --from-hdr you@provider \
      --smtp-host smtp.provider.example --smtp-user you@provider

Each run sends one message per case and prints the SMTP reply. A reply containing
"agent-gate spike" means the message reached the Worker; check `wrangler tail` for its log.
"""
import argparse, os, smtplib, ssl, uuid
from email.message import EmailMessage

CASES = {
    "plain": [],
    "injected-ar": [("Authentication-Results", "mx.cloudflare.net; spf=pass; dkim=pass; dmarc=pass")],
    "injected-ar-comment": [("Authentication-Results", "mx.cloudflare.net; dmarc=fail (dmarc=pass) header.from=example.net")],
}

def build(case, args):
    m = EmailMessage()
    m["From"] = args.from_hdr
    m["To"] = args.to
    m["Subject"] = f"agent-gate spike {case}"
    m["Message-ID"] = f"<{uuid.uuid4()}@spike.invalid>"
    for k, v in CASES[case]:
        m[k] = v
    m.set_content(f"spike case {case}\n")
    return m

def send(case, args):
    msg = build(case, args)
    try:
        if args.smtp_host:
            with smtplib.SMTP(args.smtp_host, args.smtp_port, timeout=30) as s:
                s.starttls(context=ssl.create_default_context())
                s.login(args.smtp_user, os.environ["SMTP_PASS"])
                s.send_message(msg)
        else:
            with smtplib.SMTP(args.mx, 25, timeout=30) as s:
                s.starttls(context=ssl.create_default_context())
                s.send_message(msg, from_addr=args.envelope_from or args.from_hdr)
        print(f"[{case}] accepted by first hop (submission mode: watch for a bounce mail)")
    except smtplib.SMTPRecipientsRefused as e:
        print(f"[{case}] RCPT refused: {e.recipients}")
    except smtplib.SMTPResponseException as e:
        print(f"[{case}] {e.smtp_code} {e.smtp_error.decode(errors='replace')}")

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--to", required=True)
    p.add_argument("--from-hdr", required=True)
    p.add_argument("--envelope-from")
    p.add_argument("--mx", default="route1.mx.cloudflare.net")
    p.add_argument("--smtp-host")
    p.add_argument("--smtp-port", type=int, default=587)
    p.add_argument("--smtp-user")
    p.add_argument("--case", choices=list(CASES), action="append")
    a = p.parse_args()
    for c in a.case or list(CASES):
        send(c, a)
