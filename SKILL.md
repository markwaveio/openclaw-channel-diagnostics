---
name: openclaw-channel-diagnostics
description: Diagnose local OpenClaw Telegram and WhatsApp connection issues by collecting sanitized config, plugin status, gateway status, logs, process state, port checks, and network probes, then writing a Markdown report for remote troubleshooting.
---

# OpenClaw Channel Diagnostics

Use this skill when a user needs a student/customer to run a local OpenClaw diagnostic for Telegram or WhatsApp connection failures and send back a Markdown report.

## Workflow

1. Ask the student to run the bundled script locally on their Mac:

```bash
python3 /path/to/openclaw-channel-diagnostics/scripts/openclaw_channel_diagnostics.py
```

2. If they only need one channel, pass it explicitly:

```bash
python3 /path/to/openclaw-channel-diagnostics/scripts/openclaw_channel_diagnostics.py --channels telegram
python3 /path/to/openclaw-channel-diagnostics/scripts/openclaw_channel_diagnostics.py --channels whatsapp
```

3. The script writes a Markdown report to the current directory by default:

```text
openclaw-diagnostics-YYYYMMDD-HHMMSS.md
```

4. Have the student send that `.md` file back for review.

## Report Contents

The report includes:

- OpenClaw CLI version, gateway status, plugin list, and selected config values.
- Telegram/WhatsApp channel config summary with tokens redacted.
- Recent OpenClaw logs filtered for channel, auth, polling, webhook, network, and provider errors.
- LaunchAgent, process, and listening-port hints.
- Network probes for Telegram API and WhatsApp-related hosts.
- Common findings with likely causes and next commands.

## Safety

The script is read-only except for writing the Markdown report. It redacts common secrets:

- Telegram bot tokens.
- Authorization and bearer tokens.
- Cookie values.
- OpenClaw token-like config fields.
- Long opaque URL/query tokens.

Still review reports before sharing them publicly.

## Interpretation Priorities

When reviewing a returned report, check in this order:

1. Is the relevant plugin installed and enabled?
2. Is `openclaw gateway status` running and probing successfully?
3. Does the gateway log show `channels/telegram` or WhatsApp provider startup?
4. For Telegram, do `dmPolicy` and `allowFrom` match the intended mode?
5. For WhatsApp, is pairing/login state present, or does the log show QR/session/auth errors?
6. Do network probes fail because Telegram/WhatsApp endpoints are unreachable?
7. Does the LaunchAgent use a fragile Node path from `nvm`, `fnm`, `asdf`, or Homebrew mismatch?

