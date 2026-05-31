#!/usr/bin/env python3
"""
Collect a sanitized local OpenClaw Telegram/WhatsApp diagnostic report.

The script is intentionally dependency-free and read-only except for writing
the final Markdown report.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import glob
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


SECRET_PATTERNS = [
    re.compile(r"\b\d{7,12}:[A-Za-z0-9_-]{25,}\b"),
    re.compile(r"(?i)(botToken|token|apiKey|secret|password|authorization|cookie)(['\"\s:=]+)([^,'\"\s}]{8,})"),
    re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}"),
    re.compile(r"(?i)(https?://[^\s?]+[?][^\s]*?(token|key|secret|auth)[^=\s]*=)[^&\s]+"),
]

CHANNEL_TERMS = {
    "telegram": [
        "telegram",
        "bot",
        "polling",
        "webhook",
        "getupdates",
        "botfather",
        "401",
        "403",
        "409",
        "429",
    ],
    "whatsapp": [
        "whatsapp",
        "baileys",
        "qr",
        "pair",
        "session",
        "login",
        "auth",
        "socket",
        "connection",
    ],
}

ERROR_TERMS = [
    "error",
    "warn",
    "failed",
    "failure",
    "denied",
    "forbidden",
    "unauthorized",
    "timeout",
    "network",
    "econn",
    "enotfound",
    "etimedout",
    "blocked",
    "not installed",
    "disabled",
    "invalid",
]


def redact(text: str) -> str:
    out = text
    for pattern in SECRET_PATTERNS:
        def repl(match: re.Match[str]) -> str:
            if len(match.groups()) >= 3:
                return f"{match.group(1)}{match.group(2)}<REDACTED>"
            if len(match.groups()) >= 1 and match.group(1).lower().startswith("http"):
                return f"{match.group(1)}<REDACTED>"
            if len(match.groups()) >= 1:
                return f"{match.group(1)}<REDACTED>"
            return "<REDACTED>"

        out = pattern.sub(repl, out)
    return out


def run_cmd(args: list[str], timeout: int = 20) -> dict[str, Any]:
    exe = shutil.which(args[0])
    if not exe:
        return {
            "cmd": " ".join(args),
            "ok": False,
            "returncode": None,
            "stdout": "",
            "stderr": f"{args[0]} not found in PATH",
        }
    try:
        proc = subprocess.run(
            args,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        return {
            "cmd": " ".join(args),
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": redact(proc.stdout.strip()),
            "stderr": redact(proc.stderr.strip()),
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "cmd": " ".join(args),
            "ok": False,
            "returncode": None,
            "stdout": redact((exc.stdout or "").strip() if isinstance(exc.stdout, str) else ""),
            "stderr": f"timed out after {timeout}s",
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "cmd": " ".join(args),
            "ok": False,
            "returncode": None,
            "stdout": "",
            "stderr": redact(repr(exc)),
        }


def read_json(path: Path) -> Any | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def summarize_config(config: dict[str, Any], channels: list[str]) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    channels_cfg = config.get("channels") if isinstance(config.get("channels"), dict) else {}
    plugins_cfg = config.get("plugins") if isinstance(config.get("plugins"), dict) else {}
    entries = plugins_cfg.get("entries") if isinstance(plugins_cfg.get("entries"), dict) else {}
    for channel in channels:
        c = channels_cfg.get(channel) if isinstance(channels_cfg.get(channel), dict) else {}
        p = entries.get(channel) if isinstance(entries.get(channel), dict) else entries.get(channel)
        item: dict[str, Any] = {}
        for key in [
            "enabled",
            "dmPolicy",
            "allowFrom",
            "mode",
            "profile",
            "botUsername",
            "phoneNumber",
            "session",
            "pairing",
            "webhook",
            "polling",
        ]:
            if key in c:
                item[key] = c[key]
        for key, value in c.items():
            lower = key.lower()
            if lower.endswith("token") or "secret" in lower or "password" in lower:
                item[key] = "<SET>" if value else "<EMPTY>"
        item["pluginEntry"] = p if not isinstance(p, dict) else {k: v for k, v in p.items() if k.lower() not in {"token", "secret", "password"}}
        summary[channel] = item
    return summary


def find_log_files(home: Path, explicit_log: str | None) -> list[Path]:
    candidates: list[Path] = []
    if explicit_log:
        candidates.append(Path(explicit_log).expanduser())
    candidates.extend(Path(p) for p in glob.glob("/tmp/openclaw/openclaw-*.log"))
    candidates.extend((home / ".openclaw" / "logs").glob("*.log"))
    candidates.extend((home / ".openclaw" / "logs").glob("*.err.log"))
    seen: set[str] = set()
    result: list[Path] = []
    for path in candidates:
        key = str(path)
        if key not in seen and path.exists() and path.is_file():
            seen.add(key)
            result.append(path)
    result.sort(key=lambda p: p.stat().st_mtime if p.exists() else 0, reverse=True)
    return result[:8]


def collect_log_matches(paths: list[Path], channels: list[str], max_lines: int) -> dict[str, list[str]]:
    terms = set(ERROR_TERMS)
    for ch in channels:
        terms.update(CHANNEL_TERMS.get(ch, [ch]))
    terms_l = [t.lower() for t in terms]
    collected: dict[str, list[str]] = {}
    for path in paths:
        matches: list[str] = []
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception as exc:  # noqa: BLE001
            collected[str(path)] = [f"<could not read log: {exc}>"]
            continue
        for line in lines[-4000:]:
            lower = line.lower()
            if any(term in lower for term in terms_l):
                matches.append(redact(line))
        collected[str(path)] = matches[-max_lines:]
    return collected


def tcp_probe(host: str, port: int, timeout: float = 5.0) -> dict[str, Any]:
    started = _dt.datetime.now()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            ms = int((_dt.datetime.now() - started).total_seconds() * 1000)
            return {"target": f"{host}:{port}", "ok": True, "ms": ms, "error": ""}
    except Exception as exc:  # noqa: BLE001
        return {"target": f"{host}:{port}", "ok": False, "ms": None, "error": repr(exc)}


def http_probe(url: str, timeout: int = 8) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": "openclaw-channel-diagnostics/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            return {"url": url, "ok": True, "status": resp.status, "error": ""}
    except urllib.error.HTTPError as exc:
        return {"url": url, "ok": exc.code < 500, "status": exc.code, "error": redact(str(exc))}
    except Exception as exc:  # noqa: BLE001
        return {"url": url, "ok": False, "status": None, "error": redact(repr(exc))}


def fenced(text: str) -> str:
    if not text:
        return "_empty_"
    return f"```text\n{text[:20000]}\n```"


def command_block(result: dict[str, Any]) -> str:
    body = []
    body.append(f"$ {result['cmd']}")
    body.append(f"returncode: {result['returncode']}")
    if result["stdout"]:
        body.append("\nstdout:\n" + result["stdout"])
    if result["stderr"]:
        body.append("\nstderr:\n" + result["stderr"])
    return fenced("\n".join(body))


def infer_findings(report: dict[str, Any], channels: list[str]) -> list[str]:
    findings: list[str] = []
    plugin_stdout = report.get("commands", {}).get("plugins_list", {}).get("stdout", "").lower()
    gateway_stdout = report.get("commands", {}).get("gateway_status", {}).get("stdout", "").lower()
    config_summary = report.get("configSummary", {})

    for ch in channels:
        if ch in plugin_stdout:
            lines = [line.lower() for line in plugin_stdout.splitlines() if ch in line.lower()]
            if any("disabled" in line for line in lines):
                findings.append(f"{ch}: plugin appears disabled. Run `openclaw plugins enable {ch}` then `openclaw gateway restart`.")
        else:
            findings.append(f"{ch}: plugin was not visible in `openclaw plugins list`; it may be missing or the list output was truncated.")

        channel_cfg = config_summary.get(ch, {})
        if ch == "telegram":
            if not channel_cfg:
                findings.append("telegram: no `channels.telegram` config summary found.")
            if channel_cfg.get("dmPolicy") == "allowlist" and not channel_cfg.get("allowFrom"):
                findings.append("telegram: `dmPolicy=allowlist` but `allowFrom` is empty.")
        if ch == "whatsapp":
            if "not installed" in plugin_stdout or "not installed" in gateway_stdout:
                findings.append("whatsapp: config references WhatsApp but plugin may not be installed.")

    if "runtime: running" not in gateway_stdout and "connectivity probe: ok" not in gateway_stdout:
        findings.append("gateway: status output does not clearly show a healthy running gateway.")
    if "version manager" in gateway_stdout or "/.nvm/" in gateway_stdout or "fnm" in gateway_stdout:
        findings.append("gateway: LaunchAgent uses a Node version manager path; this can break after shell or Node upgrades.")

    for probe in report.get("network", []):
        if not probe.get("ok"):
            findings.append(f"network: probe failed for {probe.get('target') or probe.get('url')}: {probe.get('error')}")

    if not findings:
        findings.append("No obvious single cause found in summary. Review filtered logs below for provider startup, auth, and network errors.")
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect sanitized OpenClaw Telegram/WhatsApp diagnostics.")
    parser.add_argument("--channels", default="telegram,whatsapp", help="Comma-separated channels to diagnose.")
    parser.add_argument("--output", default="", help="Markdown output path. Defaults to ./openclaw-diagnostics-<timestamp>.md")
    parser.add_argument("--log", default="", help="Optional explicit OpenClaw log path.")
    parser.add_argument("--max-log-lines", type=int, default=120, help="Max filtered lines per log file.")
    args = parser.parse_args()

    channels = [c.strip().lower() for c in args.channels.split(",") if c.strip()]
    channels = [c for c in channels if c in {"telegram", "whatsapp"}]
    if not channels:
        print("No supported channels selected. Use telegram, whatsapp, or both.", file=sys.stderr)
        return 2

    home = Path.home()
    config_path = home / ".openclaw" / "openclaw.json"
    config = read_json(config_path)

    commands = {
        "openclaw_version": run_cmd(["openclaw", "--version"], timeout=10),
        "gateway_status": run_cmd(["openclaw", "gateway", "status"], timeout=25),
        "status": run_cmd(["openclaw", "status"], timeout=25),
        "plugins_list": run_cmd(["openclaw", "plugins", "list"], timeout=30),
    }
    for ch in channels:
        commands[f"config_{ch}_dmPolicy"] = run_cmd(["openclaw", "config", "get", f"channels.{ch}.dmPolicy"], timeout=10)
        commands[f"config_{ch}_allowFrom"] = run_cmd(["openclaw", "config", "get", f"channels.{ch}.allowFrom"], timeout=10)
        commands[f"config_{ch}_enabled"] = run_cmd(["openclaw", "config", "get", f"channels.{ch}.enabled"], timeout=10)

    commands["ps_openclaw"] = run_cmd(["ps", "-axo", "pid,ppid,stat,lstart,command"], timeout=10)
    commands["launchctl_gateway"] = run_cmd(["launchctl", "print", f"gui/{os.getuid()}/ai.openclaw.gateway"], timeout=10)

    log_files = find_log_files(home, args.log or None)
    log_matches = collect_log_matches(log_files, channels, args.max_log_lines)

    network: list[dict[str, Any]] = []
    if "telegram" in channels:
        network.append(tcp_probe("api.telegram.org", 443))
        network.append(http_probe("https://api.telegram.org"))
    if "whatsapp" in channels:
        network.append(tcp_probe("web.whatsapp.com", 443))
        network.append(tcp_probe("mmg.whatsapp.net", 443))
        network.append(http_probe("https://web.whatsapp.com"))

    report: dict[str, Any] = {
        "generatedAt": _dt.datetime.now().isoformat(timespec="seconds"),
        "host": {
            "user": os.environ.get("USER", ""),
            "home": str(home),
            "platform": platform.platform(),
            "python": sys.version.split()[0],
            "cwd": os.getcwd(),
        },
        "channels": channels,
        "configPath": str(config_path),
        "configExists": config_path.exists(),
        "configSummary": summarize_config(config, channels) if isinstance(config, dict) else {},
        "commands": commands,
        "logFiles": [str(p) for p in log_files],
        "logMatches": log_matches,
        "network": network,
    }
    report["findings"] = infer_findings(report, channels)

    ts = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    output = Path(args.output).expanduser() if args.output else Path.cwd() / f"openclaw-diagnostics-{ts}.md"

    lines: list[str] = []
    lines.append("# OpenClaw Channel Diagnostics")
    lines.append("")
    lines.append(f"- Generated: `{report['generatedAt']}`")
    lines.append(f"- Channels: `{', '.join(channels)}`")
    lines.append(f"- Host: `{report['host']['platform']}`")
    lines.append(f"- Config: `{report['configPath']}` exists=`{report['configExists']}`")
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    for item in report["findings"]:
        lines.append(f"- {item}")
    lines.append("")
    lines.append("## Config Summary")
    lines.append("")
    lines.append(fenced(json.dumps(report["configSummary"], ensure_ascii=False, indent=2)))
    lines.append("")
    lines.append("## Network Probes")
    lines.append("")
    lines.append(fenced(json.dumps(report["network"], ensure_ascii=False, indent=2)))
    lines.append("")
    lines.append("## Command Output")
    lines.append("")
    for name, result in commands.items():
        lines.append(f"### {name}")
        lines.append("")
        if name == "ps_openclaw":
            text = result.get("stdout", "")
            filtered = "\n".join(line for line in text.splitlines() if "openclaw" in line.lower() or "node" in line.lower())
            result = dict(result)
            result["stdout"] = filtered or text[:4000]
        lines.append(command_block(result))
        lines.append("")
    lines.append("## Filtered Logs")
    lines.append("")
    if not log_matches:
        lines.append("_No OpenClaw log files found._")
    for path, matches in log_matches.items():
        lines.append(f"### {path}")
        lines.append("")
        lines.append(fenced("\n".join(matches) if matches else "_No matching channel/error lines in recent log window._"))
        lines.append("")
    lines.append("## Raw Diagnostic JSON")
    lines.append("")
    compact = dict(report)
    compact["commands"] = {k: {kk: vv for kk, vv in v.items() if kk != "stdout" or len(str(vv)) < 12000} for k, v in commands.items()}
    lines.append(fenced(json.dumps(compact, ensure_ascii=False, indent=2)))
    lines.append("")

    output.write_text(redact("\n".join(lines)), encoding="utf-8")
    print(f"Wrote diagnostic report: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
