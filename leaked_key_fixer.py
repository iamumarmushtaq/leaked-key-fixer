#!/usr/bin/env python3
"""leaked-key-fixer: you leaked a key. Here is exactly what to do, in order.

Give it a file, a folder, a git repo, or paste the key on stdin. It works out
what kind of key it is (AWS, GitHub, OpenAI, Anthropic, Stripe, Slack, Google,
and more) and prints a step-by-step fix plan for that exact provider:

  1. revoke it   (where to click, the page link)
  2. check if someone used it
  3. put a new one in the right place
  4. scrub it from git history (only after step 1)

With --git it also finds keys hiding in old commits, and tells you which
commits and files hold them.

It never sends your key anywhere and never prints it in full. Offline,
standard library only, Python 3.10+.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field

__version__ = "0.1.0"

# --------------------------------------------------------------------------- providers
# Each provider: what the key is, how to revoke it, how to check for misuse.
PROVIDERS: dict[str, dict] = {
    "aws": {
        "name": "AWS access key",
        "revoke": [
            "Open the IAM console: https://console.aws.amazon.com/iam/",
            "Find the user that owns this access key ID (Users, then Security credentials).",
            "Create a new access key first if something still needs one, then Deactivate the leaked key and Delete it.",
        ],
        "misuse": [
            "In CloudTrail, open Event history and filter by 'AWS access key' = this key ID.",
            "Check Billing for new charges, and EC2 in every region for instances you didn't start.",
        ],
        "note": "AWS also scans public GitHub and may already have attached a quarantine policy to this user.",
    },
    "aws-secret": {
        "name": "AWS secret access key",
        "revoke": [
            "Find its matching access key ID (AKIA... or ASIA...) in the same file or commit.",
            "Open https://console.aws.amazon.com/iam/ and Deactivate, then Delete, that access key.",
        ],
        "misuse": ["In CloudTrail Event history, filter by the matching access key ID."],
    },
    "github": {
        "name": "GitHub token",
        "revoke": [
            "Open https://github.com/settings/tokens (classic) or https://github.com/settings/personal-access-tokens (fine-grained).",
            "Delete the token. For an OAuth or GitHub App token (gho_, ghu_, ghs_), revoke the app at https://github.com/settings/applications.",
        ],
        "misuse": [
            "Check your security log: https://github.com/settings/security-log",
            "Look for new SSH keys, deploy keys, webhooks, or repos you didn't create.",
        ],
    },
    "gitlab": {
        "name": "GitLab personal access token",
        "revoke": ["Open https://gitlab.com/-/user_settings/personal_access_tokens and Revoke it (or the same page on your own GitLab server)."],
        "misuse": ["Check your account's Active sessions and the project's audit events."],
    },
    "openai": {
        "name": "OpenAI API key",
        "revoke": ["Open https://platform.openai.com/api-keys and Delete (revoke) the key."],
        "misuse": ["Check https://platform.openai.com/usage for spending you don't recognise, and lower your usage limit."],
    },
    "anthropic": {
        "name": "Anthropic (Claude) API key",
        "revoke": ["Open the Claude Console at https://console.anthropic.com/settings/keys and Delete the key."],
        "misuse": ["Check Usage and Cost in the Console for calls you didn't make."],
        "note": "Anthropic is a GitHub secret-scanning partner, so a key pushed to a public repo may already be revoked for you.",
    },
    "stripe": {
        "name": "Stripe secret key",
        "revoke": [
            "Open https://dashboard.stripe.com/apikeys",
            "Click the ... next to the key and choose Roll key. Set the old key to expire now, not later.",
        ],
        "misuse": ["In the Dashboard, check Developers, then Logs, for API calls from IPs you don't know, and look for new refunds or payouts."],
    },
    "stripe-test": {
        "name": "Stripe test-mode key",
        "revoke": ["Roll it at https://dashboard.stripe.com/test/apikeys"],
        "misuse": ["Test keys can't move real money, but roll it anyway so your test data stays yours."],
        "severity": "medium",
    },
    "google-api": {
        "name": "Google API key",
        "revoke": [
            "Open https://console.cloud.google.com/apis/credentials (pick the right project at the top).",
            "Find the key, choose Regenerate key or Delete. If you keep a key, add API and app restrictions to it.",
        ],
        "misuse": ["Check APIs & Services, then Metrics, and Billing, for traffic you don't recognise."],
    },
    "gcp-service-account": {
        "name": "Google Cloud service account key (JSON)",
        "revoke": [
            "Open https://console.cloud.google.com/iam-admin/serviceaccounts",
            "Open the service account named in the JSON (client_email), go to Keys, and Delete the key with the matching key ID.",
        ],
        "misuse": ["In Logs Explorer, filter on the service account's email to see what it did."],
    },
    "slack": {
        "name": "Slack token",
        "revoke": [
            "Open https://api.slack.com/apps, pick the app, go to OAuth & Permissions, and Revoke the token (or rotate it under Token Rotation).",
        ],
        "misuse": ["Workspace admins can check the access logs for the app."],
    },
    "slack-webhook": {
        "name": "Slack incoming webhook URL",
        "revoke": ["Open https://api.slack.com/apps, pick the app, go to Incoming Webhooks, and Remove the webhook. Add a new one."],
        "misuse": ["Anyone with the URL can post into that channel. Check the channel for messages you didn't send."],
        "severity": "medium",
    },
    "discord-webhook": {
        "name": "Discord webhook URL",
        "revoke": ["In Discord, open the channel's settings, then Integrations, then Webhooks, and Delete the webhook."],
        "misuse": ["Anyone with the URL can post into that channel."],
        "severity": "medium",
    },
    "discord-bot": {
        "name": "Discord bot token",
        "revoke": ["Open https://discord.com/developers/applications, pick the app, go to Bot, and press Reset Token."],
        "misuse": ["Check your servers' audit logs for actions by the bot you didn't expect."],
    },
    "telegram-bot": {
        "name": "Telegram bot token",
        "revoke": ["Message @BotFather in Telegram, send /revoke, and pick the bot. It gives you a new token."],
        "misuse": ["Check whether the bot sent messages or changed its name or picture."],
    },
    "sendgrid": {
        "name": "SendGrid API key",
        "revoke": ["Open https://app.sendgrid.com/settings/api_keys and Delete the key."],
        "misuse": ["Check Activity for emails you didn't send. Leaked mail keys are often used for spam and phishing."],
    },
    "twilio": {
        "name": "Twilio API key",
        "revoke": ["In the Twilio Console (https://console.twilio.com), open API keys & tokens and Delete the key. If the Auth Token leaked, rotate it there too."],
        "misuse": ["Check Monitor, then Logs, for calls and texts you didn't make."],
    },
    "npm": {
        "name": "npm access token",
        "revoke": ["On https://www.npmjs.com sign in, open your avatar, then Access Tokens, and Delete the token."],
        "misuse": ["Check every package you maintain for versions you didn't publish. Leaked npm tokens are how worms like Shai-Hulud spread."],
    },
    "pypi": {
        "name": "PyPI API token",
        "revoke": ["Open https://pypi.org/manage/account/token/ and Remove the token."],
        "misuse": ["Check each of your projects' release history for uploads you didn't make. PyPI also scans GitHub and may have revoked it already."],
    },
    "huggingface": {
        "name": "Hugging Face token",
        "revoke": ["Open https://huggingface.co/settings/tokens and Invalidate or delete it."],
        "misuse": ["Check your models, datasets and Spaces for changes you didn't make."],
    },
    "private-key": {
        "name": "Private key",
        "revoke": [
            "Treat the key as burned. Make a new key pair.",
            "Remove the old public key everywhere it's trusted: servers' ~/.ssh/authorized_keys, GitHub/GitLab SSH or deploy keys, cloud consoles.",
            "If it's a TLS certificate key, ask your certificate authority to revoke the certificate and issue a new one.",
        ],
        "misuse": ["Check server auth logs (for example /var/log/auth.log) for logins with that key."],
    },
    "db-url": {
        "name": "Database connection string with a password",
        "revoke": [
            "Change that database user's password now (ALTER USER ... PASSWORD ... in Postgres or MySQL, or your host's dashboard).",
            "If the database is reachable from the internet, limit it to the IPs that need it.",
        ],
        "misuse": ["Check the database logs for logins from addresses you don't know, and look for dropped or changed tables."],
    },
    "jwt": {
        "name": "JSON Web Token",
        "revoke": [
            "A JWT usually works until it expires. If it's long-lived, rotate the secret or key that signed it, so every old token stops working.",
            "Sign the user (or service) out everywhere if your system supports it.",
        ],
        "misuse": ["Check your app's logs for requests made with this token."],
        "severity": "medium",
    },
    "generic": {
        "name": "Password or secret in a variable",
        "revoke": ["Find which service this secret belongs to, and change or regenerate it there."],
        "misuse": ["Check that service's logs for use you don't recognise."],
        "severity": "medium",
    },
}

# (provider, regex). Order matters: specific before general.
PATTERNS: list[tuple[str, re.Pattern]] = [(p, re.compile(rx)) for p, rx in [
    ("private-key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
    ("gcp-service-account", r'"type"\s*:\s*"service_account"'),
    ("aws", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("aws-secret", r"(?i)aws_?secret_?(?:access_?)?key\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})\b"),
    ("github", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b"),
    ("gitlab", r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    ("anthropic", r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}\b"),
    ("openai", r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b|\bsk-proj-[A-Za-z0-9_-]{40,}\b"),
    ("stripe", r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b"),
    ("stripe-test", r"\b(?:sk|rk)_test_[A-Za-z0-9]{20,}\b"),
    ("google-api", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("slack-webhook", r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}"),
    ("slack", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b|\bxapp-\d-[A-Z0-9]+-\d+-[a-f0-9]{20,}\b"),
    ("discord-webhook", r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{50,}"),
    ("discord-bot", r"\b[MNO][A-Za-z\d_-]{23,25}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,38}\b"),
    ("telegram-bot", r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b"),
    ("sendgrid", r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
    ("twilio", r"\bSK[0-9a-f]{32}\b"),
    ("npm", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("pypi", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}\b"),
    ("huggingface", r"\bhf_[A-Za-z0-9]{34}\b"),
    ("db-url", r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqps?)://[^\s:/@'\"]+:([^\s@'\"]{3,})@[^\s'\"]+"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ("generic", r"(?i)\b(?:password|passwd|secret|api_?key|access_?token|auth_?token|client_?secret)\s*[:=]\s*[\"']([^\"'\s]{12,})[\"']"),
]]

PLACEHOLDER = re.compile(r"(?i)example|dummy|sample|placeholder|changeme|your[_-]?|xxxx|<[^>]+>|\$\{|redacted|fake|test123|0000000000")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox", ".mypy_cache"}
MAX_FILE = 2_000_000


@dataclass
class Finding:
    provider: str
    secret: str
    where: list[str] = field(default_factory=list)
    in_history_only: bool = False
    example: bool = False

    @property
    def masked(self) -> str:
        return mask(self.secret)


def mask(s: str) -> str:
    """Show just enough to recognise the key, never enough to use it."""
    s = s.strip()
    if len(s) < 20:
        return f"{s[:2]}...{s[-2:]} ({len(s)} chars)"
    head = 6 if re.match(r"^[A-Za-z]{2,8}[-_.]", s) or s.startswith(("AKIA", "ASIA")) else 4
    return f"{s[:head]}...{s[-4:]} ({len(s)} chars)"


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def find_in_text(text: str) -> list[tuple[str, str, int]]:
    """Return (provider, secret, line number)."""
    out, taken = [], []
    for provider, rx in PATTERNS:
        for m in rx.finditer(text):
            span = m.span()
            if any(a <= span[0] < b for a, b in taken):
                continue
            secret = m.group(1) if rx.groups and m.group(1) else m.group(0)
            if provider == "generic" and (entropy(secret) < 3.0 or PLACEHOLDER.search(secret)):
                continue
            if provider == "private-key":
                end = text.find("-----END", span[1])
                secret = text[span[0]: text.find("-----", end + 8) + 5] if end != -1 else m.group(0)
            if provider == "gcp-service-account":
                km = re.search(r'"private_key_id"\s*:\s*"([0-9a-f]{20,})"', text)
                secret = km.group(1) if km else m.group(0)
            taken.append(span)
            out.append((provider, secret, text.count("\n", 0, span[0]) + 1))
    return out


def is_example(secret: str) -> bool:
    return bool(re.search(r"(?i)example|dummy|placeholder|fake|xxxxxxxx", secret))


# --------------------------------------------------------------------------- sources
def scan_path(root: str) -> list[tuple[str, str, str]]:
    """(provider, secret, where) for files under root."""
    out = []
    paths = [root] if os.path.isfile(root) else []
    if not paths:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            paths += [os.path.join(dirpath, f) for f in filenames]
    for p in sorted(paths):
        try:
            if os.path.getsize(p) > MAX_FILE:
                continue
            with open(p, "rb") as fh:
                raw = fh.read()
        except OSError:
            continue
        if b"\0" in raw[:4096]:
            continue
        text = raw.decode("utf-8", errors="replace")
        rel = os.path.relpath(p, root) if os.path.isdir(root) else p
        for provider, secret, line in find_in_text(text):
            out.append((provider, secret, f"{rel}:{line}"))
    return out


def git_log(repo: str) -> str:
    try:
        res = subprocess.run(["git", "-C", repo, "log", "-p", "--all", "--no-color", "--no-ext-diff",
                              "--format=commit %H %as"], capture_output=True, text=True, errors="replace", check=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise RuntimeError(f"couldn't read git history in {repo}: {exc}") from exc
    return res.stdout


def scan_git_history(log_text: str) -> list[tuple[str, str, str]]:
    """(provider, secret, where) for lines added in any commit."""
    out = []
    commit = date = path = ""
    added: list[str] = []

    def flush():
        if added and path:
            for provider, secret, _ in find_in_text("\n".join(added)):
                out.append((provider, secret, f"commit {commit[:10]} ({date}) {path}"))

    for line in log_text.splitlines():
        if line.startswith("commit "):
            flush()
            added = []
            parts = line.split()
            commit, date = parts[1], parts[2] if len(parts) > 2 else ""
            path = ""
        elif line.startswith("+++ "):
            flush()
            added = []
            path = line[6:] if line.startswith("+++ b/") else ""
        elif line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:])
    flush()
    return out


def merge(current: list[tuple[str, str, str]], history: list[tuple[str, str, str]]) -> list[Finding]:
    found: dict[str, Finding] = {}
    for provider, secret, where in current:
        f = found.setdefault(secret, Finding(provider, secret, example=is_example(secret)))
        f.where.append(where)
    for provider, secret, where in history:
        if secret not in found:
            found[secret] = Finding(provider, secret, in_history_only=True, example=is_example(secret))
        found[secret].where.append(where)
    sev = lambda f: (f.example, PROVIDERS[f.provider].get("severity", "high") != "high", f.provider)
    return sorted(found.values(), key=sev)


# --------------------------------------------------------------------------- plan
def history_steps(findings: list[Finding], replacements: str | None) -> list[str]:
    rep = replacements or "replacements.txt"
    steps = [
        "Only do this after step 1. Old clones, forks and caches keep their copy, so revoking is what actually protects you.",
        "Install git-filter-repo (https://github.com/newren/git-filter-repo), for example: pip install git-filter-repo",
    ]
    if replacements:
        steps.append(f"Use the file this tool wrote, {rep}, which lists each secret to replace. Delete it when you're done.")
    else:
        steps.append(f"Make a file {rep} with one line per secret: the secret, then ==>REMOVED. Or rerun with --replacements {rep} to write it.")
    steps += [
        f"In a fresh clone run: git filter-repo --replace-text {rep}",
        "Push the rewritten history: git push --force --all && git push --force --tags",
        "Ask everyone who cloned the repo to clone it again. On GitHub, cached views of old commits can stay visible; GitHub's guide 'Removing sensitive data from a repository' explains how to ask support to purge them.",
    ]
    return steps


def build_plan(findings: list[Finding], replacements: str | None = None) -> dict:
    items = []
    for f in findings:
        p = PROVIDERS[f.provider]
        items.append({
            "provider": f.provider, "what": p["name"], "secret": f.masked,
            "severity": "low" if f.example else p.get("severity", "high"),
            "looks_like_example": f.example, "only_in_git_history": f.in_history_only,
            "where": f.where, "revoke": p["revoke"], "check_misuse": p["misuse"],
            "note": p.get("note", ""),
        })
    return {"version": __version__, "count": len(items), "findings": items,
            "replace": ["Make a new key and keep it out of code: put it in an environment variable, a .env file listed in .gitignore, or your platform's secret store (GitHub Actions secrets, Vercel or Netlify environment variables, AWS Secrets Manager).",
                        "Add a check before each commit so it can't happen again, for example a pre-commit hook that runs: git diff --cached | leaked-key-fixer - --brief"],
            "git_history": history_steps(findings, replacements) if findings else []}


def first_link(steps: list[str]) -> str:
    for step in steps:
        m = re.search(r"https://\S+", step)
        if m:
            return m.group(0).rstrip(".,)")
    return steps[0] if steps else ""


def render(plan: dict, brief: bool = False) -> str:
    if not plan["findings"]:
        return "No keys found. Nothing to fix."
    real = [x for x in plan["findings"] if not x["looks_like_example"]]
    head = f"Found {plan['count']} secret(s)"
    if len(real) != plan["count"]:
        head += f", {plan['count'] - len(real)} of them look like documentation examples"
    lines = [head + ".", ""]
    for n, x in enumerate(plan["findings"], 1):
        tag = "EXAMPLE" if x["looks_like_example"] else x["severity"].upper()
        place = x["where"][0] + (f" (+{len(x['where']) - 1} more)" if len(x["where"]) > 1 else "")
        lines.append(f"{n}. [{tag}] {x['what']}  {x['secret']}")
        lines.append(f"   where:  {place}" + ("  <- only in git history" if x["only_in_git_history"] else ""))
        if not x["looks_like_example"]:
            lines.append(f"   revoke: {first_link(x['revoke'])}")
    if brief:
        if real:
            lines += ["", "Revoke every key above first. Run again without --brief for the full step-by-step plan."]
        return "\n".join(lines)
    lines += ["", "Do these in order. Revoking comes first: once a key is public, deleting the file doesn't make it safe."]
    for n, x in enumerate(plan["findings"], 1):
        lines += ["", f"--- Key {n}: {x['what']}  {x['secret']}"]
        for w in x["where"][:6]:
            lines.append(f"    found in {w}")
        if len(x["where"]) > 6:
            lines.append(f"    ...and {len(x['where']) - 6} more places")
        if x["only_in_git_history"]:
            lines.append("    It's gone from your files but still in git history, so anyone who can see the repo can still find it.")
        if x["looks_like_example"]:
            lines.append("    This looks like a sample key from documentation. If it isn't real, ignore it.")
            continue
        lines.append("  Step 1. Revoke it now")
        lines += [f"     - {s}" for s in x["revoke"]]
        lines.append("  Step 2. Check if someone used it")
        lines += [f"     - {s}" for s in x["check_misuse"]]
        if x["note"]:
            lines.append(f"     Note: {x['note']}")
    if real:
        lines += ["", "--- Step 3 (all keys). Put the new keys in the right place"]
        lines += [f"     - {s}" for s in plan["replace"]]
        lines += ["", "--- Step 4 (all keys). Remove the old keys from git history"]
        lines += [f"     - {s}" for s in plan["git_history"]]
    return "\n".join(lines)


def write_replacements(path: str, findings: list[Finding]) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        for f in findings:
            if f.example or "\n" in f.secret:
                continue
            fh.write(f"{f.secret}==>REMOVED\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="leaked-key-fixer",
                                 description="Find leaked keys and get an exact, provider-specific plan to fix each one.")
    ap.add_argument("paths", nargs="*", help="files or folders to scan; use - to paste a key or text on stdin")
    ap.add_argument("--git", action="store_true", help="also scan every commit in the git history of each folder")
    ap.add_argument("--replacements", metavar="FILE", help="write a git-filter-repo replacements file (mode 600)")
    ap.add_argument("--include-examples", action="store_true", help="show keys that look like documentation samples")
    ap.add_argument("--brief", action="store_true", help="one short block per key: what, where, where to revoke")
    ap.add_argument("--json", action="store_true", help="print JSON (keys are always masked)")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    a = ap.parse_args(argv)
    if not a.paths:
        ap.print_usage(sys.stderr)
        print("give a file or folder, or - to read from stdin", file=sys.stderr)
        return 2
    current, history = [], []
    for p in a.paths:
        if p == "-":
            current += [(pr, s, f"stdin:{ln}") for pr, s, ln in find_in_text(sys.stdin.read())]
            continue
        if not os.path.exists(p):
            print(f"error: {p} doesn't exist", file=sys.stderr)
            return 2
        current += scan_path(p)
        if a.git and os.path.isdir(p):
            try:
                history += scan_git_history(git_log(p))
            except RuntimeError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
    findings = merge(current, history)
    if not a.include_examples:
        findings = [f for f in findings if not f.example]
    if a.replacements and findings:
        write_replacements(a.replacements, findings)
    plan = build_plan(findings, a.replacements)
    print(json.dumps(plan, indent=2) if a.json else render(plan, a.brief))
    return 1 if any(not f.example for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
