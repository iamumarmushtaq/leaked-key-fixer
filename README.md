# leaked-key-fixer

[![CI](https://github.com/iamumarmushtaq/leaked-key-fixer/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/leaked-key-fixer/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/leaked-key-fixer/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/leaked-key-fixer) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**You leaked an API key. This tells you exactly what to do, in the right order.**

Most secret scanners stop at "found a key". Then you're left searching how to revoke an AWS key, whether deleting the file is enough (it isn't), and how to get it out of git history. GitGuardian counted 23.8 million secrets leaked on public GitHub in 2024, and most leaked keys were still working years later.

Point this tool at a file, a folder or a whole git repo. For each key it finds, it tells you:

1. what kind of key it is, and where it is (including old commits)
2. where to revoke it, with the link for that provider
3. how to check if someone already used it
4. how to store the new key and scrub the old one from git history

It never sends your key anywhere and never prints it in full.

## Run

No install, no third-party packages. Python 3.10 or newer, and git for the history scan.

Try it on a demo repo with fake leaked keys:

```bash
python3 examples/make_demo.py
python3 leaked_key_fixer.py demo-leaky-app --git --brief
```

On your own project:

```bash
python3 leaked_key_fixer.py .                        # scan files in this folder
python3 leaked_key_fixer.py . --git                  # also scan every old commit
python3 leaked_key_fixer.py . --git --replacements replacements.txt   # also write the file git-filter-repo needs
python3 leaked_key_fixer.py -                        # paste one key, then press Ctrl+D
python3 leaked_key_fixer.py . --json                 # for scripts and CI (keys stay masked)
```

Pasting with `-` keeps the key out of your shell history. Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/leaked-key-fixer` and run `leaked-key-fixer`.

## Sample output

```console
$ python3 leaked_key_fixer.py demo-leaky-app --git --brief
Found 7 secret(s).

1. [HIGH] AWS access key  AKIAUJ...2EPF (20 chars)
   where:  commit f9eb5ff834 (2026-11-02) app/config.py  <- only in git history
   revoke: https://console.aws.amazon.com/iam/
2. [HIGH] AWS secret access key  2HPc...r5kJ (40 chars)
   where:  commit f9eb5ff834 (2026-11-02) app/config.py  <- only in git history
   revoke: https://console.aws.amazon.com/iam/
3. [HIGH] Database connection string with a password  Pr...ii (15 chars)
   where:  .env:3 (+1 more)
   revoke: Change that database user's password now (ALTER USER ... PASSWORD ... in Postgres or MySQL, or your host's dashboard).
4. [HIGH] GitHub token  ghp_83...BE3N (40 chars)
   where:  .github/workflows/release.yml:2 (+1 more)
   revoke: https://github.com/settings/tokens
5. [HIGH] OpenAI API key  sk-pro...KWTd (64 chars)
   where:  .env:1 (+1 more)
   revoke: https://platform.openai.com/api-keys
6. [HIGH] Stripe secret key  sk_liv...d53x (40 chars)
   where:  .env:2 (+1 more)
   revoke: https://dashboard.stripe.com/apikeys
7. [MEDIUM] Slack incoming webhook URL  http...3Fs2 (79 chars)
   where:  scripts/notify.sh:2 (+1 more)
   revoke: https://api.slack.com/apps

Revoke every key above first. Run again without --brief for the full step-by-step plan.
```

Without `--brief`, each key gets its full plan:

```console
--- Key 6: Stripe secret key  sk_liv...d53x (40 chars)
    found in .env:2
    found in commit 8b8962f7ce (2026-11-20) .env
  Step 1. Revoke it now
     - Open https://dashboard.stripe.com/apikeys
     - Click the ... next to the key and choose Roll key. Set the old key to expire now, not later.
  Step 2. Check if someone used it
     - In the Dashboard, check Developers, then Logs, for API calls from IPs you don't know, and look for new refunds or payouts.
```

and the plan ends with two steps for all keys: where to keep the new keys, and the exact `git filter-repo` commands to clean history.

## Keys it knows

AWS access keys and secret keys, GitHub tokens (classic, fine-grained, OAuth, App), GitLab tokens, OpenAI, Anthropic (Claude), Stripe live and test keys, Google API keys, Google Cloud service account JSON, Slack tokens and webhooks, Discord bot tokens and webhooks, Telegram bot tokens, SendGrid, Twilio, npm and PyPI tokens, Hugging Face, private keys (SSH, TLS, PGP), database URLs with passwords, JWTs, and `password = "..."` style secrets.

Keys that look like documentation samples (`...EXAMPLE`) are hidden unless you add `--include-examples`.

## Why the order matters

Revoke first, clean up second. Once a key has been public, even for a minute, bots may have copied it. Deleting the file or rewriting history doesn't take it back from them. Only revoking the key does.

## Exit codes

- `0`: no real keys found
- `1`: at least one key found
- `2`: a path doesn't exist, or git history couldn't be read

## Good to know

- The revoke links were written in December 2026. Providers move pages sometimes. If one is out of date, please open an issue.
- The demo keys are made up at run time, so this repo doesn't trip GitHub's secret scanning.
- Use it as a pre-commit check: `git diff --cached | python3 leaked_key_fixer.py - --brief` stops the commit when it exits 1.

## Tests

```bash
python3 -m unittest discover -s tests
```

## License

MIT. See [LICENSE](LICENSE).
