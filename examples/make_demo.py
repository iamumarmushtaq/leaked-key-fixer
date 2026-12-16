#!/usr/bin/env python3
"""Build a small demo git repo with fake leaked keys, so you can try leaked-key-fixer.

The fake keys are put together at run time, so this file itself doesn't look
like it holds secrets (and GitHub's secret scanning won't flag this repo).
None of the keys are real.

    python3 examples/make_demo.py            # makes ./demo-leaky-app
"""
from __future__ import annotations

import os
import random
import shutil
import subprocess
import sys

ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def fake_keys(seed: int = 7) -> dict[str, str]:
    rnd = random.Random(seed)
    pick = lambda chars, n: "".join(rnd.choice(chars) for _ in range(n))
    upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    return {
        "aws_id": "AK" + "IA" + pick(upper, 16),
        "aws_secret": pick(ALNUM + "/+", 40),
        "openai": "sk-" + "proj-" + pick(ALNUM + "_-", 56),
        "stripe": "sk_" + "live_" + pick(ALNUM, 32),
        "github": "gh" + "p_" + pick(ALNUM, 36),
        "slack_hook": "https://hooks.slack" + ".com/services/T" + pick(upper, 9) + "/B" + pick(upper, 9) + "/" + pick(ALNUM, 24),
        "db_pass": "Pr0d-" + pick(ALNUM, 10),
    }


def git(repo: str, *args: str, date: str | None = None) -> None:
    env = dict(os.environ, GIT_AUTHOR_NAME="Demo Dev", GIT_AUTHOR_EMAIL="dev@example.com",
               GIT_COMMITTER_NAME="Demo Dev", GIT_COMMITTER_EMAIL="dev@example.com")
    if date:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = date
    subprocess.run(["git", "-C", repo, *args], check=True, env=env, capture_output=True)


def write(repo: str, path: str, text: str) -> None:
    full = os.path.join(repo, path)
    os.makedirs(os.path.dirname(full) or repo, exist_ok=True)
    with open(full, "w", encoding="utf-8") as fh:
        fh.write(text)


def build(dest: str, seed: int = 7) -> dict[str, str]:
    k = fake_keys(seed)
    if os.path.exists(dest):
        shutil.rmtree(dest)
    os.makedirs(dest)
    git(dest, "init", "-q", "-b", "main")
    write(dest, "app/config.py", f'AWS_ACCESS_KEY_ID = "{k["aws_id"]}"\nAWS_SECRET_ACCESS_KEY = "{k["aws_secret"]}"\nREGION = "us-east-1"\n')
    write(dest, "README.md", "# demo app\n")
    git(dest, "add", "-A")
    git(dest, "commit", "-q", "-m", "first version", date="2026-11-02T10:00:00+00:00")
    # The developer "fixes" it by moving the AWS key out of the file. It stays in history.
    write(dest, "app/config.py", 'import os\nAWS_ACCESS_KEY_ID = os.environ["AWS_ACCESS_KEY_ID"]\nREGION = "us-east-1"\n')
    write(dest, ".env", f'OPENAI_API_KEY={k["openai"]}\nSTRIPE_SECRET_KEY={k["stripe"]}\n'
                        f'DATABASE_URL=postgres://app:{k["db_pass"]}@db.internal:5432/app\n')
    write(dest, "scripts/notify.sh", f'#!/bin/sh\ncurl -X POST -d "{{\\"text\\": \\"deploy done\\"}}" {k["slack_hook"]}\n')
    git(dest, "add", "-A")
    git(dest, "commit", "-q", "-m", "move aws key to env, add notify script", date="2026-11-20T15:30:00+00:00")
    write(dest, ".github/workflows/release.yml", f"env:\n  GH_TOKEN: {k['github']}\n")
    git(dest, "add", "-A")
    git(dest, "commit", "-q", "-m", "release workflow", date="2026-12-01T09:12:00+00:00")
    return k


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "demo-leaky-app"
    build(out)
    print(f"Made {out}/ with 3 commits and fake leaked keys. Now run:")
    print(f"  python3 leaked_key_fixer.py {out} --git")
