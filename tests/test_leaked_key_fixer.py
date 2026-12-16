import io
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "examples"))

import leaked_key_fixer as lkf  # noqa: E402
import make_demo  # noqa: E402

# Fake keys are built at run time so this file doesn't trip secret scanners.
K = make_demo.fake_keys(seed=3)
HAS_GIT = shutil.which("git") is not None


def providers(text):
    return [p for p, _, _ in lkf.find_in_text(text)]


class DetectTests(unittest.TestCase):
    def test_aws_pair(self):
        text = f'id = "{K["aws_id"]}"\naws_secret_access_key = "{K["aws_secret"]}"\n'
        self.assertEqual(providers(text), ["aws", "aws-secret"])

    def test_each_provider(self):
        cases = {
            "github": K["github"],
            "openai": K["openai"],
            "stripe": K["stripe"],
            "slack-webhook": K["slack_hook"],
            "stripe-test": "sk_" + "test_" + "a1B2c3D4e5F6g7H8i9J0k1L2",
            "google-api": "AI" + "za" + "Sy" + "A" * 33,
            "npm": "npm_" + "b" * 36,
            "huggingface": "hf_" + "c" * 34,
            "sendgrid": "SG." + "d" * 22 + "." + "e" * 43,
            "gitlab": "glpat-" + "f" * 20,
            "anthropic": "sk-ant-" + "api03-" + "g" * 90,
            "telegram-bot": "123456789:AA" + "h" * 33,
            "jwt": "eyJ" + "hbGciOiJIUzI1" + ".eyJ" + "zdWIiOiIxMjM0" + "." + "SflKxwRJSMeKKF2QT4fwpM",
        }
        for want, key in cases.items():
            with self.subTest(want):
                self.assertEqual(providers(f"value = {key}\n"), [want])

    def test_private_key_block(self):
        text = "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"
        found = lkf.find_in_text(text)
        self.assertEqual(found[0][0], "private-key")
        self.assertIn("END OPENSSH", found[0][1])

    def test_db_url_takes_password(self):
        found = lkf.find_in_text("DATABASE_URL=postgres://app:" + K["db_pass"] + "@db:5432/x\n")
        self.assertEqual(found, [("db-url", K["db_pass"], 1)])

    def test_generic_needs_entropy_and_no_placeholder(self):
        self.assertEqual(providers('password = "' + "Zq8!rT3" + '#vLp9xW"'), ["generic"])
        self.assertEqual(providers('password = "changeme-changeme"'), [])
        self.assertEqual(providers('api_key = "aaaaaaaaaaaaaaaa"'), [])

    def test_line_numbers(self):
        found = lkf.find_in_text("a\nb\ntoken=" + K["github"] + "\n")
        self.assertEqual(found[0][2], 3)

    def test_example_key_marked(self):
        self.assertTrue(lkf.is_example("AKIAIOSFODNN7" + "EXAMPLE"))
        self.assertFalse(lkf.is_example(K["aws_id"]))


class MaskTests(unittest.TestCase):
    def test_never_shows_whole_key(self):
        for key in K.values():
            m = lkf.mask(key)
            self.assertNotIn(key, m)
            self.assertLess(len(m.split(" (")[0]), len(key))

    def test_short_secret_shows_little(self):
        self.assertEqual(lkf.mask("hunter2hunter2"), "hu...r2 (14 chars)")


class GitHistoryTests(unittest.TestCase):
    def test_parse_log_text(self):
        log = ("commit abcdef1234567890 2026-11-02\n\ndiff --git a/x.py b/x.py\n--- /dev/null\n+++ b/x.py\n"
               f"+KEY = \"{K['github']}\"\n-old = 1\n")
        found = lkf.scan_git_history(log)
        self.assertEqual(found[0][0], "github")
        self.assertEqual(found[0][2], "commit abcdef1234 (2026-11-02) x.py")

    def test_removed_lines_ignored(self):
        log = f"commit abc 2026-01-01\n+++ b/x.py\n-KEY = \"{K['github']}\"\n"
        self.assertEqual(lkf.scan_git_history(log), [])

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_demo_repo_finds_history_only_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = os.path.join(tmp, "demo")
            keys = make_demo.build(repo)
            findings = lkf.merge(lkf.scan_path(repo), lkf.scan_git_history(lkf.git_log(repo)))
            by = {f.secret: f for f in findings}
            self.assertTrue(by[keys["aws_id"]].in_history_only)
            self.assertFalse(by[keys["openai"]].in_history_only)
            self.assertEqual(len(findings), 7)


class CliTests(unittest.TestCase):
    def run_cli(self, *args, stdin=None):
        buf = io.StringIO()
        old = sys.stdin
        if stdin is not None:
            sys.stdin = io.StringIO(stdin)
        try:
            with redirect_stdout(buf):
                code = lkf.main(list(args))
        finally:
            sys.stdin = old
        return code, buf.getvalue()

    def test_stdin_plan(self):
        code, out = self.run_cli("-", stdin=K["stripe"] + "\n")
        self.assertEqual(code, 1)
        self.assertIn("Stripe secret key", out)
        self.assertIn("Roll key", out)
        self.assertNotIn(K["stripe"], out)

    def test_clean_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "a.txt"), "w") as fh:
                fh.write("nothing here\n")
            code, out = self.run_cli(tmp)
        self.assertEqual(code, 0)
        self.assertIn("No keys found", out)

    def test_examples_hidden_by_default(self):
        text = "key = AKIAIOSFODNN7" + "EXAMPLE\n"
        code, out = self.run_cli("-", stdin=text)
        self.assertEqual(code, 0)
        code, out = self.run_cli("-", "--include-examples", stdin=text)
        self.assertIn("EXAMPLE]", out)
        self.assertEqual(code, 0)

    def test_json_is_masked(self):
        code, out = self.run_cli("-", "--json", stdin=K["openai"])
        data = json.loads(out)
        self.assertEqual(data["findings"][0]["provider"], "openai")
        self.assertNotIn(K["openai"], out)

    def test_brief(self):
        code, out = self.run_cli("-", "--brief", stdin=K["github"])
        self.assertIn("revoke: https://github.com/settings/tokens", out)
        self.assertNotIn("Step 2", out)

    def test_replacements_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep = os.path.join(tmp, "rep.txt")
            self.run_cli("-", "--replacements", rep, stdin=K["github"] + "\n" + K["stripe"])
            with open(rep) as fh:
                content = fh.read()
            self.assertIn(K["github"] + "==>REMOVED", content)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(rep).st_mode), 0o600)

    def test_missing_path(self):
        code, _ = self.run_cli("nope-does-not-exist")
        self.assertEqual(code, 2)

    def test_no_args(self):
        import contextlib
        with contextlib.redirect_stderr(io.StringIO()):
            code, _ = self.run_cli()
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
