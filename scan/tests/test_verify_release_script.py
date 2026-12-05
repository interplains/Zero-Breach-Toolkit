"""The release-verify workflow's check script, run for real against made-up
release files: a genuine release passes, and an altered download, an altered
or duplicated checksum line, a signature from another key or a missing
signature each fail. The download step is replaced by a stand-in that copies
the made-up files; the rest of the script runs exactly as written."""
import os
import shutil
import subprocess
import tempfile
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "verify-release.yml"
STEP = "- name: Check the published file, checksum and signatures"


def _bash():
    """A POSIX shell with gpg, sha256sum and awk, or None. On Windows the
    shell that comes with Git is preferred over any other bash on PATH."""
    candidates = []
    git = shutil.which("git")
    if os.name == "nt" and git:
        # git.exe sits in cmd\, bin\ or mingw64\bin\ of the Git folder.
        for top in list(Path(git).resolve().parents)[:3]:
            candidates += [top / "bin" / "bash.exe", top / "usr" / "bin" / "bash.exe"]
    if os.name != "nt" and shutil.which("bash"):
        candidates.append(Path(shutil.which("bash")))
    for bash in candidates:
        if not bash.is_file():
            continue
        try:
            probe = subprocess.run([str(bash), "-c", "command -v gpg && command -v sha256sum && command -v awk"],
                                   capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if probe.returncode == 0:
            return str(bash)
    return None


BASH = _bash()
pytestmark = pytest.mark.skipif(BASH is None, reason="needs bash with gpg, sha256sum and awk")


def _check_script():
    lines = WORKFLOW.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == STEP)
    run = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |")
    indent = len(lines[run]) - len(lines[run].lstrip())
    body = []
    for line in lines[run + 1:]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        body.append(line)
    return textwrap.dedent("\n".join(body)) + "\n"


def _posix(path):
    """A path as the shell's own tools read it (C:\\x becomes /c/x for Git's
    shell on Windows; a drive colon would also split PATH)."""
    text = str(path).replace("\\", "/")
    if os.name == "nt" and len(text) > 1 and text[1] == ":":
        text = "/" + text[0].lower() + text[2:]
    return text


def _sh(script, env=None, cwd=None):
    full = dict(os.environ)
    full.update(env or {})
    return subprocess.run([BASH, "-c", script], capture_output=True, text=True,
                          env=full, cwd=cwd, timeout=120)


class _Keys:
    """Two throwaway signing keys in their own keyring: the 'release' key and
    an 'other' key that must not be accepted."""

    def __init__(self, home):
        self.home = _posix(home)
        self.fpr = {}
        for name in ("release", "other"):
            made = self.gpg("--quick-gen-key '{} <{}@example.invalid>' ed25519 sign never".format(name, name))
            assert made.returncode == 0, made.stderr
            listed = self.gpg("--with-colons --fingerprint '{}@example.invalid'".format(name))
            self.fpr[name] = next(line.split(":")[9] for line in listed.stdout.splitlines()
                                  if line.startswith("fpr:"))

    def gpg(self, args):
        return _sh("gpg --batch --quiet --pinentry-mode loopback --passphrase '' " + args,
                   env={"GNUPGHOME": self.home})

    def export(self, who, target):
        done = self.gpg("--armor --output '{}' --export {}".format(_posix(target), self.fpr[who]))
        assert done.returncode == 0, done.stderr

    def sign(self, who, target):
        out = Path(str(target) + ".asc")
        if out.exists():
            out.unlink()
        done = self.gpg("--armor --local-user {} --output '{}' --detach-sign '{}'".format(
            self.fpr[who], _posix(out), _posix(target)))
        assert done.returncode == 0, done.stderr

    def close(self):
        _sh("gpgconf --kill all", env={"GNUPGHOME": self.home})


@pytest.fixture(scope="module")
def keys():
    home = tempfile.mkdtemp(prefix="zbt-verify-keys-")
    k = _Keys(home)
    yield k
    k.close()
    shutil.rmtree(home, ignore_errors=True)


SCANNER = b"# the single-file scanner, as the tagged source builds it\n"


def _release(tmp_path, keys, *, download=SCANNER, manifest=None, signer="release",
             unsigned=()):
    """Write the work folder (rebuilt.py) and the files the release would carry."""
    import hashlib
    work = tmp_path / "work"
    published = tmp_path / "release-files"
    work.mkdir()
    published.mkdir()
    (work / "rebuilt.py").write_bytes(SCANNER)
    (published / "zero-breach-toolkit.py").write_bytes(download)
    if manifest is None:
        manifest = hashlib.sha256(SCANNER).hexdigest() + "  zero-breach-toolkit.py\n"
    (published / "SHA256SUMS.txt").write_text(manifest)
    keys.export(signer, published / "archivegenocide-signing-key.asc")
    for name in ("SHA256SUMS.txt", "zero-breach-toolkit.py"):
        if name not in unsigned:
            keys.sign(signer, published / name)
    stand_in = tmp_path / "bin"
    stand_in.mkdir()
    gh = stand_in / "gh"
    gh.write_bytes(b'#!/bin/sh\n'
                   b'dir=""\n'
                   b'while [ $# -gt 0 ]; do\n'
                   b'  case "$1" in --dir) dir="$2"; shift ;; esac\n'
                   b'  shift\n'
                   b'done\n'
                   b'mkdir -p "$dir" && cp "$FIXTURE_FILES"/* "$dir"/\n')
    gh.chmod(0o755)
    return work, published, stand_in


def _verify(keys, work, published, stand_in):
    script = 'export PATH="$STAND_IN:$PATH"\n' + _check_script()
    return _sh(script, cwd=str(work), env={
        "STAND_IN": _posix(stand_in), "FIXTURE_FILES": _posix(published),
        "RELEASE_KEY": keys.fpr["release"], "TAG": "v0.0.0-fixture",
        "GITHUB_REPOSITORY": "example/fixture"})


def test_the_script_is_found_and_never_runs_the_download():
    script = _check_script()
    assert "gh release download" in script and "VALIDSIG $RELEASE_KEY" in script
    assert "python published/" not in script and "./published/" not in script


def test_only_a_tag_is_checked_out():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "ref: refs/tags/${{ github.event.release.tag_name || inputs.tag }}" in text


def test_a_genuine_release_passes(tmp_path, keys):
    done = _verify(keys, *_release(tmp_path, keys))
    assert done.returncode == 0, done.stdout + done.stderr
    assert "exactly what the tagged source builds" in done.stdout


def test_an_altered_download_fails_even_when_signed(tmp_path, keys):
    done = _verify(keys, *_release(tmp_path, keys, download=b"# something else\n"))
    assert done.returncode != 0


def test_an_altered_download_with_the_old_signature_fails(tmp_path, keys):
    work, published, stand_in = _release(tmp_path, keys)
    (published / "zero-breach-toolkit.py").write_bytes(b"# swapped after signing\n")
    assert _verify(keys, work, published, stand_in).returncode != 0


def test_an_altered_checksum_line_fails(tmp_path, keys):
    done = _verify(keys, *_release(tmp_path, keys, manifest="0" * 64 + "  zero-breach-toolkit.py\n"))
    assert done.returncode != 0


def test_a_duplicated_checksum_line_fails(tmp_path, keys):
    import hashlib
    line = hashlib.sha256(SCANNER).hexdigest() + "  zero-breach-toolkit.py\n"
    done = _verify(keys, *_release(tmp_path, keys, manifest=line + line))
    assert done.returncode != 0


def test_signatures_from_another_key_fail(tmp_path, keys):
    done = _verify(keys, *_release(tmp_path, keys, signer="other"))
    assert done.returncode != 0


@pytest.mark.parametrize("name", ("SHA256SUMS.txt", "zero-breach-toolkit.py"))
def test_a_missing_signature_fails(tmp_path, keys, name):
    done = _verify(keys, *_release(tmp_path, keys, unsigned=(name,)))
    assert done.returncode != 0
