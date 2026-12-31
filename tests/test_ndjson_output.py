"""NDJSON scan output streams masked findings, not a final report."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agentsweep import cli, pipeline
from agentsweep.sources import ClaudeCodeSource, CodexSource

# Synthetic fixtures only; use the same sample credentials as the SARIF tests.
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
GH_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"


@pytest.fixture(autouse=True)
def isolated_environment(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("AGENTSWEEP_NO_UPDATE", "1")
    monkeypatch.chdir(tmp_path)


def _seed(root: Path, *texts: str, name: str = "session.jsonl") -> Path:
    root.mkdir(parents=True, exist_ok=True)
    path = root / name
    path.write_text(
        "".join(json.dumps({"message": text}) + "\n" for text in texts),
        encoding="utf-8",
    )
    return path


def _lines(text: str) -> list[dict]:
    return [json.loads(line) for line in text.splitlines()]


def test_ndjson_matches_json_records(tmp_path, capsys):
    root = tmp_path / "history"
    _seed(root, AWS_KEY, GH_TOKEN)
    assert cli.main(["scan", "--root", str(root), "--json"]) == 1
    expected = json.loads(capsys.readouterr().out)
    assert cli.main(["scan", "--root", str(root), "--format", "ndjson"]) == 1
    out = capsys.readouterr().out
    assert len(out.splitlines()) == 2
    assert _lines(out) == expected
    assert AWS_KEY not in out and GH_TOKEN not in out
    assert out.endswith("\n")


def test_streams_before_file_finishes(tmp_path, capsys, monkeypatch):
    root = tmp_path / "history"
    _seed(root, AWS_KEY, GH_TOKEN)
    original = ClaudeCodeSource.iter_strings
    seen = []

    def iter_strings(self, path):
        for item in original(self, path):
            yield item
            # The iterator must observe output before providing the next string.
            seen.extend(_lines(capsys.readouterr().out))

    monkeypatch.setattr(ClaudeCodeSource, "iter_strings", iter_strings)
    assert cli.main(["scan", "--root", str(root), "--format", "ndjson"]) == 1
    assert [row["rule"] for row in seen] == ["aws-access-key", "github-pat"]
    assert capsys.readouterr().out == ""


def test_parallel_files_emit_complete_lines(tmp_path, capsys):
    root = tmp_path / "history"
    for n in range(8):
        _seed(root, AWS_KEY, GH_TOKEN, name=f"{n}.jsonl")
    assert cli.main(["scan", "--root", str(root), "--format", "ndjson"]) == 1
    rows = _lines(capsys.readouterr().out)
    assert len(rows) == 16
    assert len({(row["file"], row["line"], row["rule"]) for row in rows}) == 16


def test_all_sources(tmp_path, capsys, monkeypatch):
    claude = tmp_path / "claude"
    codex = tmp_path / "codex"
    _seed(claude / "projects", AWS_KEY)
    _seed(codex, GH_TOKEN)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(claude))
    monkeypatch.setenv("CODEX_HOME", str(codex))
    monkeypatch.setattr(
        pipeline, "SOURCES", {"claude-code": ClaudeCodeSource, "codex": CodexSource}
    )
    assert cli.main(["scan", "--all", "--format", "ndjson"]) == 1
    rows = _lines(capsys.readouterr().out)
    assert {(row["source"], row["rule"]) for row in rows} == {
        ("claude-code", "aws-access-key"),
        ("codex", "github-pat"),
    }


def test_rule_filter(tmp_path, capsys):
    root = tmp_path / "history"
    _seed(root, AWS_KEY, GH_TOKEN)
    assert (
        cli.main(
            [
                "scan",
                "--root",
                str(root),
                "--format",
                "ndjson",
                "--only-rule",
                "github-pat",
            ]
        )
        == 1
    )
    rows = _lines(capsys.readouterr().out)
    assert [row["rule"] for row in rows] == ["github-pat"]


@pytest.mark.parametrize("text", [None, "a clean message"])
def test_clean_and_empty_scan(tmp_path, capsys, text):
    root = tmp_path / "history"
    root.mkdir()
    if text:
        _seed(root, text)
    assert cli.main(["scan", "--root", str(root), "--format", "ndjson"]) == 0
    assert capsys.readouterr().out == ""


def test_missing_root(tmp_path, capsys):
    assert (
        cli.main(["scan", "--root", str(tmp_path / "missing"), "--format", "ndjson"])
        == 2
    )
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Path not found" in captured.err


def test_output_file(tmp_path, capsys):
    root = tmp_path / "history"
    _seed(root, AWS_KEY, GH_TOKEN)
    dest = tmp_path / "findings.ndjson"
    assert (
        cli.main(["scan", "--root", str(root), "--format", "ndjson", "-o", str(dest)])
        == 1
    )
    assert capsys.readouterr().out == ""
    assert len(_lines(dest.read_text(encoding="utf-8"))) == 2


def test_output_error(tmp_path, capsys):
    root = tmp_path / "history"
    _seed(root, AWS_KEY)
    assert (
        cli.main(
            [
                "scan",
                "--root",
                str(root),
                "--format",
                "ndjson",
                "-o",
                str(tmp_path / "missing" / "report"),
            ]
        )
        == 2
    )
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("flags", [["--json"], ["--report"], ["--stats"]])
def test_incompatible_flags(flags):
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", "--format", "ndjson", *flags])
    assert exc.value.code == 2


def test_fix_rejected():
    with pytest.raises(SystemExit) as exc:
        cli.main(["fix", "--format", "ndjson"])
    assert exc.value.code == 2


def test_no_prompt_on_tty(tmp_path, monkeypatch, capsys):
    root = tmp_path / "history"
    _seed(root, AWS_KEY)
    monkeypatch.setattr(cli, "_interactive", lambda: True)
    from agentsweep import menu

    def unexpected_offer(*args, **kwargs):
        pytest.fail("machine output must not prompt to redact")

    monkeypatch.setattr(menu, "offer_redaction", unexpected_offer)
    assert cli.main(["scan", "--root", str(root), "--format", "ndjson"]) == 1
    assert len(_lines(capsys.readouterr().out)) == 1


def test_ignore_and_no_ignore(tmp_path, capsys):
    root = tmp_path / "history"
    _seed(root, AWS_KEY, GH_TOKEN)
    (root / ".agentsweepignore").write_text("rule:aws-access-key\n", encoding="utf-8")
    scan = ["scan", "--root", str(root), "--format", "ndjson"]
    assert cli.main(scan) == 1
    result = capsys.readouterr()
    assert [row["rule"] for row in _lines(result.out)] == ["github-pat"]
    assert "1 suppressed" in result.err
    assert cli.main([*scan, "--no-ignore"]) == 1
    assert len(_lines(capsys.readouterr().out)) == 2


def test_config_and_json_override(tmp_path, capsys):
    root = tmp_path / "history"
    _seed(root, AWS_KEY, GH_TOKEN)
    (tmp_path / "agentsweep.toml").write_text('format = "ndjson"\n', encoding="utf-8")
    scan = ["scan", "--root", str(root)]
    assert cli.main(scan) == 1
    records = _lines(capsys.readouterr().out)
    assert len(records) == 2
    assert cli.main([*scan, "--json"]) == 1
    assert json.loads(capsys.readouterr().out) == records


def test_empty_output_file(tmp_path, capsys):
    root = tmp_path / "history"
    root.mkdir()
    dest = tmp_path / "findings.ndjson"
    dest.write_text("previous report\n", encoding="utf-8")
    assert (
        cli.main(["scan", "--root", str(root), "--format", "ndjson", "-o", str(dest)])
        == 0
    )
    assert dest.read_bytes() == b""
    assert capsys.readouterr().out == ""


def test_output_failure_does_not_leave_temporary_file(tmp_path, capsys):
    root = tmp_path / "history"
    _seed(root, AWS_KEY)
    dest = tmp_path / "report"
    dest.mkdir()
    assert (
        cli.main(["scan", "--root", str(root), "--format", "ndjson", "-o", str(dest)])
        == 2
    )
    assert dest.is_dir()
    assert list(tmp_path.glob(".agentsweep-*.ndjson.tmp")) == []
    assert capsys.readouterr().out == ""


def test_closed_stdout_pipe_preserves_exit_code(tmp_path):
    root = tmp_path / "history"
    _seed(root, AWS_KEY)
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    try:
        # An already closed reader reliably produces EPIPE on the first flush.
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "agentsweep",
                "scan",
                "--root",
                str(root),
                "--format",
                "ndjson",
            ],
            stdout=write_fd,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
            check=False,
        )
    finally:
        os.close(write_fd)
    assert result.returncode == 2
    assert "Could not stream NDJSON" in result.stderr
    assert "Exception ignored" not in result.stderr
