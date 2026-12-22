"""End-to-end tests for the core scanning engine orchestration pipeline."""

from pathlib import Path

import pytest

from sec_review.engine import ScanConfig, scan, scan_target
from sec_review.ingestion import CollectionConfig
from sec_review.parsing.models import ParsedFile
from sec_review.rules import REDACTION_MARKER, RuleMetadata, discover_builtin_rules
from sec_review.schemas import Confidence, Finding, Severity


def test_scan_vulnerable_and_clean_repositories(tmp_path: Path) -> None:
    vuln_repo = tmp_path / "vuln"
    vuln_repo.mkdir()
    secret = "sk-" + "prod-1234567890abcdef123456"
    (vuln_repo / "app.py").write_text(
        "import subprocess\n"
        "def run(cmd):\n"
        "    eval(cmd)\n"
        "    subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    (vuln_repo / "settings.env.example").write_text(f"API_KEY={secret}\n", encoding="utf-8")

    outcome = scan_target(vuln_repo)
    report = outcome.report
    assert report.files_scanned == 2
    assert report.files_skipped == 0
    assert report.total_findings == 3
    assert report.severity_counts["critical"] == 1
    assert report.severity_counts["high"] == 2
    assert secret not in report.model_dump_json()
    assert REDACTION_MARKER in report.model_dump_json()

    clean_repo = tmp_path / "clean"
    clean_repo.mkdir()
    (clean_repo / "ok.py").write_text("import ast\nast.literal_eval('[1, 2]')\n", encoding="utf-8")
    clean_outcome = scan_target(clean_repo)
    assert clean_outcome.report.files_scanned == 1
    assert clean_outcome.report.total_findings == 0


def test_rule_and_severity_filtering(tmp_path: Path) -> None:
    test_key = "sk-" + "test-abcdef1234567890abcdef"
    (tmp_path / "app.py").write_text(
        "import hashlib\n"
        f"API_KEY = '{test_key}'\n"
        "eval('1')\n"
        "hashlib.md5(b'x')\n",
        encoding="utf-8",
    )

    high_plus = scan(ScanConfig(target=tmp_path, min_severity=Severity.HIGH))
    assert {f.rule_id for f in high_plus.report.findings} == {"PY-SINK-001", "SEC-001"}

    disabled = scan(
        ScanConfig(
            target=tmp_path,
            disabled_rules=frozenset({"SEC-001", "PY-CRYPTO-001"}),
        )
    )
    assert [f.rule_id for f in disabled.report.findings] == ["PY-SINK-001"]

    enabled_only = scan(
        ScanConfig(
            target=tmp_path,
            enabled_rules=frozenset({"PY-CRYPTO-001"}),
        )
    )
    assert [f.rule_id for f in enabled_only.report.findings] == ["PY-CRYPTO-001"]


def test_max_findings_and_deterministic_ordering(tmp_path: Path) -> None:
    test_key = "sk-" + "test-abcdef1234567890abcdef"
    (tmp_path / "b.py").write_text("eval('1')\nexec('2')\n", encoding="utf-8")
    (tmp_path / "a.py").write_text(f"API_KEY = '{test_key}'\n", encoding="utf-8")

    r1 = scan(ScanConfig(target=tmp_path))
    r2 = scan(ScanConfig(target=tmp_path))
    assert [f.model_dump() for f in r1.report.findings] == [
        f.model_dump() for f in r2.report.findings
    ]
    # CRITICAL comes before HIGH
    assert r1.report.findings[0].severity == Severity.CRITICAL

    capped = scan(ScanConfig(target=tmp_path, max_findings=2))
    assert capped.truncated is True
    assert capped.report.total_findings == 2


def test_isolates_parser_and_rule_failures_without_leaking_paths(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text("if True print(1)\n", encoding="utf-8")
    (tmp_path / "good.py").write_text("eval('1')\n", encoding="utf-8")

    class CrashingRule:
        metadata = RuleMetadata(
            rule_id="TEST-CRASH-001",
            title="Crashing rule",
            description="Simulates a buggy rule.",
            severity=Severity.LOW,
            confidence=Confidence.LOW,
            cwe_id=None,
            supported_languages=frozenset({"*"}),
            remediation="None.",
        )

        def evaluate(self, parsed_file: ParsedFile) -> tuple[Finding, ...]:
            raise RuntimeError(f"leak {tmp_path} secret")

    registry = discover_builtin_rules()
    registry.register(CrashingRule())

    outcome = scan(ScanConfig(target=tmp_path), registry=registry)
    assert any(f.rule_id == "PY-SINK-001" for f in outcome.report.findings)
    assert any(d.stage == "parse" and d.relative_path == "broken.py" for d in outcome.diagnostics)
    rule_diags = [d for d in outcome.diagnostics if d.stage == "rule"]
    assert len(rule_diags) == 2
    for d in rule_diags:
        assert d.rule_id == "TEST-CRASH-001"
        assert str(tmp_path) not in d.message
        assert "secret" not in d.message


def test_cooperative_timeouts_and_cancellation(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("eval('1')\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("eval('2')\n", encoding="utf-8")

    ticks = iter([0.0, 0.0, 5.0, 5.0, 5.0])
    outcome = scan(
        ScanConfig(target=tmp_path, total_scan_timeout_seconds=1.0),
        clock=lambda: next(ticks, 5.0),
    )
    assert outcome.truncated is True
    assert any("timeout" in d.message.lower() for d in outcome.diagnostics)


def test_empty_repo_resource_boundaries_and_config_defaults(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    empty_res = scan_target(empty_dir)
    assert empty_res.report.files_scanned == 0
    assert empty_res.report.total_findings == 0

    bounded_dir = tmp_path / "bounded"
    bounded_dir.mkdir()
    for i in range(3):
        (bounded_dir / f"f{i}.py").write_text("eval('1')\n", encoding="utf-8")
    bounded = scan(
        ScanConfig(
            target=bounded_dir,
            collection=CollectionConfig(max_files=1),
        )
    )
    assert bounded.report.files_scanned == 1
    assert bounded.report.files_skipped == 2

    cfg = ScanConfig(target=empty_dir)
    assert cfg.enable_plugins is False
    assert cfg.enable_ai_review is False

    for bad_kwargs in (
        {"per_file_timeout_seconds": 0},
        {"total_scan_timeout_seconds": -1},
        {"max_findings": 0},
        {"max_diagnostics": 0},
    ):
        with pytest.raises(ValueError):
            ScanConfig(target=empty_dir, **bad_kwargs)
