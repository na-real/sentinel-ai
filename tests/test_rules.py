"""Tests for deterministic secret and Python AST security detection rules."""

import time

import pytest

from sec_review.ingestion.collector import CollectedFile
from sec_review.parsing import ParseStatus, parse_file
from sec_review.rules import (
    REDACTION_MARKER,
    DangerousSubprocessRule,
    DuplicateRuleError,
    DynamicCodeExecutionRule,
    HardcodedApiKeyRule,
    HardcodedPasswordRule,
    HardcodedTokenRule,
    InvalidRuleError,
    PrivateKeyRule,
    RuleMetadata,
    RuleRegistry,
    SqlInjectionRule,
    UnsafePickleRule,
    UnsafeYamlLoadRule,
    WeakCryptographyRule,
    discover_builtin_rules,
    redact_secret,
)
from sec_review.schemas import Confidence, Severity


def _parsed(path: str, content: str):
    return parse_file(
        CollectedFile(
            relative_path=path,
            content=content,
            size_bytes=len(content.encode("utf-8")),
        )
    )


def test_rule_registry_registration_duplicates_and_deterministic_order() -> None:
    registry = discover_builtin_rules()
    rules = registry.list_rules()
    ids = [r.metadata.rule_id for r in rules]
    assert ids == sorted(ids)
    assert set(ids) == {
        "PY-CRYPTO-001",
        "PY-SINK-001",
        "PY-SINK-002",
        "PY-SINK-003",
        "PY-SINK-004",
        "PY-SINK-005",
        "SEC-001",
        "SEC-002",
        "SEC-003",
        "SEC-004",
    }

    with pytest.raises(DuplicateRuleError):
        registry.register(DynamicCodeExecutionRule())

    class BadRule:
        metadata = "not-metadata"

        def evaluate(self, parsed_file):
            return ()

    with pytest.raises(InvalidRuleError):
        registry.register(BadRule())  # type: ignore[arg-type]

    critical_only = registry.list_rules(min_severity=Severity.CRITICAL)
    assert all(r.metadata.severity == Severity.CRITICAL for r in critical_only)
    assert [r.metadata.rule_id for r in critical_only] == ["SEC-001", "SEC-003", "SEC-004"]


def test_secret_redaction_never_leaks_cleartext() -> None:
    raw_key = "sk-" + "live-9876543210abcdef9876543210"
    assert raw_key not in redact_secret(raw_key)
    assert REDACTION_MARKER in redact_secret(raw_key)
    assert redact_secret("tiny") == REDACTION_MARKER

    pf = _parsed("config.py", f'API_KEY = "{raw_key}"\n')
    findings = HardcodedApiKeyRule().evaluate(pf)
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "SEC-001"
    assert f.severity == Severity.CRITICAL
    assert f.cwe_id == "CWE-798"
    assert raw_key not in f.snippet
    assert raw_key not in f.model_dump_json()
    assert REDACTION_MARKER in f.snippet


def test_sec001_api_key_positive_negative_and_placeholders() -> None:
    rule = HardcodedApiKeyRule()
    pos = _parsed("a.py", 'api_key = "my-real-prod-key-998877"\n')
    assert len(rule.evaluate(pos)) == 1

    neg = _parsed(
        "b.py",
        'import os\napi_key = os.getenv("API_KEY")\napi_key = "changeme"\napi_key = "<API_KEY>"\n',
    )
    assert rule.evaluate(neg) == ()


def test_sec002_password_positive_negative_and_redaction() -> None:
    rule = HardcodedPasswordRule()
    secret = "Sup3rS3cretPass!"
    pos = _parsed("db.py", f'db_password = "{secret}"\n')
    findings = rule.evaluate(pos)
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert findings[0].cwe_id == "CWE-798"
    assert secret not in findings[0].snippet

    neg = _parsed("db_ok.py", 'password = os.environ.get("DB_PASS")\npassword = "placeholder"\n')
    assert rule.evaluate(neg) == ()


def test_sec003_token_positive_negative_and_redaction() -> None:
    rule = HardcodedTokenRule()
    tok = "ghp" + "_1234567890abcdef1234567890abcdef"
    pos = _parsed("ci.yml", f"token: {tok}\n")
    findings = rule.evaluate(pos)
    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL
    assert tok not in findings[0].snippet

    neg = _parsed("ci_ok.yml", "Authorization: Bearer ${TOKEN}\n")
    assert rule.evaluate(neg) == ()


def test_sec004_private_key_positive_and_negative() -> None:
    rule = PrivateKeyRule()
    pem_header = "-----BEGIN " + "RSA PRIVATE KEY-----"
    pos = _parsed("key.pem", f"{pem_header}\nMIIEowIBAAKCAQEAsecretbody\n")
    findings = rule.evaluate(pos)
    assert len(findings) == 1
    assert findings[0].cwe_id == "CWE-321"
    assert "secretbody" not in findings[0].snippet

    neg = _parsed("pub.pem", "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n")
    assert rule.evaluate(neg) == ()


def test_secret_rules_resist_redos_on_long_lines() -> None:
    long_line = "api_key = '" + ("a" * 20_000) + "'\n"
    pf = _parsed("minified.js", long_line)
    start = time.monotonic()
    for rule in (HardcodedApiKeyRule(), HardcodedPasswordRule(), HardcodedTokenRule()):
        rule.evaluate(pf)
    elapsed = time.monotonic() - start
    assert elapsed < 0.5


def test_py_sink_001_eval_and_exec() -> None:
    rule = DynamicCodeExecutionRule()
    pos = _parsed("dyn.py", "import builtins\neval(x)\nbuiltins.exec(y)\n")
    findings = rule.evaluate(pos)
    assert len(findings) == 2
    assert all(f.severity == Severity.HIGH and f.cwe_id == "CWE-95" for f in findings)

    neg = _parsed("safe.py", "import ast\nast.literal_eval('[1, 2]')\n")
    assert rule.evaluate(neg) == ()


def test_py_sink_002_subprocess_and_os_system() -> None:
    rule = DangerousSubprocessRule()
    pos = _parsed(
        "cmd.py",
        "import subprocess as sp\nfrom os import system as run_sh\n"
        "sp.run('ls', shell=True)\nrun_sh('id')\n",
    )
    findings = rule.evaluate(pos)
    assert len(findings) == 2
    assert all(f.cwe_id == "CWE-78" for f in findings)

    neg = _parsed("cmd_ok.py", "import subprocess\nsubprocess.run(['ls', '-la'], shell=False)\n")
    assert rule.evaluate(neg) == ()


def test_py_sink_003_unsafe_pickle() -> None:
    rule = UnsafePickleRule()
    pos = _parsed("deser.py", "from pickle import loads as p_loads\np_loads(data)\n")
    findings = rule.evaluate(pos)
    assert len(findings) == 1
    assert findings[0].cwe_id == "CWE-502"

    neg = _parsed("deser_ok.py", "import json\njson.loads(data)\n")
    assert rule.evaluate(neg) == ()


def test_py_sink_004_yaml_safe_vs_unsafe_and_baseloader() -> None:
    rule = UnsafeYamlLoadRule()
    pos = _parsed(
        "cfg.py",
        "import yaml\n"
        "yaml.load(d)\n"
        "yaml.load(d, Loader=yaml.Loader)\n"
        "yaml.load(d, Loader=yaml.BaseLoader)\n"
        "yaml.unsafe_load(d)\n",
    )
    findings = rule.evaluate(pos)
    assert len(findings) == 4
    assert all(f.cwe_id == "CWE-502" for f in findings)

    neg = _parsed(
        "cfg_ok.py",
        "import yaml\nfrom yaml import SafeLoader, CSafeLoader\n"
        "yaml.safe_load(d)\n"
        "yaml.load(d, Loader=yaml.SafeLoader)\n"
        "yaml.load(d, Loader=SafeLoader)\n"
        "yaml.load(d, Loader=CSafeLoader)\n",
    )
    assert rule.evaluate(neg) == ()


def test_py_sink_005_sql_injection_vs_parameterized() -> None:
    rule = SqlInjectionRule()
    pos = _parsed(
        "sql.py",
        "cur.execute(f'SELECT * FROM users WHERE id={uid}')\n"
        "cur.execute('SELECT * FROM users WHERE id=' + uid)\n"
        "cur.execute('SELECT * FROM users WHERE id=%s' % uid)\n"
        "cur.executemany('INSERT INTO t VALUES ({})'.format(v), rows)\n",
    )
    findings = rule.evaluate(pos)
    assert len(findings) == 4
    assert all(f.cwe_id == "CWE-89" and f.confidence == Confidence.MEDIUM for f in findings)

    neg = _parsed(
        "sql_ok.py",
        "cur.execute('SELECT * FROM users WHERE id = ?', (uid,))\n"
        "cur.execute('SELECT * FROM users WHERE id = %s', (uid,))\n",
    )
    assert rule.evaluate(neg) == ()


def test_py_crypto_001_weak_hash_and_context_aware_prng() -> None:
    rule = WeakCryptographyRule()
    pos = _parsed(
        "crypto.py",
        "import hashlib\nimport random\n"
        "h1 = hashlib.md5(b'data')\n"
        "h2 = hashlib.new('sha1', b'data')\n"
        "session_token = random.randint(1, 999999)\n",
    )
    findings = rule.evaluate(pos)
    assert len(findings) == 3
    assert all(f.cwe_id == "CWE-327" and f.severity == Severity.MEDIUM for f in findings)

    neg = _parsed(
        "crypto_ok.py",
        "import hashlib\nimport random\nimport secrets\n"
        "checksum = hashlib.md5(b'data', usedforsecurity=False)\n"
        "digest = hashlib.sha256(b'data')\n"
        "dice_roll = random.randint(1, 6)\n"
        "session_token = secrets.token_hex(32)\n",
    )
    assert rule.evaluate(neg) == ()


def test_missing_ast_still_runs_secret_rules_and_skips_ast_rules() -> None:
    raw_key = "sk-" + "prod-1234567890abcdef1234"
    broken = _parsed("broken.py", f'API_KEY = "{raw_key}"\nif True print(1)\n')
    assert broken.parse_status == ParseStatus.SYNTAX_ERROR
    assert broken.ast_tree is None

    assert DynamicCodeExecutionRule().evaluate(broken) == ()
    sec_findings = HardcodedApiKeyRule().evaluate(broken)
    assert len(sec_findings) == 1
    assert "sk-prod-" not in sec_findings[0].snippet


def test_rule_metadata_contract_validation() -> None:
    registry = RuleRegistry()

    class BadCweRule:
        metadata = RuleMetadata(
            rule_id="CUSTOM-1",
            title="Bad CWE",
            description="desc",
            severity=Severity.LOW,
            confidence=Confidence.LOW,
            cwe_id="95",
            supported_languages=frozenset({"python"}),
            remediation="fix",
        )

        def evaluate(self, parsed_file):
            return ()

    with pytest.raises(InvalidRuleError):
        registry.register(BadCweRule())


def test_env_lookup_hint_in_comment_or_second_stmt_does_not_suppress_secrets() -> None:
    api_key = "sk-" + "actual-secret-value-123456"
    pwd = "actual-secret-password"
    tok = "ghp" + "_actualTokenValue1234567890abcdef"

    pf = _parsed(
        "leaks.py",
        f'API_KEY = "{api_key}"  # os.getenv("API_KEY")\n'
        f'password = "{pwd}"  # os.environ.get("PASSWORD")\n'
        f'token = "{tok}"; config = os.getenv("TOKEN")\n',
    )
    sec1 = HardcodedApiKeyRule().evaluate(pf)
    sec2 = HardcodedPasswordRule().evaluate(pf)
    sec3 = HardcodedTokenRule().evaluate(pf)
    assert len(sec1) == 1 and api_key not in sec1[0].snippet
    assert len(sec2) == 1 and pwd not in sec2[0].snippet
    assert len(sec3) == 1 and tok not in sec3[0].snippet

    safe = _parsed(
        "safe_env.py",
        'import os\nAPI_KEY = os.getenv("API_KEY")\npassword = os.environ.get("DB_PASS")\n',
    )
    assert HardcodedApiKeyRule().evaluate(safe) == ()
    assert HardcodedPasswordRule().evaluate(safe) == ()
