from projectanalyser.analyzers.security.secrets_analyzer import (
    SecretsAnalyzer,
)


def test_detect_hardcoded_password(tmp_path):
    source = tmp_path / "config.py"
    source.write_text(
        'password = "MySecretPassword123!"\n',
        encoding="utf-8",
    )

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert len(findings) >= 1
    assert any(
        finding.rule_id == "SEC-SECRET-001"
        for finding in findings
    )


def test_detect_api_key(tmp_path):
    source = tmp_path / "settings.py"
    source.write_text(
        'api_key = "sk_test_123456789abcdef"\n',
        encoding="utf-8",
    )

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert any(
        finding.rule_id == "SEC-SECRET-001"
        for finding in findings
    )


def test_secret_value_is_not_exposed(tmp_path):
    secret = "MyPrivateSecretValue123"
    source = tmp_path / "config.py"
    source.write_text(
        f'password = "{secret}"\n',
        encoding="utf-8",
    )

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert findings
    for finding in findings:
        assert secret not in finding.description
        assert secret not in finding.recommendation
        assert secret not in finding.title


def test_ignore_normal_variables(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        'username = "mohamed"\n'
        'language = "Python"\n',
        encoding="utf-8",
    )

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert findings == []


def test_detect_secret_line_number(tmp_path):
    source = tmp_path / "config.py"
    source.write_text(
        'DEBUG = True\n'
        'APP_NAME = "ProjectAnalyser"\n'
        'password = "Secret12345"\n',
        encoding="utf-8",
    )

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert findings
    assert findings[0].line == 3


def test_ignore_placeholder_secret(tmp_path):
    source = tmp_path / "config.py"
    source.write_text(
        'password = "your_password"\n',
        encoding="utf-8",
    )

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert findings == []


def test_ignore_large_files(tmp_path):
    source = tmp_path / "large.py"
    source.write_text(
        'password = "Secret12345"\n' + (" " * 1_000_001),
        encoding="utf-8",
    )

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert findings == []


def test_detect_secret_in_javascript(tmp_path):
    source = tmp_path / "config.js"
    source.write_text(
        'const api_key = "MySecretApiKey123";\n',
        encoding="utf-8",
    )

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert any(
        finding.rule_id == "SEC-SECRET-001"
        for finding in findings
    )


def test_detect_multiple_secrets(tmp_path):
    source = tmp_path / "config.py"
    source.write_text(
        'password = "SecretPassword123"\n'
        'api_key = "SecretApiKey456"\n',
        encoding="utf-8",
    )

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert len(findings) == 2


def test_ignore_secrets_in_excluded_directory(tmp_path):
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()

    source = tests_dir / "test_config.py"
    source.write_text(
        'password = "SecretPassword123"\n',
        encoding="utf-8",
    )

    ignore_file = tmp_path / ".projectanalyserignore"
    ignore_file.write_text("tests/\n", encoding="utf-8")

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert findings == []


def test_scan_secrets_in_non_excluded_directory(tmp_path):
    source = tmp_path / "src"
    source.mkdir()

    config = source / "config.py"
    config.write_text(
        'password = "SecretPassword123"\n',
        encoding="utf-8",
    )

    ignore_file = tmp_path / ".projectanalyserignore"
    ignore_file.write_text("tests/\n", encoding="utf-8")

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert len(findings) == 1
    assert findings[0].rule_id == "SEC-SECRET-001"


def test_detect_github_token(tmp_path):
    source = tmp_path / "config.py"
    source.write_text(
        'github_token = "ghp_123456789012345678901234567890123456"\n',
        encoding="utf-8",
    )

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert any(
        finding.rule_id == "SEC-SECRET-001"
        for finding in findings
    )


def test_ignore_example_api_key(tmp_path):
    source = tmp_path / "config.py"
    source.write_text(
        'api_key = "example_key"\n',
        encoding="utf-8",
    )

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert findings == []


def test_detect_aws_access_key(tmp_path):
    source = tmp_path / "config.py"
    source.write_text(
        'aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"\n',
        encoding="utf-8",
    )

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert any(
        finding.rule_id == "SEC-SECRET-001"
        for finding in findings
    )


def test_detect_private_key_header(tmp_path):
    source = tmp_path / "private.pem"
    source.write_text(
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "TEST_PRIVATE_KEY_CONTENT\n",
        encoding="utf-8",
    )

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert any(
        finding.rule_id == "SEC-SECRET-001"
        for finding in findings
    )


def test_detect_complete_private_key(tmp_path):
    source = tmp_path / "private.pem"
    source.write_text(
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "TEST_PRIVATE_KEY_CONTENT\n"
        "-----END RSA PRIVATE KEY-----\n",
        encoding="utf-8",
    )

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert any(
        finding.rule_id == "SEC-SECRET-001"
        for finding in findings
    )


def test_ignore_incomplete_private_key_header(tmp_path):
    source = tmp_path / "private.pem"
    source.write_text(
        "-----BEGIN RSA PRIVATE KEY-----\n",
        encoding="utf-8",
    )

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert findings == []


def test_ignore_environment_variable_references(tmp_path):
    source = tmp_path / "config.py"
    source.write_text(
        'password = os.getenv("APP_PASSWORD")\n'
        'api_key = os.environ.get("API_KEY")\n',
        encoding="utf-8",
    )

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert findings == []


def test_detect_hardcoded_secret_on_line_with_environment_reference(
    tmp_path,
):
    source = tmp_path / "config.py"
    source.write_text(
        'password = "RealHardcodedPassword123"; '
        'api_key = os.getenv("API_KEY")\n',
        encoding="utf-8",
    )

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert any(
        finding.rule_id == "SEC-SECRET-001"
        for finding in findings
    )

def test_avoid_duplicate_findings_for_same_secret(tmp_path):
    source = tmp_path / "config.py"
    source.write_text(
        'access_token = "AKIAIOSFODNN7EXAMPLE"\n',
        encoding="utf-8",
    )

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert len(findings) == 1
    assert findings[0].rule_id == "SEC-SECRET-001"