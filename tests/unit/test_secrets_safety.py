from projectanalyser.analyzers.security.secrets_analyzer import SecretsAnalyzer


def test_secret_scanner_skips_binary_files(tmp_path):
    (tmp_path / "binary.dat").write_bytes(
        b'api_key = "NotARealCredentialValue_7284"\x00\xff'
    )

    assert SecretsAnalyzer().analyze(tmp_path) == []


def test_secret_scanner_skips_files_over_its_size_limit(tmp_path):
    (tmp_path / "large.txt").write_bytes(
        b'api_key = "NotARealCredentialValue_7284"\n'
        + b" " * 1_000_000
    )

    assert SecretsAnalyzer().analyze(tmp_path) == []


def test_secret_scanner_skips_generated_cache_directories_case_insensitively(tmp_path):
    generated = tmp_path / ".NEXT"
    generated.mkdir()
    (generated / "settings.py").write_text(
        'password = "NotARealCredentialValue_7284"\n',
        encoding="utf-8",
    )

    assert SecretsAnalyzer().analyze(tmp_path) == []


def test_private_key_headers_are_detected_with_windows_line_endings(tmp_path):
    (tmp_path / "key.pem").write_bytes(
        b"-----BEGIN PRIVATE KEY-----\r\nsecret material\r\n"
    )

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert len(findings) == 1
    assert findings[0].title == "Possible Hardcoded Private Key"
    assert "secret material" not in findings[0].model_dump_json()
