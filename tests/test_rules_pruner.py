import hashlib
import tarfile

import pytest

from deploy.rules_pruner import VerificationError, download_ruleset, is_safe_tar_member, prune_rules


def test_is_safe_tar_member():
    m_ok = tarfile.TarInfo(name="rules/emerging-exploit.rules")
    assert is_safe_tar_member(m_ok) is True

    m_bad1 = tarfile.TarInfo(name="../etc/passwd")
    assert is_safe_tar_member(m_bad1) is False

    m_bad2 = tarfile.TarInfo(name="/etc/shadow")
    assert is_safe_tar_member(m_bad2) is False


def test_rules_pruner_filtering(tmp_path):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()

    exploit_file = rules_dir / "emerging-exploit.rules"
    exploit_file.write_text(
        '# Some comment\n'
        'alert tcp any any -> $HOME_NET 80 (msg:"ET EXPLOIT Apache Path Traversal"; sid:2001; rev:1;)\n'
        'alert tcp any any -> $HOME_NET 443 (msg:"ET EXPLOIT OpenSSL Overflow"; sid:2002; rev:1;)\n',
        encoding="utf-8"
    )

    scada_file = rules_dir / "emerging-scada.rules"
    scada_file.write_text(
        'alert tcp any any -> $HOME_NET 502 (msg:"ET SCADA Modbus Read"; sid:2003; rev:1;)\n',
        encoding="utf-8"
    )

    output_file = tmp_path / "trimmed.rules"
    stats = prune_rules(str(rules_dir), str(output_file), max_rules=100)

    assert stats["enabled_rules_selected"] == 2
    assert "emerging-exploit" in stats["categories"]
    assert "emerging-scada" not in stats["categories"]

    content = output_file.read_text(encoding="utf-8")
    assert "ET EXPLOIT Apache Path Traversal" in content
    assert "ET SCADA Modbus Read" not in content


def _publish(tmp_path, body=b"rules archive", checksums=None):
    archive = tmp_path / "emerging.rules.tar.gz"
    archive.write_bytes(body)
    for suffix, value in (checksums or {}).items():
        (tmp_path / f"emerging.rules.tar.gz{suffix}").write_text(value)
    return archive.as_uri()


def test_download_verifies_published_md5(tmp_path):
    src, work = tmp_path / "src", tmp_path / "work"
    src.mkdir()
    work.mkdir()
    url = _publish(src, checksums={".md5": hashlib.md5(b"rules archive").hexdigest() + "  emerging.rules.tar.gz\n"})
    assert download_ruleset(url, str(work)).endswith("emerging.rules.tar.gz")


def test_download_rejects_checksum_mismatch(tmp_path):
    src, work = tmp_path / "src", tmp_path / "work"
    src.mkdir()
    work.mkdir()
    url = _publish(src, checksums={".md5": "0" * 32})
    with pytest.raises(VerificationError, match="mismatch"):
        download_ruleset(url, str(work))


def test_download_fails_closed_without_checksum(tmp_path):
    src, work = tmp_path / "src", tmp_path / "work"
    src.mkdir()
    work.mkdir()
    url = _publish(src)
    with pytest.raises(VerificationError, match="no .sha256 or .md5"):
        download_ruleset(url, str(work))
    assert download_ruleset(url, str(work), allow_unverified=True)
