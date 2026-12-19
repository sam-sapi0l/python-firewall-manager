"""Scope: what the installer of the helper writes, and where."""

import os
import stat
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize("umask", [0, 0o077])
def test_installed_files_and_permissions(tmp_path, run_script, umask):
    """The result must not depend on the umask of who installs."""
    previous = os.umask(umask)
    try:
        run_script(ROOT / "data" / "install-helper.sh", tmp_path / "a b")
    finally:
        os.umask(previous)
    found = {
        str(path.relative_to(tmp_path / "a b")): stat.S_IMODE(path.stat().st_mode)
        for path in (tmp_path / "a b").rglob("*")
        if path.is_file()
    }
    library = "usr/lib/firewall-manager/firewall_manager"
    names = "__init__ commands fail2ban helper programs services text ufw"
    policy = "io.github.sam-sapi0l.firewall-manager.read.policy"
    assert found == {
        "usr/libexec/firewall-manager-helper": 0o755,
        f"usr/share/polkit-1/actions/{policy}": 0o644,
        **{f"{library}/{name}.py": 0o644 for name in names.split()},
    }
    folders = [path for path in (tmp_path / "a b").rglob("*") if path.is_dir()]
    assert {stat.S_IMODE(path.stat().st_mode) for path in folders} == {0o755}
