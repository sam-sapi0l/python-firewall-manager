"""Scope: the test suite itself. The guard must stop real processes."""

import os
import subprocess

import pytest


def test_guard_blocks_subprocess_run():
    with pytest.raises(AssertionError, match="HOST_FIREWALL_GUARD"):
        subprocess.run(["true"], check=False)


def test_guard_blocks_popen():
    with pytest.raises(AssertionError, match="HOST_FIREWALL_GUARD"):
        subprocess.Popen(["true"])


def test_guard_blocks_os_system():
    with pytest.raises(AssertionError, match="HOST_FIREWALL_GUARD"):
        os.system("true")
