"""Scope: the test suite itself. Real iptables tests run only in an empty network."""

import importlib.util
from pathlib import Path

import pytest

PATH = Path(__file__).parents[1] / "integration" / "real" / "isolation.py"
SPEC = importlib.util.spec_from_file_location("isolation", PATH)
isolation = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(isolation)


@pytest.mark.parametrize(
    ("uid", "namespace", "interfaces", "reason"),
    [
        pytest.param(1000, "net:[2]", ["lo"], "root", id="not-root"),
        pytest.param(0, "net:[1]", ["lo"], "host", id="host-network"),
        pytest.param(0, "net:[2]", ["lo", "eth0"], "in use", id="namespace-in-use"),
    ],
)
def test_real_tests_refuse(uid, namespace, interfaces, reason):
    assert reason in isolation.refusal(uid, namespace, "net:[1]", interfaces)


def test_real_tests_run_in_a_new_namespace():
    assert isolation.refusal(0, "net:[2]", "net:[1]", ["lo"]) is None
