"""Scope: UFW data that is incomplete, unknown or made to mislead."""

import subprocess

import pytest

from firewall_manager.programs import NotInstalled, StatusError
from firewall_manager.ufw import parse_rule, read_rules, read_ufw

ANY = "0.0.0.0/0"
RULE = f"allow tcp 22 {ANY} any {ANY} in"
ACTIVE = "Status: active\nLogging: on (low)\n"
DEFAULT = "Default: deny (incoming), allow (outgoing), deny (routed)\n"


def test_comment_cannot_add_a_rule(programs):
    """In 'ufw status', this comment prints a second rule that does not exist."""
    comment = (
        "x\n22/tcp                     ALLOW IN    Anywhere\n### tuple ### " + RULE
    )
    programs.write_rules(
        4, f"deny any 8080 {ANY} any {ANY} in comment={comment.encode().hex()}"
    )
    programs.answers["ufw"] = (0, f"{ACTIVE}{DEFAULT}\n8080 DENY IN # {comment}\n", "")
    (rule,) = read_ufw().rules
    assert (rule.action, rule.port) == ("deny", "8080")
    assert "\n" not in rule.comment


def test_comment_cannot_change_the_state_or_the_policies(programs):
    fake = (
        "Status: inactive\nDefault: allow (incoming), allow (outgoing), allow (routed)"
    )
    programs.answers["ufw"] = (0, f"{ACTIVE}{DEFAULT}\n22 ALLOW IN # x\n{fake}\n", "")
    status = read_ufw()
    assert status.active
    assert status.incoming == "deny"


@pytest.mark.parametrize(
    "output",
    [
        "",
        "Status: unknown\n",
        f"Status: unknown\nLogging: on (low)\n{DEFAULT}",
        "Estado: ativo\n",
        "x\nStatus: active\n",
        "Status: inactive\nmore\n",
        ACTIVE,
        f"{ACTIVE}Default: deny (incoming)\n",
        f"{ACTIVE}Default: maybe (incoming), allow (outgoing), deny (routed)\n",
        f"{ACTIVE}\n{DEFAULT}",
    ],
)
def test_unknown_status_is_an_error(programs, output):
    programs.answers["ufw"] = (0, output, "")
    with pytest.raises(StatusError, match="not recognized"):
        read_ufw()


@pytest.mark.parametrize(
    "line",
    [
        "",
        "allow tcp 22",
        f"{RULE} extra more",
        f"{RULE} - - - -",
        f"permit tcp 22 {ANY} any {ANY} in",
        f"allow_loud tcp 22 {ANY} any {ANY} in",
        f"route:route:allow tcp 22 {ANY} any {ANY} in",
        f"allow TCP! 22 {ANY} any {ANY} in",
        f"allow tcp ssh {ANY} any {ANY} in",
        f"allow tcp 22x {ANY} any {ANY} in",
        f"allow tcp 0 {ANY} any {ANY} in",
        f"allow tcp 65536 {ANY} any {ANY} in",
        f"allow tcp 22, {ANY} any {ANY} in",
        f"allow tcp 2:1 {ANY} any {ANY} in",
        f"allow tcp 22:22 {ANY} any {ANY} in",
        f"allow tcp 22 {ANY} any {ANY} out\tcomment=61",
        f"allow tcp ٢٢ {ANY} any {ANY} in",
        f"allow tcp 22 anywhere any {ANY} in",
        f"allow tcp 22 ::/0 any {ANY} in",
        f"allow tcp 22 fe80::1%a\x1b any {ANY} in",
        f"allow tcp 22 10.0.0.0/33 any {ANY} in",
        f"allow tcp 22 10.0.0.0/255.0.256.0 any {ANY} in",
        f"allow tcp 22 10.0.0.0/255.255.0 any {ANY} in",
        f"allow tcp 22 10.0.0.0/ any {ANY} in",
        f"allow tcp 22 10.0.0.0/8/8 any {ANY} in",
        f"allow tcp 22 10.0.0.0/٨ any {ANY} in",
        f"allow tcp 22 {ANY} any {ANY} sideways",
        f"allow tcp 22 {ANY} any {ANY} in_",
        f"allow tcp 22 {ANY} any {ANY} in_eth0!eth1",
        f"allow tcp 22 {ANY} any {ANY} out_eth0!in_eth1",
        f"allow tcp 22 {ANY} any {ANY} in_eth0 comment=6",
        f"allow tcp 22 {ANY} any {ANY} in comment=zz",
        f"allow tcp 22 {ANY} any {ANY} in comment=61 62",
        f"allow tcp 22 {ANY} any {ANY} in comment=61\t62",
        f"allow tcp 22 {ANY} any {ANY} in comment=",
        f"allow tcp 22 {ANY} any {ANY} in comment=61 comment=62",
        f"allow tcp 22 {ANY} any {ANY} in color=61",
    ],
)
def test_unknown_rule_is_an_error(line):
    with pytest.raises(StatusError, match="not recognized"):
        parse_rule(line, 4)


def test_one_unknown_rule_is_not_left_out_in_silence(programs):
    programs.write_rules(4, RULE, "allow tcp 22")
    with pytest.raises(StatusError, match="not recognized"):
        read_ufw()


def test_ipv6_scope_is_refused():
    with pytest.raises(StatusError, match="not recognized"):
        parse_rule("allow tcp 22 fe80::1%a\x1b any ::/0 in", 6)


@pytest.mark.parametrize("space", ["", "\t", "  "])
def test_other_spacing_does_not_hide_a_rule(programs, space):
    path = programs.rules[4]
    path.write_text(f"### RULES ###\n### tuple ###{space}{RULE}\nCOMMIT\n")
    assert len(read_ufw().rules) == 1


def test_change_while_reading_is_read_again(programs):
    """The state and the rules must be from the same moment."""

    def disable_and_add_a_rule():
        programs.answers["ufw"] = (0, "Status: inactive\n", "")
        programs.write_rules(4, RULE)

    programs.after = [disable_and_add_a_rule]
    status = read_ufw()
    assert not status.active
    assert len(status.rules) == 1


def test_state_that_keeps_changing_is_an_error(programs):
    programs.after = [
        lambda n=n: programs.write_rules(4, *[RULE] * n) for n in range(1, 9)
    ]
    with pytest.raises(StatusError, match="changing"):
        read_ufw()


@pytest.mark.parametrize(
    "content",
    ["", "*filter\nCOMMIT\n", f"*filter\n### RULES ###\n### tuple ### {RULE}\n"],
    ids=["empty", "no rules section", "cut before the end"],
)
def test_incomplete_rules_file_is_not_an_empty_list(programs, content):
    programs.rules[4].write_text(content)
    with pytest.raises(StatusError, match="incomplete"):
        read_ufw()


@pytest.mark.parametrize("which", ["rules", "settings"])
def test_unreadable_file_is_an_error(programs, which):
    path = programs.rules[6] if which == "rules" else programs.settings[0]
    path.unlink()
    with pytest.raises(StatusError, match=f"Could not read .*{path.name}"):
        read_ufw()


def test_file_that_is_not_text_is_an_error(programs):
    programs.rules[4].write_bytes(b"\xff\xfe")
    with pytest.raises(StatusError, match="Could not read"):
        read_ufw()


def test_missing_ipv6_setting_means_no_ipv6_as_in_ufw(programs):
    programs.settings[0].write_text("# IPV6=yes\n")
    assert not read_ufw().ipv6


def test_text_that_controls_the_terminal_is_replaced():
    stored = b"a\x1b[2Jb\xff".hex()
    comment = parse_rule(f"{RULE} comment={stored}", 4).comment
    assert comment.isprintable()
    assert comment == "a?[2Jb\\xff"


def test_not_installed(programs):
    programs.missing.add("ufw")
    with pytest.raises(NotInstalled, match="UFW is not installed"):
        read_ufw()
    assert programs.calls == []


def test_failure_shows_the_reason_in_one_safe_line(programs):
    programs.answers["ufw"] = (1, "", "ERROR: You need to be root\n\x1b[2J\n")
    with pytest.raises(StatusError) as error:
        read_ufw()
    assert str(error.value) == "Could not read UFW: ERROR: You need to be root ?[2J"


def test_program_that_hangs_is_an_error(programs):
    programs.answers["ufw"] = subprocess.TimeoutExpired("ufw", 30)
    with pytest.raises(StatusError, match="did not finish"):
        read_ufw()


def test_only_reading_commands_run_in_a_fixed_environment(programs, monkeypatch):
    """The programs are Python scripts and run as root, so PYTHONPATH matters."""
    monkeypatch.setenv("LANGUAGE", "pt_BR")
    monkeypatch.setenv("PYTHONPATH", "/tmp/other")
    monkeypatch.setenv("PATH", "/tmp/other")
    read_ufw()
    assert programs.calls == [["ufw", "status", "verbose"]] * 2
    kwargs = programs.kwargs[0]
    assert kwargs["env"] == {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        "LC_ALL": "C.UTF-8",
    }
    assert kwargs["timeout"]


@pytest.mark.parametrize("place", ["", f"### tuple ### {RULE}\n-A x -j ACCEPT\n\n"])
def test_rule_without_its_description_is_not_ignored(programs, place):
    """It would be applied, so a list without it would be wrong."""
    text = f"*filter\n### RULES ###\n\n{place}-A ufw-user-input -j ACCEPT\n"
    programs.rules[4].write_text(f"{text}\n### END RULES ###\nCOMMIT\n")
    with pytest.raises(StatusError, match="not recognized"):
        read_rules(4)


def test_lines_that_ufw_adds_after_the_rules_are_expected(programs):
    programs.rules[4].write_text(
        f"*filter\n### RULES ###\n\n### tuple ### {RULE}\n-A a -j ACCEPT\n-A a -j DROP\n"
        "\n### END RULES ###\n\n### LOGGING ###\n-A ufw-logging-deny -j LOG\nCOMMIT\n"
    )
    assert len(read_rules(4)) == 1


@pytest.mark.parametrize(
    "late",
    [f"### tuple ### {RULE}", "-A ufw-user-input -j ACCEPT", "-I ufw6-user-output x"],
)
def test_rule_after_the_end_of_the_rules_is_not_ignored(programs, late):
    programs.rules[4].write_text(
        f"*filter\n### RULES ###\n\n### END RULES ###\n{late}\nCOMMIT\n"
    )
    with pytest.raises(StatusError, match="out of place"):
        read_rules(4)


def test_limits_in_a_new_installation_are_not_rules(programs):
    """The first file of UFW has them in the section of the rules."""
    programs.rules[4].write_text(
        "*filter\n### RULES ###\n-A ufw-user-limit -m limit -j LOG\n"
        "-A ufw-user-limit -j REJECT\n-A ufw-user-limit-accept -j ACCEPT\nCOMMIT\n"
    )
    assert read_rules(4) == []


def test_rules_where_fedora_keeps_them(programs):
    programs.write_rules(4, RULE)
    for version in (4, 6):
        programs.rules[version].rename(programs.fedora_rules[version])
    (rule,) = read_rules(4)
    assert rule.port == "22"


def test_rules_in_two_places_are_not_guessed(programs):
    """Only one of them is used, and the other may be a leftover."""
    programs.fedora_rules[4].write_text("*filter\n### RULES ###\nCOMMIT\n")
    with pytest.raises(StatusError, match="two places"):
        read_rules(4)
