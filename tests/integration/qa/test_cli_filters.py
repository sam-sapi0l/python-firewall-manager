"""Scope: the whole CLI as a process. A rule that uses every filter."""


def test_every_filter_reaches_iptables_as_separate_arguments(cli):
    filters = ("192.0.2.0/24", "198.51.100.7", "eth0", "docker0", "new,established")
    result = cli("3", "2", "tcp", "443", "ACCEPT", "f", *filters, "y", "0")
    assert result.code == 0
    assert (
        result.calls[-1]
        == (
            "iptables -w 5 -A FORWARD -p tcp --dport 443 -s 192.0.2.0/24 -d 198.51.100.7"
            " -i eth0 -o docker0 -m conntrack --ctstate ESTABLISHED,NEW -j ACCEPT"
        ).split()
    )
