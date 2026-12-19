"""Decides whether these tests may run. They flush the firewall they run on."""


def refusal(uid, namespace, host_namespace, interfaces):
    """Return why the tests must not run here, or None."""
    if uid != 0:
        return "root inside a new network namespace is needed"
    if namespace == host_namespace:
        return "this is the host network"
    if interfaces != ["lo"]:
        return "this network namespace is in use"
    return None
