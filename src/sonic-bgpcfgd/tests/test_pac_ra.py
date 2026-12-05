from unittest.mock import MagicMock

from bgpcfgd.directory import Directory
from . import swsscommon_test

import sys
sys.modules["swsscommon"] = swsscommon_test

from bgpcfgd.managers_pac_ra import PacRouterAdvertMgr, PAC_IPV6_ROUTED_PORT_TABLE_NAME


def constructor():
    common_objs = {
        'directory': Directory(),
        'cfg_mgr': MagicMock(),
        'tf': MagicMock(),
        'constants': {},
    }
    return PacRouterAdvertMgr(common_objs, "STATE_DB", PAC_IPV6_ROUTED_PORT_TABLE_NAME)


def pushed(m):
    return [call.args[0] for call in m.cfg_mgr.push_list.call_args_list]


def test_first_session_enables_ra():
    m = constructor()
    assert m.set_handler("Ethernet0", {"addresses": "2001:db8:1::1", "prefix_length": "64"})
    assert pushed(m) == [[
        "interface Ethernet0",
        " ipv6 nd ra-interval 10",
        " no ipv6 nd suppress-ra",
        " ipv6 nd prefix 2001:db8:1::/64",
        "exit",
    ]]


def test_second_tenant_adds_prefix_only():
    m = constructor()
    m.set_handler("Ethernet0", {"addresses": "2001:db8:1::1", "prefix_length": "64"})
    m.set_handler("Ethernet0", {"addresses": "2001:db8:1::1,2001:db8:2::1", "prefix_length": "64"})
    assert pushed(m)[1] == ["interface Ethernet0", " ipv6 nd prefix 2001:db8:2::/64", "exit"]


def test_unchanged_entry_pushes_nothing():
    m = constructor()
    m.set_handler("Ethernet0", {"addresses": "2001:db8:1::1", "prefix_length": "64"})
    m.set_handler("Ethernet0", {"addresses": "2001:db8:1::1", "prefix_length": "64"})
    assert len(pushed(m)) == 1


def test_tenant_leaves_removes_its_prefix():
    m = constructor()
    m.set_handler("Ethernet0", {"addresses": "2001:db8:1::1,2001:db8:2::1", "prefix_length": "64"})
    m.set_handler("Ethernet0", {"addresses": "2001:db8:2::1", "prefix_length": "64"})
    assert pushed(m)[1] == ["interface Ethernet0", " no ipv6 nd prefix 2001:db8:1::/64", "exit"]


def test_port_released_stops_ra():
    m = constructor()
    m.set_handler("Ethernet4", {"addresses": "2001:db8:1:4::1", "prefix_length": "64"})
    m.del_handler("Ethernet4")
    assert pushed(m)[1] == [
        "interface Ethernet4",
        " no ipv6 nd prefix 2001:db8:1:4::/64",
        " ipv6 nd suppress-ra",
        " no ipv6 nd ra-interval",
        "exit",
    ]
    assert "Ethernet4" not in m.prefixes


def test_delete_unknown_port_pushes_nothing():
    m = constructor()
    m.del_handler("Ethernet8")
    assert pushed(m) == []


def test_default_prefix_length_and_invalid_entries():
    m = constructor()
    m.set_handler("Ethernet0", {"addresses": "2001:db8:1::1"})
    assert pushed(m)[0][3] == " ipv6 nd prefix 2001:db8:1::/64"
    m2 = constructor()
    m2.set_handler("Ethernet0", {"addresses": "not-an-address"})
    m2.set_handler("Ethernet0", {"addresses": "2001:db8:1::1", "prefix_length": "200"})
    assert pushed(m2) == []
