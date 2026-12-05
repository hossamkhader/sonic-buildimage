import ipaddress

from .log import log_err, log_info
from .manager import Manager


PAC_IPV6_ROUTED_PORT_TABLE_NAME = "PAC_IPV6_ROUTED_PORT"


class PacRouterAdvertMgr(Manager):
    """
    Router advertisements on ports that PAC dynamic IPv6 multi-tenancy has
    turned into routed ports.

    For each port with an authorized tenant session, pacd records the session
    addresses in STATE_DB PAC_IPV6_ROUTED_PORT|<port> (fields "addresses", a
    comma-separated list, and "prefix_length"). This manager makes zebra send
    router advertisements on the port with each address's prefix, so tenant
    hosts autoconfigure (SLAAC) an address in it and use the switch as their
    router. When the port goes back to L2, the advertisements stop.
    """

    # Hosts that were already up before the port became routed will not send
    # new router solicitations, so advertise often enough for them to notice.
    RA_INTERVAL = 10

    def __init__(self, common_objs, db, table):
        super(PacRouterAdvertMgr, self).__init__(
            common_objs,
            [],
            db,
            table,
        )
        self.prefixes = {}  # port -> set of prefixes currently advertised

    @staticmethod
    def parse_prefixes(data):
        """ Prefixes ('2001:db8:1::/64') for the addresses in a table entry. """
        try:
            length = int(data.get("prefix_length", "64"))
        except ValueError:
            raise ValueError("invalid prefix_length '%s'" % data.get("prefix_length"))
        if not 1 <= length <= 128:
            raise ValueError("invalid prefix_length '%d'" % length)
        prefixes = set()
        for address in data.get("addresses", "").split(","):
            address = address.strip()
            if not address:
                continue
            network = ipaddress.IPv6Network("%s/%d" % (address, length), strict=False)
            prefixes.add(str(network))
        return prefixes

    def set_handler(self, key, data):
        try:
            desired = self.parse_prefixes(data)
        except ValueError as e:
            log_err("PacRouterAdvertMgr: ignoring %s: %s" % (key, str(e)))
            return True
        current = self.prefixes.get(key, set())
        if not desired:
            return self.del_handler(key)
        if desired == current:
            return True

        cmd_list = ["interface %s" % key]
        if not current:
            cmd_list += [" ipv6 nd ra-interval %d" % self.RA_INTERVAL,
                         " no ipv6 nd suppress-ra"]
        cmd_list += [" no ipv6 nd prefix %s" % prefix for prefix in sorted(current - desired)]
        cmd_list += [" ipv6 nd prefix %s" % prefix for prefix in sorted(desired - current)]
        cmd_list.append("exit")
        self.cfg_mgr.push_list(cmd_list)
        self.prefixes[key] = desired
        log_info("PacRouterAdvertMgr: advertising %s on %s" % (", ".join(sorted(desired)), key))
        return True

    def del_handler(self, key):
        current = self.prefixes.pop(key, set())
        if not current:
            return True
        cmd_list = ["interface %s" % key]
        cmd_list += [" no ipv6 nd prefix %s" % prefix for prefix in sorted(current)]
        cmd_list += [" ipv6 nd suppress-ra", " no ipv6 nd ra-interval", "exit"]
        self.cfg_mgr.push_list(cmd_list)
        log_info("PacRouterAdvertMgr: stopped router advertisements on %s" % key)
        return True
