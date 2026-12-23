import importlib.machinery
import importlib.util
import os
import sys
from unittest import TestCase, mock


# Mock the SONiC dependencies before loading lldpmgrd.
class _DaemonBase:
    def __init__(self, log_identifier):
        self.log_identifier = log_identifier

    def log_debug(self, msg):
        pass

    def log_info(self, msg):
        pass

    def log_warning(self, msg):
        pass

    def log_error(self, msg):
        pass


_daemon_base_mod = mock.MagicMock()
_daemon_base_mod.DaemonBase = _DaemonBase

_sonic_py_common = mock.MagicMock()
_sonic_py_common.daemon_base = _daemon_base_mod

_swsscommon = mock.MagicMock()

sys.modules["sonic_py_common"] = _sonic_py_common
sys.modules["sonic_py_common.daemon_base"] = _daemon_base_mod
sys.modules["sonic_py_common.interface"] = _sonic_py_common.interface
sys.modules["sonic_py_common.device_info"] = _sonic_py_common.device_info
sys.modules["swsscommon"] = _swsscommon
sys.modules["swsscommon.swsscommon"] = _swsscommon

_LLDPMGRD_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lldpmgrd")
_LOADER = importlib.machinery.SourceFileLoader("lldpmgrd", _LLDPMGRD_PATH)
_SPEC = importlib.util.spec_from_loader("lldpmgrd", _LOADER)
lldpmgrd = importlib.util.module_from_spec(_SPEC)
_LOADER.exec_module(lldpmgrd)


class TestHexBytesForLldpcli(TestCase):
    def test_contiguous(self):
        self.assertEqual(lldpmgrd.hex_bytes_for_lldpcli("009069"), "00,90,69")

    def test_separators(self):
        self.assertEqual(lldpmgrd.hex_bytes_for_lldpcli("00:90:69"), "00,90,69")
        self.assertEqual(lldpmgrd.hex_bytes_for_lldpcli("00-90 69"), "00,90,69")

    def test_invalid(self):
        self.assertIsNone(lldpmgrd.hex_bytes_for_lldpcli(""))
        self.assertIsNone(lldpmgrd.hex_bytes_for_lldpcli(None))
        self.assertIsNone(lldpmgrd.hex_bytes_for_lldpcli("abc"))
        self.assertIsNone(lldpmgrd.hex_bytes_for_lldpcli("zz"))


TLV_A = ("00,90,69", "1", "aa,bb")
TLV_A2 = ("00,90,69", "1", "cc")
TLV_B = ("00,11,22", "2", None)


class TestParseCustomTlv(TestCase):
    def test_valid(self):
        self.assertEqual(lldpmgrd.parse_custom_tlv(
            {"oui": "00:90:69", "oui_subtype": "1", "value": "aabb"}), TLV_A)
        self.assertEqual(lldpmgrd.parse_custom_tlv({"oui": "00:11:22", "oui_subtype": "2"}), TLV_B)
        self.assertEqual(lldpmgrd.parse_custom_tlv(
            {"oui": "00:11:22", "oui_subtype": "0"}), ("00,11,22", "0", None))

    def test_invalid(self):
        for fields in (
            {},
            {"oui": "00:90:69"},
            {"oui_subtype": "1"},
            {"oui": "bad", "oui_subtype": "1"},
            {"oui": "00:90", "oui_subtype": "1"},
            {"oui": "00:90:69", "oui_subtype": "256"},
            {"oui": "00:90:69", "oui_subtype": "x"},
            {"oui": "00:90:69", "oui_subtype": "1", "value": "abc"},
        ):
            self.assertIsNone(lldpmgrd.parse_custom_tlv(fields), fields)


class TestBuildCustomTlvCliCommands(TestCase):
    def test_unknown_state_is_cleared_first(self):
        self.assertEqual(lldpmgrd.build_custom_tlv_cli_commands([TLV_A, TLV_B], None), [
            ["lldpcli", "unconfigure", "lldp", "custom-tlv"],
            ["lldpcli", "configure", "lldp", "custom-tlv", "replace",
             "oui", "00,90,69", "subtype", "1", "oui-info", "aa,bb"],
            ["lldpcli", "configure", "lldp", "custom-tlv", "replace",
             "oui", "00,11,22", "subtype", "2"]])

    def test_only_unwanted_tlvs_are_withdrawn(self):
        self.assertEqual(lldpmgrd.build_custom_tlv_cli_commands([TLV_A2], [TLV_A, TLV_B], "Ethernet0"), [
            ["lldpcli", "unconfigure", "ports", "Ethernet0", "lldp", "custom-tlv",
             "oui", "00,11,22", "subtype", "2"],
            ["lldpcli", "configure", "ports", "Ethernet0", "lldp", "custom-tlv", "replace",
             "oui", "00,90,69", "subtype", "1", "oui-info", "cc"]])

    def test_same_oui_and_subtype_is_added_after_the_first(self):
        cmds = lldpmgrd.build_custom_tlv_cli_commands([TLV_A, TLV_A2], [])
        self.assertEqual([cmd[4] for cmd in cmds], ["replace", "add"])

    def test_nothing_to_do(self):
        self.assertEqual(lldpmgrd.build_custom_tlv_cli_commands([], []), [])


class FakeLldpd:
    """Tracks the custom TLVs of each port the way lldpd does."""

    def __init__(self, ports):
        self.default = []
        self.ports = {name: [] for name in ports}
        self.fail = False
        self.calls = []

    def register(self, port_name):
        # lldpd creates a port as a copy of the default port.
        self.ports[port_name] = list(self.default)

    def run_cmd(self, _mgr, cmd):
        self.calls.append(cmd)
        if self.fail:
            return 1, "boom"
        args = cmd[2:]
        if args[0] == "ports":
            # lldpcli succeeds without doing anything when the port is unknown.
            targets = [self.ports[args[1]]] if args[1] in self.ports else []
            args = args[2:]
        else:
            targets = list(self.ports.values()) + [self.default]
        if args[:2] != ["lldp", "custom-tlv"]:
            return 0, ""
        args = args[2:]
        action = args.pop(0) if args and args[0] in ("add", "replace") else None
        fields = dict(zip(args[::2], args[1::2]))
        for tlvs in targets:
            if cmd[1] == "unconfigure" and not fields:
                tlvs.clear()
                continue
            if cmd[1] == "unconfigure" or action == "replace":
                tlvs[:] = [t for t in tlvs if t[:2] != (fields["oui"], fields["subtype"])]
            if cmd[1] == "configure":
                tlvs.append((fields["oui"], fields["subtype"], fields.get("oui-info")))
        return 0, ""


class TestCustomTlvSync(TestCase):
    def setUp(self):
        self.mgr = lldpmgrd.LldpManager("test")
        self.lldpd = FakeLldpd(["Ethernet0", "Ethernet4", "eth0"])
        mock.patch.object(lldpmgrd, "run_cmd", side_effect=self.lldpd.run_cmd).start()
        self.addCleanup(mock.patch.stopall)
        self.define("a", oui="00:90:69", oui_subtype="1", value="aabb")
        self.define("b", oui="00:11:22", oui_subtype="2")

    def define(self, name, **fields):
        self.mgr.lldp_process_custom_tlv_event(name, "SET", list(fields.items()))

    def select(self, port_name, *names):
        self.mgr.lldp_process_custom_tlv_selection(port_name, "SET", [("custom_tlvs@", ",".join(names))])

    def assertAdvertised(self, **expected):
        for port_name, tlvs in expected.items():
            self.assertCountEqual(self.lldpd.ports[port_name], tlvs, port_name)

    def test_definition_alone_is_not_advertised(self):
        self.assertAdvertised(Ethernet0=[], Ethernet4=[], eth0=[])

    def test_port_tlv_is_only_on_that_port(self):
        self.select("Ethernet0", "a")
        self.assertAdvertised(Ethernet0=[TLV_A], Ethernet4=[], eth0=[])

    def test_port_tlv_is_additional_to_global(self):
        self.select(None, "b")
        self.select("Ethernet0", "a")
        self.assertAdvertised(Ethernet0=[TLV_A, TLV_B], Ethernet4=[TLV_B], eth0=[TLV_B])

    def test_tlv_selected_globally_and_on_port_is_sent_once(self):
        self.select(None, "a")
        self.select("Ethernet0", "a")
        self.assertAdvertised(Ethernet0=[TLV_A])

    def test_global_change_keeps_port_tlvs(self):
        self.select("Ethernet0", "a")
        self.select(None, "b")
        self.assertAdvertised(Ethernet0=[TLV_A, TLV_B], Ethernet4=[TLV_B])
        self.select(None)
        self.assertAdvertised(Ethernet0=[TLV_A], Ethernet4=[])

    def test_global_change_keeps_port_tlv_with_same_oui_and_subtype(self):
        self.define("a2", oui="00:90:69", oui_subtype="1", value="cc")
        self.select("Ethernet0", "a")
        self.select(None, "a2")
        self.assertAdvertised(Ethernet0=[TLV_A, TLV_A2], Ethernet4=[TLV_A2])
        self.select(None)
        self.assertAdvertised(Ethernet0=[TLV_A], Ethernet4=[])

    def test_port_selection_removed(self):
        self.select(None, "b")
        self.select("Ethernet0", "a")
        self.mgr.lldp_process_custom_tlv_selection("Ethernet0", "DEL", [])
        self.assertAdvertised(Ethernet0=[TLV_B])
        self.assertEqual(self.mgr.applied_port_tlvs, {})

    def test_field_removed_from_port_entry(self):
        self.select("Ethernet0", "a")
        self.mgr.lldp_process_custom_tlv_selection("Ethernet0", "SET", [("enabled", "true")])
        self.assertAdvertised(Ethernet0=[])

    def test_definition_change_and_delete(self):
        self.select("Ethernet0", "a", "b")
        self.define("a", oui="00:90:69", oui_subtype="1", value="cc")
        self.assertAdvertised(Ethernet0=[TLV_A2, TLV_B])
        self.mgr.lldp_process_custom_tlv_event("a", "DEL", [])
        self.assertAdvertised(Ethernet0=[TLV_B])

    def test_selection_before_definition(self):
        self.select("Ethernet0", "late")
        self.assertAdvertised(Ethernet0=[])
        self.define("late", oui="00:90:69", oui_subtype="1", value="cc")
        self.assertAdvertised(Ethernet0=[TLV_A2])

    def test_invalid_definition_withdraws_the_tlv(self):
        self.select("Ethernet0", "a")
        self.define("a", oui="bad", oui_subtype="1")
        self.assertAdvertised(Ethernet0=[])

    def test_unchanged_config_runs_no_command(self):
        self.select("Ethernet0", "a")
        self.lldpd.calls.clear()
        self.select("Ethernet0", "a")
        self.assertEqual(self.lldpd.calls, [])

    def test_tlv_that_stays_is_not_withdrawn(self):
        self.select("Ethernet0", "a")
        self.lldpd.calls.clear()
        self.select("Ethernet0", "a", "b")
        self.assertFalse([cmd for cmd in self.lldpd.calls if cmd[1] == "unconfigure"])

    def test_failure_is_retried_on_the_next_change(self):
        self.lldpd.fail = True
        self.select(None, "b")
        self.select("Ethernet0", "a")
        self.lldpd.fail = False
        self.define("other", oui="00:00:01", oui_subtype="1")
        self.assertAdvertised(Ethernet0=[TLV_A, TLV_B], Ethernet4=[TLV_B])

    def bring_up(self, port_name):
        self.mgr.is_port_up = mock.MagicMock(return_value=True)
        self.mgr.pending_cmds[port_name] = {"cmds": [], "failed_count": 0}
        self.mgr.process_pending_cmds()

    def test_port_registered_later_gets_its_tlvs(self):
        self.select(None, "b")
        self.select("Ethernet8", "a")
        self.lldpd.register("Ethernet8")
        self.assertAdvertised(Ethernet8=[TLV_B])
        self.bring_up("Ethernet8")
        self.assertAdvertised(Ethernet8=[TLV_A, TLV_B])

    def test_port_up_again_does_not_duplicate_tlvs(self):
        self.select(None, "b")
        self.select("Ethernet0", "a")
        self.bring_up("Ethernet0")
        self.assertAdvertised(Ethernet0=[TLV_A, TLV_B])

    def test_port_up_uses_the_current_config(self):
        self.select("Ethernet0", "a")
        self.mgr.is_port_up = mock.MagicMock(return_value=False)
        self.mgr.pending_cmds["Ethernet0"] = {"cmds": [], "failed_count": 0}
        self.mgr.process_pending_cmds()
        self.select("Ethernet0", "b")
        self.lldpd.register("Ethernet0")
        self.bring_up("Ethernet0")
        self.assertAdvertised(Ethernet0=[TLV_B])


class TestTlvOnlyPortFollowsGlobalStatus(TestCase):
    FVP = [("custom_tlvs@", "a")]

    def setUp(self):
        self.mgr = lldpmgrd.LldpManager("test")
        self.mgr.global_status = "disabled"
        self.run_cmd = mock.patch.object(lldpmgrd, "run_cmd", return_value=(0, "")).start()
        self.addCleanup(mock.patch.stopall)

    def test_port_event(self):
        self.mgr.lldp_process_lldp_port_event("Ethernet0", "SET", self.FVP)
        self.run_cmd.assert_called_once_with(
            self.mgr, ["lldpcli", "configure", "ports", "Ethernet0", "lldp", "status", "disabled"])

    def test_port_up_does_not_push_a_status(self):
        for name in ("inband_prefix", "recirc_prefix", "backplane_prefix"):
            mock.patch.object(lldpmgrd, name, return_value="none").start()
        self.mgr.lldp_port_table = mock.MagicMock()
        self.mgr.lldp_port_table.get.return_value = (True, self.FVP)
        self.mgr.generate_pending_lldp_config_cmd_for_port("Ethernet0", {"alias": "etp0"})
        self.assertEqual(len(self.mgr.pending_cmds["Ethernet0"]["cmds"]), 1)
