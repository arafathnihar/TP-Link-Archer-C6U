import json
import re
from datetime import datetime
from ipaddress import IPv4Address
from pathlib import Path
from unittest import TestCase, main
from unittest.mock import patch

from keyring.errors import PasswordDeleteError
from macaddress import EUI48

from tplinkrouterc6u import ClientException, SMS, VPN, Connection, Device, Firmware, Status
from tplinkrouterc6u.cli import READ_COMMANDS, TOGGLE_COMMANDS, build_parser, main as cli_main, to_jsonable


class FakeRouter:
    """Records calls; only has the methods a test gives it."""

    def __init__(self, **methods):
        self.calls = []
        for name, value in methods.items():
            setattr(self, name, self._recorder(name, value))

    def _recorder(self, name, value):
        def method(*args, **kwargs):
            self.calls.append((name, args, kwargs))
            if isinstance(value, Exception):
                raise value
            return value(*args, **kwargs) if callable(value) else value
        return method

    def authorize(self):
        self.calls.append('authorize')

    def logout(self):
        self.calls.append('logout')

    def get_firmware(self):
        return Firmware('1.0', 'Archer C6U', '1.2.3')


class MemoryKeyring:
    def __init__(self, entries=None):
        self.entries = dict(entries or {})

    def get_password(self, service, account):
        return self.entries.get((service, account))

    def set_password(self, service, account, password):
        self.entries[(service, account)] = password

    def delete_password(self, service, account):
        if self.entries.pop((service, account), None) is None:
            raise PasswordDeleteError()


class PlaintextKeyring(MemoryKeyring):
    pass


class TestCli(TestCase):
    def setUp(self):
        self.keyring = MemoryKeyring({('tplinkrouterc6u', 'admin@192.168.0.1'): 'pw'})

    def run_cli(self, argv, router):
        with patch('tplinkrouterc6u.cli.TplinkRouterProvider.get_client', return_value=router), \
                patch('tplinkrouterc6u.cli.keyring.get_keyring', return_value=self.keyring), \
                patch('sys.stdout') as out, patch('sys.stderr') as err:
            code = cli_main(['-H', '192.168.0.1'] + argv)
        printed = ''.join(c.args[0] for c in out.write.call_args_list)
        self.stderr = ''.join(c.args[0] for c in err.write.call_args_list)
        return code, json.loads(printed) if printed else None

    def named_calls(self, router):
        return [c for c in router.calls if isinstance(c, tuple)]

    def test_to_jsonable_uses_public_properties(self):
        status = Status()
        status._lan_macaddr = EUI48('AA-BB-CC-DD-EE-FF')
        status._lan_ipv4_addr = IPv4Address('192.168.0.1')
        status.devices = [Device(Connection.HOST_5G, EUI48('11-22-33-44-55-66'), IPv4Address('192.168.0.10'), 'pc')]
        data = to_jsonable(status)
        self.assertEqual(data['lan_macaddr'], 'AA-BB-CC-DD-EE-FF')
        self.assertEqual(data['lan_ipv4_addr'], '192.168.0.1')
        self.assertIsNone(data['wan_macaddr'])
        self.assertNotIn('_lan_macaddr', data)
        self.assertEqual(data['devices'][0]['type'], 'host_5g')
        self.assertEqual(data['devices'][0]['macaddr'], '11-22-33-44-55-66')

    def test_firmware_logs_in_and_out(self):
        router = FakeRouter()
        code, data = self.run_cli(['firmware'], router)
        self.assertEqual(code, 0)
        self.assertEqual(data['model'], 'Archer C6U')
        self.assertEqual(router.calls, ['authorize', 'logout'])

    def test_unsupported_method_exits_2_and_logs_out(self):
        router = FakeRouter(get_ipv6_status=NotImplementedError())
        code, _ = self.run_cli(['ipv6'], router)
        self.assertEqual(code, 2)
        self.assertEqual(router.calls[-1], 'logout')
        code, _ = self.run_cli(['qos'], FakeRouter())  # method missing on this client
        self.assertEqual(code, 2)
        self.assertIn('not supported', self.stderr)

    def test_leases_falls_back_to_get_dhcp_leases(self):
        router = FakeRouter(get_dhcp_leases=[])
        code, data = self.run_cli(['leases'], router)
        self.assertEqual((code, data), (0, []))

    def test_bool_reader_is_wrapped(self):
        code, data = self.run_cli(['wps'], FakeRouter(wps_status=True))
        self.assertEqual(data, {'enabled': True})

    def test_toggle_show_and_set(self):
        router = FakeRouter(get_led_status=False, set_led_status=None)
        self.assertEqual(self.run_cli(['led'], router), (0, {'enabled': False}))
        self.assertEqual(self.run_cli(['led', 'on'], router), (0, {'enabled': True}))
        self.assertIn(('set_led_status', (True,), {}), router.calls)

    def test_set_only_toggle_needs_state(self):
        with self.assertRaises(SystemExit):
            self.run_cli(['dhcp-server'], FakeRouter())
        router = FakeRouter(set_ipv4_dhcps=None)
        self.assertEqual(self.run_cli(['dhcp-server', 'off'], router), (0, {'enabled': False}))

    def test_wifi(self):
        router = FakeRouter(set_wifi=None)
        code, _ = self.run_cli(['wifi', 'guest_2g', 'on'], router)
        self.assertEqual(code, 0)
        self.assertIn(('set_wifi', (Connection.GUEST_2G, True), {}), router.calls)

    def test_reservation_add_and_update(self):
        router = FakeRouter(add_ipv4_reservation=None, update_ipv4_reservation=None)
        self.assertEqual(self.run_cli(['reservation', 'add', 'AA-BB-CC-DD-EE-FF', '192.168.0.5',
                                       '--comment', 'nas'], router), (0, {'ok': True}))
        self.run_cli(['reservation', 'update', 'AA-BB-CC-DD-EE-FF', '--ip', '192.168.0.6', '--disable'], router)
        self.assertEqual(self.named_calls(router), [
            ('add_ipv4_reservation', ('AA-BB-CC-DD-EE-FF', '192.168.0.5'),
             {'comment': 'nas', 'enable': True, 'verify': True}),
            ('update_ipv4_reservation', ('AA-BB-CC-DD-EE-FF',),
             {'macaddr': None, 'ipaddr': '192.168.0.6', 'comment': None, 'enable': False, 'verify': True}),
        ])

    def test_port_forward_add(self):
        router = FakeRouter(add_ipv4_port_forward=None)
        self.run_cli(['port-forward', 'add', 'web', '8080', '80', '192.168.0.10', '--protocol', 'udp'], router)
        self.assertEqual(self.named_calls(router), [
            ('add_ipv4_port_forward', ('web', '8080', '80', '192.168.0.10'), {'protocol': 'UDP', 'enable': True})])

    def test_block(self):
        router = FakeRouter(block_device=None, unblock_device=None)
        self.run_cli(['block', 'add', 'AA-BB-CC-DD-EE-FF', '--name', 'tv'], router)
        self.run_cli(['block', 'remove', 'AA-BB-CC-DD-EE-FF'], router)
        self.assertEqual([c[0] for c in self.named_calls(router)], ['block_device', 'unblock_device'])

    def test_access_control(self):
        router = FakeRouter(get_access_control={'enable': True}, set_access_control=None)
        self.assertEqual(self.run_cli(['access-control'], router), (0, {'enable': True}))
        self.run_cli(['access-control', '--mode', 'whitelist'], router)
        self.assertIn(('set_access_control', (), {'enable': None, 'mode': 'whitelist'}), router.calls)

    def test_vpn(self):
        router = FakeRouter(get_vpn_status={'openvpn_enable': False}, set_vpn=None)
        self.assertEqual(self.run_cli(['vpn'], router), (0, {'openvpn_enable': False}))
        self.assertEqual(self.run_cli(['vpn', 'openvpn', 'on'], router), (0, {'vpn': 'openvpn', 'enabled': True}))
        self.assertIn(('set_vpn', (VPN.OPEN_VPN, True), {}), router.calls)
        with self.assertRaises(SystemExit):
            self.run_cli(['vpn', 'openvpn'], router)

    def test_sms_by_id(self):
        messages = [SMS(1, '+100', 'a', datetime(2026, 1, 1), True), SMS(2, '+200', 'b', datetime(2026, 1, 2), True)]
        router = FakeRouter(get_sms=messages, set_sms_read=None, delete_sms=None)
        code, data = self.run_cli(['sms', 'list'], router)
        self.assertEqual(data[1]['received_at'], '2026-01-02T00:00:00')
        self.run_cli(['sms', 'read', '2'], router)
        self.assertIn(('set_sms_read', (messages[1],), {}), router.calls)
        code, _ = self.run_cli(['sms', 'delete', '9'], router)
        self.assertEqual(code, 1)
        self.assertIn('SMS not found', self.stderr)

    def test_ussd(self):
        router = FakeRouter(send_ussd='Balance: 5')
        self.assertEqual(self.run_cli(['ussd', '*100#'], router), (0, {'response': 'Balance: 5'}))

    def test_wifi_off_period(self):
        router = FakeRouter(set_wifi_off_period=None, remove_wifi_off_period=None)
        self.run_cli(['wifi-off-period', '--start', '23', '--end', '7', '--days', 'mon,Tue'], router)
        self.run_cli(['wifi-off-period', '--remove'], router)
        self.assertEqual(self.named_calls(router), [
            ('set_wifi_off_period', (), {'start': 23, 'end': 7, 'days': ['mon', 'tue']}),
            ('remove_wifi_off_period', (), {}),
        ])
        with self.assertRaises(SystemExit):
            self.run_cli(['wifi-off-period', '--days', 'funday'], router)

    def test_reboot_schedule(self):
        router = FakeRouter(get_reboot_schedule={'enable': False}, set_reboot_schedule=None)
        self.assertEqual(self.run_cli(['reboot-schedule'], router), (0, {'enable': False}))
        self.run_cli(['reboot-schedule', 'on', '--time', '03:00'], router)
        self.assertIn(('set_reboot_schedule', (True,), {'time': '03:00', 'cycle': None, 'day': None}), router.calls)

    def test_reboot_requires_yes(self):
        with self.assertRaises(SystemExit):
            self.run_cli(['reboot'], FakeRouter(reboot=None))

    def test_password_comes_from_keyring(self):
        with patch('tplinkrouterc6u.cli.TplinkRouterProvider.get_client', return_value=FakeRouter()) as get_client, \
                patch('tplinkrouterc6u.cli.keyring.get_keyring', return_value=self.keyring), patch('sys.stdout'):
            cli_main(['-H', 'https://192.168.0.1/', 'firmware'])
        self.assertEqual(get_client.call_args.args[:3], ('https://192.168.0.1/', 'pw', 'admin'))

    def test_password_option_and_env_are_not_accepted(self):
        with self.assertRaises(SystemExit), patch('sys.stderr'):
            build_parser().parse_args(['-H', 'x', 'status', '-p', 'pw'])
        self.keyring.entries.clear()
        with patch.dict('os.environ', {'TPLINK_PASSWORD': 'pw'}), patch('sys.stdin') as stdin, \
                self.assertRaises(SystemExit) as ctx:
            stdin.isatty.return_value = False
            self.run_cli(['status'], FakeRouter())
        self.assertIn('login', str(ctx.exception))

    def test_missing_password_prompts_in_terminal(self):
        self.keyring.entries.clear()
        with patch('sys.stdin') as stdin, patch('tplinkrouterc6u.cli.getpass.getpass', return_value='typed'), \
                patch('tplinkrouterc6u.cli.TplinkRouterProvider.get_client', return_value=FakeRouter()) as get_client, \
                patch('tplinkrouterc6u.cli.keyring.get_keyring', return_value=self.keyring), \
                patch('sys.stdout'), patch('sys.stderr'):
            stdin.isatty.return_value = True
            cli_main(['-H', '192.168.0.1', 'firmware'])
        self.assertEqual(get_client.call_args.args[1], 'typed')
        self.assertEqual(self.keyring.entries, {})  # a prompted password is not saved

    def test_login_verifies_then_saves(self):
        self.keyring.entries.clear()
        router = FakeRouter()
        with patch('sys.stdin') as stdin, patch('tplinkrouterc6u.cli.getpass.getpass', return_value='secret'):
            stdin.isatty.return_value = True
            code, data = self.run_cli(['login', '-u', 'user'], router)
        self.assertEqual(code, 0)
        self.assertEqual(router.calls, ['authorize', 'logout'])
        self.assertEqual(self.keyring.entries, {('tplinkrouterc6u', 'user@192.168.0.1'): 'secret'})

    def test_login_does_not_save_a_wrong_password(self):
        self.keyring.entries.clear()
        router = FakeRouter()
        router.authorize = lambda: (_ for _ in ()).throw(ClientException('bad password'))
        with patch('sys.stdin') as stdin, patch('tplinkrouterc6u.cli.getpass.getpass', return_value='wrong'):
            stdin.isatty.return_value = True
            code, _ = self.run_cli(['login'], router)
        self.assertEqual(code, 1)
        self.assertEqual(self.keyring.entries, {})

    def test_forget(self):
        self.assertEqual(self.run_cli(['forget'], FakeRouter()), (0, {'deleted': 'admin@192.168.0.1'}))
        self.assertEqual(self.keyring.entries, {})
        self.assertEqual(self.run_cli(['forget'], FakeRouter())[0], 1)

    def test_insecure_keyring_is_refused(self):
        self.keyring = PlaintextKeyring({('tplinkrouterc6u', 'admin@192.168.0.1'): 'pw'})
        with self.assertRaises(SystemExit) as ctx:
            self.run_cli(['status'], FakeRouter())
        self.assertIn('no secure OS keyring', str(ctx.exception))

    def test_host_defaults_to_192_168_0_1(self):
        with patch.dict('os.environ', {}, clear=True):
            self.assertEqual(build_parser().parse_args(['status']).host, 'http://192.168.0.1')
        with patch.dict('os.environ', {'TPLINK_HOST': 'http://192.168.1.1'}):
            self.assertEqual(build_parser().parse_args(['status']).host, 'http://192.168.1.1')
        self.assertEqual(build_parser().parse_args(['-H', '10.0.0.1', 'status']).host, '10.0.0.1')

    def test_every_referenced_method_exists_in_some_client(self):
        source = '\n'.join(p.read_text() for p in Path(__file__).parent.parent.glob('tplinkrouterc6u/client*/**/*.py'))
        source += Path(__file__).parent.parent.joinpath('tplinkrouterc6u/client_abstract.py').read_text()
        defined = set(re.findall(r'def (\w+)\(', source))
        names = []
        for _, _, methods in READ_COMMANDS:
            names += [methods] if isinstance(methods, str) else list(methods)
        for _, _, getters, setters in TOGGLE_COMMANDS:
            for m in (getters, setters):
                if m is not None:
                    names += [m] if isinstance(m, str) else list(m)
        self.assertEqual([n for n in names if n not in defined], [])

    def test_every_command_documented_in_readme(self):
        readme = Path(__file__).parent.parent.joinpath('README.md').read_text()
        commands = build_parser()._subparsers._group_actions[0].choices
        self.assertEqual([c for c in commands if '`{}'.format(c) not in readme], [])


if __name__ == '__main__':
    main()
