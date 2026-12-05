import json
from ipaddress import IPv4Address
from unittest import TestCase, main
from unittest.mock import patch

from macaddress import EUI48

from tplinkrouterc6u import Connection, Device, Firmware, Status
from tplinkrouterc6u.cli import main as cli_main, to_jsonable


class FakeRouter:
    def __init__(self):
        self.calls = []

    def authorize(self):
        self.calls.append('authorize')

    def logout(self):
        self.calls.append('logout')

    def get_firmware(self):
        return Firmware('1.0', 'Archer C6U', '1.2.3')

    def set_wifi(self, wifi, enable):
        self.calls.append(('set_wifi', wifi, enable))

    def get_ipv6_status(self):
        raise NotImplementedError()


class TestCli(TestCase):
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
        json.dumps(data)

    def _run(self, argv, router):
        with patch('tplinkrouterc6u.cli.TplinkRouterProvider.get_client', return_value=router), \
                patch('sys.stdout') as out:
            code = cli_main(['-H', '192.168.0.1'] + argv + ['-p', 'pw'])
        printed = ''.join(c.args[0] for c in out.write.call_args_list)
        return code, printed

    def test_firmware_logs_in_and_out(self):
        router = FakeRouter()
        code, printed = self._run(['firmware'], router)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(printed)['model'], 'Archer C6U')
        self.assertEqual(router.calls, ['authorize', 'logout'])

    def test_wifi(self):
        router = FakeRouter()
        code, _ = self._run(['wifi', 'guest_2g', 'on'], router)
        self.assertEqual(code, 0)
        self.assertIn(('set_wifi', Connection.GUEST_2G, True), router.calls)

    def test_not_implemented(self):
        router = FakeRouter()
        with patch('sys.stderr'):
            code, _ = self._run(['ipv6'], router)
        self.assertEqual(code, 2)
        self.assertEqual(router.calls, ['authorize', 'logout'])

    def test_reboot_requires_yes(self):
        with self.assertRaises(SystemExit):
            self._run(['reboot'], FakeRouter())


if __name__ == '__main__':
    main()
