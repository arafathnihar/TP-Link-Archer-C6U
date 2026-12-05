"""Command-line interface for tplinkrouterc6u.

Run with ``uvx tplinkrouterc6u --help`` or install with
``uv tool install tplinkrouterc6u``.
"""
from __future__ import annotations

import argparse
import dataclasses
import getpass
import json
import logging
import os
import sys
from datetime import date, datetime, time, timedelta
from enum import Enum
from ipaddress import IPv4Address, IPv6Address
from importlib.metadata import PackageNotFoundError, version
from typing import Any, Callable, Sequence

import keyring
from keyring.errors import KeyringError, PasswordDeleteError
from macaddress import EUI48
from requests.exceptions import RequestException

from tplinkrouterc6u.client.c1200 import TplinkC1200Router
from tplinkrouterc6u.client_abstract import AbstractRouter
from tplinkrouterc6u.common.exception import ClientException
from tplinkrouterc6u.common.package_enum import Connection, VPN
from tplinkrouterc6u.discovery import DetectionError
from tplinkrouterc6u.provider import TplinkRouterProvider

PROG = 'tplinkrouterc6u'
KEYRING_SERVICE = PROG
DEFAULT_HOST = 'http://192.168.0.1'
ON_OFF = ('on', 'off')
VPN_TYPES = {'openvpn': VPN.OPEN_VPN, 'pptp': VPN.PPTP_VPN, 'ipsec': VPN.IPSEC}
WIFI_CONNECTIONS = [c.value for c in Connection if c not in (Connection.WIRED, Connection.UNKNOWN)]
WIFI_DAYS = ('sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat')

Action = Callable[[AbstractRouter, argparse.Namespace], Any]


def _version() -> str:
    try:
        return version(PROG)
    except PackageNotFoundError:
        return 'unknown'


# --- output -----------------------------------------------------------------

def to_jsonable(value: Any) -> Any:
    """Convert library dataclasses (with ``_private`` fields behind properties) to plain JSON values."""
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        result = {}
        for f in dataclasses.fields(value):
            name = f.name
            if name.startswith('_'):
                public = name[1:]
                if isinstance(getattr(type(value), public, None), property):
                    result[public] = to_jsonable(getattr(value, public))
                    continue
            result[name] = to_jsonable(getattr(value, name))
        return result
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, (EUI48, IPv4Address, IPv6Address)):
        return str(value)
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if isinstance(value, timedelta):
        return value.total_seconds()
    if isinstance(value, (list, tuple, set)):
        return [to_jsonable(v) for v in value]
    if isinstance(value, dict):
        return {str(k): to_jsonable(v) for k, v in value.items()}
    if isinstance(value, bytes):
        return value.hex()
    return value


def _print(value: Any) -> None:
    print(json.dumps(to_jsonable(value), indent=2, ensure_ascii=False, default=str))


# --- router session -----------------------------------------------------------

def _keyring_account(host: str, username: str) -> str:
    """Keyring account for a router: ``user@host`` with the scheme and trailing slash dropped."""
    for scheme in ('http://', 'https://'):
        if host.startswith(scheme):
            host = host[len(scheme):]
    return '{}@{}'.format(username, host.rstrip('/'))


def _insecure_backends(backend) -> list[str]:
    """Names of keyring backends that would leave the password unencrypted or not store it at all."""
    backends = getattr(backend, 'backends', None)
    if backends is not None:  # ChainerBackend: check every backend it would use
        return [name for b in backends for name in _insecure_backends(b)]
    name = '{}.{}'.format(type(backend).__module__, type(backend).__name__)
    insecure = (name.startswith(('keyring.backends.fail', 'keyring.backends.null'))
                or 'plaintext' in name.lower())
    return [name] if insecure else []


def _secure_keyring():
    backend = keyring.get_keyring()
    bad = _insecure_backends(backend)
    if bad or getattr(backend, 'backends', None) == []:
        raise SystemExit('error: no secure OS keyring is available (found {}). Install and unlock one '
                         '(GNOME Keyring / KWallet on Linux, Keychain on macOS, Credential Manager on '
                         'Windows).'.format(', '.join(bad) or 'none'))
    return backend


def _prompt_password(prompt: str = 'Router password: ') -> str:
    if not sys.stdin.isatty():
        raise SystemExit('error: no password saved for this router; run `{} login` in a terminal'.format(PROG))
    password = getpass.getpass(prompt)
    if not password:
        raise SystemExit('error: empty password')
    return password


def _resolve_password(args: argparse.Namespace) -> str:
    """Password from the OS keyring, otherwise a hidden prompt; never from argv or the environment."""
    password = _secure_keyring().get_password(KEYRING_SERVICE, _keyring_account(args.host, args.username))
    if password is not None:
        return password
    password = _prompt_password()
    print('tip: run `{} login` to save it in the OS keyring'.format(PROG), file=sys.stderr)
    return password


def _make_router(args: argparse.Namespace, logger: logging.Logger | None,
                 password: str | None = None) -> tuple[AbstractRouter, bool]:
    """Return (router, already_authorized)."""
    if password is None:
        password = _resolve_password(args)
    verify_ssl = not args.insecure
    if args.client:
        cls = TplinkRouterProvider.get_clients().get(args.client)
        if cls is None:
            raise SystemExit('error: unknown client {!r}; see `{} clients`'.format(args.client, PROG))
        return cls(args.host, password, args.username, logger, verify_ssl, args.timeout), False
    if args.safe:
        router = TplinkRouterProvider.get_client_safe(
            args.host, password, args.username, logger, verify_ssl, args.timeout)
        return router, True
    router = TplinkRouterProvider.get_client(args.host, password, args.username, logger, verify_ssl, args.timeout)
    # get_client() returns TplinkC1200Router only after a successful login; every other client still needs one
    return router, type(router) is TplinkC1200Router


def _cmd_login(args, logger):
    backend = _secure_keyring()
    account = _keyring_account(args.host, args.username)
    password = _prompt_password('Router password for {}: '.format(account))
    if not args.no_verify:
        router, authorized = _make_router(args, logger, password)
        if not authorized:
            router.authorize()
        try:
            router.logout()
        except Exception:
            pass
    backend.set_password(KEYRING_SERVICE, account, password)
    return {'saved': account, 'keyring': type(backend).__name__, 'verified': not args.no_verify}


def _cmd_forget(args, logger):
    account = _keyring_account(args.host, args.username)
    try:
        _secure_keyring().delete_password(KEYRING_SERVICE, account)
    except PasswordDeleteError:
        raise ClientException('no saved password for {}'.format(account))
    return {'deleted': account}


def _with_router(action: Action):
    def run(args: argparse.Namespace, logger: logging.Logger | None) -> Any:
        router, authorized = _make_router(args, logger)
        if logger is not None:
            logger.info('Using client %s', type(router).__name__)
        if not authorized:
            router.authorize()
        try:
            return action(router, args)
        finally:
            try:
                router.logout()
            except Exception as e:  # logout failures must not hide the result
                if logger is not None:
                    logger.debug('logout failed: %s', e)
    return run


def _call(router: AbstractRouter, names: str | Sequence[str], *args, **kwargs) -> Any:
    """Call the first of ``names`` the client has; NotImplementedError when it has none."""
    if isinstance(names, str):
        names = (names,)
    for name in names:
        method = getattr(router, name, None)
        if callable(method):
            return method(*args, **kwargs)
    raise NotImplementedError(names[0])


def _done(result: Any) -> Any:
    return {'ok': True} if result is None else result


# --- action factories ----------------------------------------------------------

def _get(names: str | Sequence[str]) -> Action:
    def action(router, args):
        value = _call(router, names)
        return {'enabled': value} if value is None or isinstance(value, bool) else value
    return action


def _toggle(getters: str | Sequence[str] | None, setters: str | Sequence[str]) -> Action:
    """``X`` shows the state (when there is a getter), ``X on|off`` changes it."""
    def action(router, args):
        if args.state is None:
            if getters is None:
                raise SystemExit('error: give on or off')
            return _get(getters)(router, args)
        enable = args.state == 'on'
        _call(router, setters, enable)
        return {'enabled': enable}
    return action


def _state_arg(required: bool) -> Callable[[argparse.ArgumentParser], None]:
    def add(p: argparse.ArgumentParser) -> None:
        if required:
            p.add_argument('state', choices=ON_OFF)
        else:
            p.add_argument('state', choices=ON_OFF, nargs='?', help='omit to show the current state')
    return add


def _enable_flags(p: argparse.ArgumentParser) -> None:
    g = p.add_mutually_exclusive_group()
    g.add_argument('--enable', dest='enable', action='store_const', const=True, default=None)
    g.add_argument('--disable', dest='enable', action='store_const', const=False)


# --- commands that need special handling ----------------------------------------

def _cmd_discover(args, logger):
    return TplinkRouterProvider.discover(args.host, not args.insecure, args.timeout)


def _cmd_clients(args, logger):
    return sorted(TplinkRouterProvider.get_clients())


def _cmd_detect(router, args):
    return {'client': type(router).__name__, 'firmware': router.get_firmware()}


def _cmd_wifi(router, args):
    enable = args.state == 'on'
    router.set_wifi(Connection(args.connection), enable)
    return {'connection': args.connection, 'enabled': enable}


def _cmd_wifi_info(router, args):
    return _call(router, 'get_wifi', Connection(args.connection))


def _cmd_reboot(router, args):
    if not args.yes:
        raise SystemExit('error: reboot requires --yes')
    router.reboot()
    return {'rebooted': True}


def _cmd_reservation_add(router, args):
    return _done(_call(router, 'add_ipv4_reservation', args.mac, args.ip, comment=args.comment,
                       enable=not args.disable, verify=not args.no_verify))


def _cmd_reservation_update(router, args):
    return _done(_call(router, 'update_ipv4_reservation', args.old_mac, macaddr=args.mac, ipaddr=args.ip,
                       comment=args.comment, enable=args.enable, verify=not args.no_verify))


def _cmd_reservation_delete(router, args):
    return _done(_call(router, 'delete_ipv4_reservation', args.mac, verify=not args.no_verify))


def _cmd_port_forward_add(router, args):
    return _done(_call(router, 'add_ipv4_port_forward', args.name, args.external_port, args.internal_port,
                       args.ip, protocol=args.protocol, enable=not args.disable))


def _cmd_port_forward_update(router, args):
    return _done(_call(router, 'update_ipv4_port_forward', args.name, new_name=args.new_name,
                       external_port=args.external_port, internal_port=args.internal_port,
                       ipaddr=args.ip, protocol=args.protocol, enable=args.enable))


def _cmd_access_control(router, args):
    if args.state is None and args.mode is None:
        return _call(router, 'get_access_control')
    enable = None if args.state is None else args.state == 'on'
    return _done(_call(router, 'set_access_control', enable=enable, mode=args.mode))


def _cmd_vpn(router, args):
    if args.type is None and args.state is None:
        return _call(router, 'get_vpn_status')
    if args.type is None or args.state is None:
        raise SystemExit('error: give both a VPN type and on/off, e.g. `vpn openvpn on`')
    enable = args.state == 'on'
    _call(router, 'set_vpn', VPN_TYPES[args.type], enable)
    return {'vpn': args.type, 'enabled': enable}


def _cmd_vpn_client_server(router, args):
    enable = args.state == 'on'
    _call(router, 'set_vpn_client_server', args.server_id, enable)
    return {'server_id': args.server_id, 'enabled': enable}


def _cmd_vpn_client_device(router, args):
    enable = args.state == 'on'
    _call(router, 'set_vpn_client_device', args.mac, enable)
    return {'mac': args.mac, 'enabled': enable}


def _cmd_reboot_schedule(router, args):
    if args.state is None:
        if args.time or args.cycle or args.day:
            raise SystemExit('error: give on or off with --time/--cycle/--day')
        return _call(router, 'get_reboot_schedule')
    return _done(_call(router, 'set_reboot_schedule', args.state == 'on',
                       time=args.time, cycle=args.cycle, day=args.day))


def _days(value: str) -> list[str]:
    if value in ('', 'every', 'eve', 'all'):
        return []
    days = [d.strip().lower() for d in value.split(',') if d.strip()]
    unknown = [d for d in days if d not in WIFI_DAYS]
    if unknown:
        raise argparse.ArgumentTypeError('unknown day(s) {}; use {}'.format(', '.join(unknown), ','.join(WIFI_DAYS)))
    return days


def _cmd_wifi_off_period(router, args):
    if args.remove:
        if args.start is not None or args.end is not None or args.days is not None:
            raise SystemExit('error: --remove takes no other options')
        return _done(_call(router, 'remove_wifi_off_period'))
    if args.start is None and args.end is None and args.days is None:
        raise SystemExit('error: give --start, --end and/or --days, or --remove')
    return _done(_call(router, 'set_wifi_off_period', start=args.start, end=args.end, days=args.days))


def _cmd_speed_test(router, args):
    if args.action == 'start':
        return _done(_call(router, 'start_speed_test'))
    return _call(router, 'get_speed_test')


def _cmd_pppoe(router, args):
    return _done(_call(router, 'pppoe_connect' if args.action == 'connect' else 'pppoe_disconnect'))


def _find_sms(router, sms_id: int):
    for sms in _call(router, 'get_sms'):
        if sms.id == sms_id:
            return sms
    raise ClientException('SMS not found: id {}'.format(sms_id))


def _cmd_sms_read(router, args):
    return _done(_call(router, 'set_sms_read', _find_sms(router, args.id)))


def _cmd_sms_delete(router, args):
    return _done(_call(router, 'delete_sms', _find_sms(router, args.id)))


def _cmd_sms_send(router, args):
    return _done(_call(router, 'send_sms', args.number, args.message))


def _cmd_ussd(router, args):
    return {'response': _call(router, 'send_ussd', args.ussd_command)}


# --- parser -----------------------------------------------------------------------

def _add_connection_args(p: argparse.ArgumentParser) -> None:
    p.add_argument('--username', '-u', default=os.environ.get('TPLINK_USERNAME', 'admin'),
                   help='router username (default: $TPLINK_USERNAME or admin)')
    sel = p.add_mutually_exclusive_group()
    sel.add_argument('--client', '-c', help='use this client class instead of auto-detection (see `clients`)')
    sel.add_argument('--safe', action='store_true',
                     help='passive fingerprint, then a single login attempt (get_client_safe)')


def _add(sub, name: str, help_text: str, action: Action,
         args_fn: Callable[[argparse.ArgumentParser], None] | None = None) -> argparse.ArgumentParser:
    p = sub.add_parser(name, help=help_text, description=help_text)
    if args_fn is not None:
        args_fn(p)
    _add_connection_args(p)
    p.set_defaults(func=_with_router(action), needs_host=True)
    return p


def _group(sub, name: str, help_text: str):
    p = sub.add_parser(name, help=help_text, description=help_text)
    return p.add_subparsers(dest='action', required=True, metavar='ACTION')


# Read-only commands: (name, help, method name(s) tried in order)
READ_COMMANDS = [
    ('firmware', 'firmware info', 'get_firmware'),
    ('status', 'status and connected devices', 'get_status'),
    ('ipv4', 'IPv4 status', 'get_ipv4_status'),
    ('ipv6', 'IPv6 status', 'get_ipv6_status'),
    ('leases', 'IPv4 DHCP leases', ('get_ipv4_dhcp_leases', 'get_dhcp_leases')),
    ('mesh-nodes', 'mesh nodes', 'get_mesh_nodes'),
    ('mesh-clients', 'clients per mesh access point', 'get_mesh_clients'),
    ('connected-devices', 'connected devices (WDR)', 'get_clients'),
    ('clients-per-band', 'number of clients per band', 'get_clients_per_band'),
    ('wifi-networks', 'Wi-Fi network settings', 'get_wifi_networks'),
    ('guest-access', 'guest network access settings', 'guest_network_access'),
    ('wps', 'WPS state', 'wps_status'),
    ('wan-speed', 'current WAN throughput', 'get_wan_speed'),
    ('wan-port-speed', 'WAN port link speed', 'get_wan_port_speed'),
    ('ports', 'Ethernet port status', 'get_port_status'),
    ('port-modes', 'Ethernet port modes', 'get_port_modes'),
    ('daily-traffic', 'daily traffic statistics', 'get_daily_traffic'),
    ('qos', 'QoS settings', 'get_qos'),
    ('nat-boost', 'NAT boost state', 'nat_boost_status'),
    ('security', 'security (firewall) settings', 'get_security_settings'),
    ('homecare', 'HomeCare status', 'get_homecare_status'),
    ('blocked-threats', 'threats blocked by HomeCare antivirus', 'get_blocked_threats'),
    ('ip-mac-binding', 'IP & MAC binding', 'get_ip_mac_binding'),
    ('vpn-server', 'VPN server settings', 'get_vpn_server_settings'),
    ('time', 'router time settings', 'get_router_time'),
    ('system-log', 'system log', 'get_system_log'),
    ('firmware-update', 'online firmware update info', 'get_firmware_update'),
    ('usb-storage', 'USB storage devices', 'get_usb_storage'),
    ('usb-sharing', 'USB sharing settings', 'get_usb_sharing'),
    ('print-server', 'print server state', 'print_server_status'),
    ('lte', 'LTE status', 'get_lte_status'),
    ('lte-cells', 'LTE serving cells', 'get_lte_serving_cells'),
    ('dsl', 'DSL status', 'get_dsl_status'),
    ('repeater', 'range extender status', 'get_repeater_status'),
    ('switch-info', 'switch device info (SG108E)', 'device_info'),
    ('switch-ip', 'switch IP settings (SG108E)', 'ip_settings'),
    ('switch-ports', 'switch port settings (SG108E)', 'port_settings'),
    ('switch-port-stats', 'switch port statistics (SG108E)', 'port_stats'),
]

# On/off commands: (name, help, getter(s) or None, setter(s))
TOGGLE_COMMANDS = [
    ('led', 'LED state', ('led_status', 'get_led_status'), ('set_led', 'set_led_status')),
    ('led-night-mode', 'LED night mode', 'led_night_mode_status', 'set_led_night_mode'),
    ('smart-connect', 'Smart Connect (band steering)', 'smart_connect_status', 'set_smart_connect'),
    ('traffic-monitor', 'Traffic Monitor', 'traffic_monitor_status', 'set_traffic_monitor'),
    ('device-isolation', 'device isolation (IoT security)', 'get_device_isolation', 'set_device_isolation'),
    ('vpn-client', 'VPN client', 'get_vpn_client_status', 'set_vpn_client'),
    ('wifi-schedule', 'Wi-Fi schedule (see also wifi-off-period)', 'wifi_schedule_status', 'set_wifi_schedule'),
    ('dhcp-server', 'turn the DHCP server on or off', None, 'set_ipv4_dhcps'),
    ('ewan', 'connect or disconnect Ethernet WAN', None, 'set_ewan_connect'),
]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=PROG, description='TP-Link / Mercusys router command-line client.')
    parser.add_argument('--version', action='version', version='%(prog)s ' + _version())
    parser.add_argument('--host', '-H', default=os.environ.get('TPLINK_HOST', DEFAULT_HOST),
                        help='router URL or IP (default: $TPLINK_HOST, otherwise {})'.format(DEFAULT_HOST))
    parser.add_argument('--insecure', '-k', action='store_true', help='do not verify the HTTPS certificate')
    parser.add_argument('--timeout', type=int, default=30, help='request timeout in seconds (default: 30)')
    parser.add_argument('--verbose', '-v', action='count', default=0, help='log progress (-vv for debug)')
    sub = parser.add_subparsers(dest='command', required=True, metavar='COMMAND')

    p = sub.add_parser('clients', help='list available client classes')
    p.set_defaults(func=_cmd_clients, needs_host=False)
    p = sub.add_parser('discover', help='fingerprint the router without logging in')
    p.set_defaults(func=_cmd_discover, needs_host=True)

    p = sub.add_parser('login', help='check the router password and save it in the OS keyring',
                       description='Prompt for the router password, check it with one login, then save it in '
                                   'the OS keyring for this host and username.')
    _add_connection_args(p)
    p.add_argument('--no-verify', action='store_true', help='save without logging in to the router first')
    p.set_defaults(func=_cmd_login, needs_host=True)
    p = sub.add_parser('forget', help='delete the saved password from the OS keyring')
    p.add_argument('--username', '-u', default=os.environ.get('TPLINK_USERNAME', 'admin'),
                   help='router username (default: $TPLINK_USERNAME or admin)')
    p.set_defaults(func=_cmd_forget, needs_host=True)

    _add(sub, 'detect', 'log in and show the chosen client and firmware', _cmd_detect)
    for name, help_text, method in READ_COMMANDS:
        _add(sub, name, 'show ' + help_text, _get(method))
    for name, help_text, getter, setter in TOGGLE_COMMANDS:
        _add(sub, name, help_text + ('' if getter is None else ': show, or turn on/off'),
             _toggle(getter, setter), _state_arg(required=getter is None))

    def wifi_args(p):
        p.add_argument('connection', choices=WIFI_CONNECTIONS)
        p.add_argument('state', choices=ON_OFF)
    _add(sub, 'wifi', 'turn a Wi-Fi network on or off', _cmd_wifi, wifi_args)
    _add(sub, 'wifi-info', 'show settings of one Wi-Fi network', _cmd_wifi_info,
         lambda p: p.add_argument('connection', choices=WIFI_CONNECTIONS))

    def off_period_args(p):
        p.add_argument('--start', type=int, help='hour the Wi-Fi turns off (0-24)')
        p.add_argument('--end', type=int, help='hour the Wi-Fi turns back on (0-24)')
        p.add_argument('--days', type=_days, help='comma-separated days (sun,mon,...) or "every"')
        p.add_argument('--remove', action='store_true', help='remove the first off period')
    _add(sub, 'wifi-off-period', 'change or remove the first Wi-Fi off period', _cmd_wifi_off_period,
         off_period_args)

    def reboot_args(p):
        p.add_argument('--yes', '-y', action='store_true', help='confirm the reboot')
    _add(sub, 'reboot', 'reboot the router', _cmd_reboot, reboot_args)

    def reboot_schedule_args(p):
        p.add_argument('state', choices=ON_OFF, nargs='?', help='omit to show the current schedule')
        p.add_argument('--time', help='time of day, e.g. 03:00')
        p.add_argument('--cycle', help='day, week or month')
        p.add_argument('--day', help='day for a weekly cycle, e.g. mon')
    _add(sub, 'reboot-schedule', 'reboot schedule: show, or turn on/off', _cmd_reboot_schedule,
         reboot_schedule_args)

    _add(sub, 'speed-test', 'show the last speed test, or start one', _cmd_speed_test,
         lambda p: p.add_argument('action', nargs='?', choices=['start']))
    _add(sub, 'pppoe', 'connect or disconnect PPPoE (XDR)', _cmd_pppoe,
         lambda p: p.add_argument('action', choices=['connect', 'disconnect']))

    # IPv4 reservations
    g = _group(sub, 'reservation', 'IPv4 DHCP address reservations')
    _add(g, 'list', 'list reservations', _get('get_ipv4_reservations'))
    _add(g, 'info', 'show reservations with DHCP pool info', _get('get_ipv4_reservations_info'))

    def reservation_add_args(p):
        p.add_argument('mac')
        p.add_argument('ip')
        p.add_argument('--comment', default='')
        p.add_argument('--disable', action='store_true', help='add the reservation disabled')
        p.add_argument('--no-verify', action='store_true', help='do not re-read to confirm')
    _add(g, 'add', 'add a reservation', _cmd_reservation_add, reservation_add_args)

    def reservation_update_args(p):
        p.add_argument('old_mac', metavar='MAC', help='current MAC of the reservation')
        p.add_argument('--mac', help='new MAC')
        p.add_argument('--ip', help='new IP address')
        p.add_argument('--comment')
        _enable_flags(p)
        p.add_argument('--no-verify', action='store_true', help='do not re-read to confirm')
    _add(g, 'update', 'update a reservation', _cmd_reservation_update, reservation_update_args)

    def reservation_delete_args(p):
        p.add_argument('mac')
        p.add_argument('--no-verify', action='store_true', help='do not re-read to confirm')
    _add(g, 'delete', 'delete a reservation', _cmd_reservation_delete, reservation_delete_args)

    # Port forwarding
    g = _group(sub, 'port-forward', 'IPv4 port forwarding (virtual servers)')
    _add(g, 'list', 'list rules', _get('get_ipv4_port_forwards'))

    def port_forward_add_args(p):
        p.add_argument('name')
        p.add_argument('external_port', help='port or start-end range')
        p.add_argument('internal_port')
        p.add_argument('ip', help='internal IP address')
        p.add_argument('--protocol', default='TCP', type=str.upper, choices=['TCP', 'UDP', 'ALL'])
        p.add_argument('--disable', action='store_true', help='add the rule disabled')
    _add(g, 'add', 'add a rule', _cmd_port_forward_add, port_forward_add_args)

    def port_forward_update_args(p):
        p.add_argument('name', help='current rule name')
        p.add_argument('--new-name')
        p.add_argument('--external-port')
        p.add_argument('--internal-port')
        p.add_argument('--ip')
        p.add_argument('--protocol', type=str.upper, choices=['TCP', 'UDP', 'ALL'])
        _enable_flags(p)
    _add(g, 'update', 'update a rule', _cmd_port_forward_update, port_forward_update_args)
    _add(g, 'delete', 'delete a rule', lambda r, a: _done(_call(r, 'delete_ipv4_port_forward', a.name)),
         lambda p: p.add_argument('name'))

    # Access control / blocking
    def access_control_args(p):
        p.add_argument('state', choices=ON_OFF, nargs='?', help='omit (with no --mode) to show')
        p.add_argument('--mode', choices=['blacklist', 'whitelist'])
    _add(sub, 'access-control', 'access control: show, or turn on/off and set the mode', _cmd_access_control,
         access_control_args)
    g = _group(sub, 'block', 'blocked devices (access control blacklist)')
    _add(g, 'list', 'list blocked devices', _get('get_blocked_devices'))

    def block_add_args(p):
        p.add_argument('mac')
        p.add_argument('--name', default='')
    _add(g, 'add', 'block a device', lambda r, a: _done(_call(r, 'block_device', a.mac, a.name)), block_add_args)
    _add(g, 'remove', 'unblock a device', lambda r, a: _done(_call(r, 'unblock_device', a.mac)),
         lambda p: p.add_argument('mac'))

    # VPN
    def vpn_args(p):
        p.add_argument('type', nargs='?', choices=sorted(VPN_TYPES), help='omit to show the VPN status')
        p.add_argument('state', nargs='?', choices=ON_OFF)
    _add(sub, 'vpn', 'VPN server status, or turn a VPN type on/off', _cmd_vpn, vpn_args)

    def vpn_client_server_args(p):
        p.add_argument('server_id')
        p.add_argument('state', choices=ON_OFF)
    _add(sub, 'vpn-client-server', 'turn a VPN client server profile on or off', _cmd_vpn_client_server,
         vpn_client_server_args)

    def vpn_client_device_args(p):
        p.add_argument('mac')
        p.add_argument('state', choices=ON_OFF)
    _add(sub, 'vpn-client-device', 'route a device through the VPN client or not', _cmd_vpn_client_device,
         vpn_client_device_args)

    # SMS / USSD
    g = _group(sub, 'sms', 'SMS messages (LTE routers)')
    _add(g, 'list', 'list received messages', _get('get_sms'))

    def sms_send_args(p):
        p.add_argument('number')
        p.add_argument('message')
    _add(g, 'send', 'send a message', _cmd_sms_send, sms_send_args)
    _add(g, 'read', 'mark a message as read', _cmd_sms_read, lambda p: p.add_argument('id', type=int))
    _add(g, 'delete', 'delete a message', _cmd_sms_delete, lambda p: p.add_argument('id', type=int))
    _add(sub, 'ussd', 'send a USSD code, e.g. *100#', _cmd_ussd,
         lambda p: p.add_argument('ussd_command', metavar='CODE'))

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    logger = None
    if args.verbose:
        logging.basicConfig(level=logging.DEBUG if args.verbose > 1 else logging.INFO,
                            format='%(levelname)s %(name)s: %(message)s', stream=sys.stderr)
        logger = logging.getLogger(PROG)

    if 'TPLINK_PASSWORD' in os.environ:
        print('warning: TPLINK_PASSWORD is ignored; the password comes only from the OS keyring '
              '(`{} login`) or a prompt'.format(PROG), file=sys.stderr)
    if args.needs_host and not args.host:
        parser.error('--host is empty (check TPLINK_HOST)')

    command = ' '.join(filter(None, [args.command, getattr(args, 'action', None)]))
    try:
        result = args.func(args, logger)
    except NotImplementedError:
        print('error: `{}` is not supported by this router client'.format(command), file=sys.stderr)
        return 2
    except (ClientException, DetectionError, RequestException, KeyringError, ValueError) as e:
        print('error: {}'.format(e), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    _print(result)
    return 0


if __name__ == '__main__':
    sys.exit(main())
