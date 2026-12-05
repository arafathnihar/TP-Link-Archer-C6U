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
from typing import Any, Callable

from macaddress import EUI48
from requests.exceptions import RequestException

from tplinkrouterc6u.client.c1200 import TplinkC1200Router
from tplinkrouterc6u.client_abstract import AbstractRouter
from tplinkrouterc6u.common.exception import ClientException
from tplinkrouterc6u.common.package_enum import Connection
from tplinkrouterc6u.discovery import DetectionError
from tplinkrouterc6u.provider import TplinkRouterProvider

PROG = 'tplinkrouterc6u'


def _version() -> str:
    try:
        return version(PROG)
    except PackageNotFoundError:
        return 'unknown'


def to_jsonable(value: Any) -> Any:
    """Convert library dataclasses (with ``_private`` fields behind properties) to plain JSON values."""
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        result = {}
        for f in dataclasses.fields(value):
            name = f.name
            if name.startswith('_'):
                public = name[1:]
                attr = getattr(type(value), public, None)
                if isinstance(attr, property):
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


def _resolve_password(args: argparse.Namespace) -> str:
    if args.password is not None:
        return args.password
    env = os.environ.get('TPLINK_PASSWORD')
    if env:
        return env
    if sys.stdin.isatty():
        return getpass.getpass('Router password: ')
    raise SystemExit('error: no password given (use --password, TPLINK_PASSWORD or an interactive terminal)')


def _make_router(args: argparse.Namespace, logger: logging.Logger | None) -> tuple[AbstractRouter, bool]:
    """Return (router, already_authorized)."""
    password = _resolve_password(args)
    verify_ssl = not args.insecure
    if args.client:
        clients = TplinkRouterProvider.get_clients()
        cls = clients.get(args.client)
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


def _with_router(action: Callable[[AbstractRouter, argparse.Namespace], Any]):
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


def _cmd_discover(args: argparse.Namespace, logger: logging.Logger | None) -> Any:
    return TplinkRouterProvider.discover(args.host, not args.insecure, args.timeout)


def _cmd_clients(args: argparse.Namespace, logger: logging.Logger | None) -> Any:
    return sorted(TplinkRouterProvider.get_clients())


def _cmd_detect(router: AbstractRouter, args: argparse.Namespace) -> Any:
    return {'client': type(router).__name__, 'firmware': router.get_firmware()}


def _cmd_wifi(router: AbstractRouter, args: argparse.Namespace) -> Any:
    enable = args.state == 'on'
    router.set_wifi(Connection(args.connection), enable)
    return {'connection': args.connection, 'enabled': enable}


def _cmd_reboot(router: AbstractRouter, args: argparse.Namespace) -> Any:
    if not args.yes:
        raise SystemExit('error: reboot requires --yes')
    router.reboot()
    return {'rebooted': True}


def _simple(method: str) -> Callable[[AbstractRouter, argparse.Namespace], Any]:
    return lambda router, args: getattr(router, method)()


def _add_connection_args(p: argparse.ArgumentParser) -> None:
    p.add_argument('--password', '-p', help='local router password (default: $TPLINK_PASSWORD or prompt)')
    p.add_argument('--username', '-u', default=os.environ.get('TPLINK_USERNAME', 'admin'),
                   help='router username (default: $TPLINK_USERNAME or admin)')
    sel = p.add_mutually_exclusive_group()
    sel.add_argument('--client', '-c', help='use this client class instead of auto-detection (see `clients`)')
    sel.add_argument('--safe', action='store_true',
                     help='passive fingerprint, then a single login attempt (get_client_safe)')


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=PROG, description='TP-Link / Mercusys router command-line client.')
    parser.add_argument('--version', action='version', version='%(prog)s ' + _version())
    parser.add_argument('--host', '-H', default=os.environ.get('TPLINK_HOST'),
                        help='router URL or IP, e.g. http://192.168.0.1 (default: $TPLINK_HOST)')
    parser.add_argument('--insecure', '-k', action='store_true', help='do not verify the HTTPS certificate')
    parser.add_argument('--timeout', type=int, default=30, help='request timeout in seconds (default: 30)')
    parser.add_argument('--verbose', '-v', action='count', default=0, help='log progress (-vv for debug)')
    sub = parser.add_subparsers(dest='command', required=True, metavar='COMMAND')

    p = sub.add_parser('clients', help='list available client classes')
    p.set_defaults(func=_cmd_clients, needs_host=False)

    p = sub.add_parser('discover', help='fingerprint the router without logging in')
    p.set_defaults(func=_cmd_discover, needs_host=True)

    commands = [
        ('detect', 'log in and show the chosen client and firmware', _cmd_detect),
        ('firmware', 'show firmware info', _simple('get_firmware')),
        ('status', 'show status and connected devices', _simple('get_status')),
        ('ipv4', 'show IPv4 status', _simple('get_ipv4_status')),
        ('ipv6', 'show IPv6 status', _simple('get_ipv6_status')),
        ('mesh-nodes', 'list mesh nodes', _simple('get_mesh_nodes')),
        ('mesh-clients', 'list clients per mesh AP', _simple('get_mesh_clients')),
        ('reservations', 'list IPv4 address reservations', _simple('get_ipv4_reservations')),
        ('leases', 'list IPv4 DHCP leases', _simple('get_ipv4_dhcp_leases')),
    ]
    for name, help_text, action in commands:
        p = sub.add_parser(name, help=help_text)
        _add_connection_args(p)
        p.set_defaults(func=_with_router(action), needs_host=True)

    p = sub.add_parser('wifi', help='turn a Wi-Fi network on or off')
    _add_connection_args(p)
    p.add_argument('connection', choices=[c.value for c in Connection if c.value not in ('wired', 'unknown')])
    p.add_argument('state', choices=['on', 'off'])
    p.set_defaults(func=_with_router(_cmd_wifi), needs_host=True)

    p = sub.add_parser('reboot', help='reboot the router')
    _add_connection_args(p)
    p.add_argument('--yes', '-y', action='store_true', help='confirm the reboot')
    p.set_defaults(func=_with_router(_cmd_reboot), needs_host=True)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    logger = None
    if args.verbose:
        logging.basicConfig(level=logging.DEBUG if args.verbose > 1 else logging.INFO,
                            format='%(levelname)s %(name)s: %(message)s', stream=sys.stderr)
        logger = logging.getLogger(PROG)

    if args.needs_host and not args.host:
        parser.error('--host is required (or set TPLINK_HOST)')

    try:
        result = args.func(args, logger)
    except NotImplementedError:
        print('error: `{}` is not supported by this router client'.format(args.command), file=sys.stderr)
        return 2
    except AttributeError as e:
        if 'get_ipv4_' in str(e):
            print('error: `{}` is not supported by this router client'.format(args.command), file=sys.stderr)
            return 2
        raise
    except (ClientException, DetectionError, RequestException) as e:
        print('error: {}'.format(e), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    _print(result)
    return 0


if __name__ == '__main__':
    sys.exit(main())
