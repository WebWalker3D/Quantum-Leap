# SPDX-License-Identifier: CPAL-1.0
# Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.

"""Quantum Leap's packet and authenticated-session firewall commands."""
import argparse
import json
import os
from pathlib import Path
import signal
import sys
import threading


def _emit(value, *, error=False):
    print(json.dumps(value, sort_keys=True), file=sys.stderr if error else sys.stdout,
          flush=True)


def _queue(value):
    if not value.isascii() or not value.isdecimal() or not 0 <= int(value) <= 65535:
        raise argparse.ArgumentTypeError('queue must be an integer from 0 to 65535')
    return int(value)


def _hooks(command):
    command.add_argument('--queue', type=_queue, default=4040)
    command.add_argument('--hook', action='append', choices=('input', 'output', 'forward'),
                         help='packet hook; repeat as needed (default: forward)')
    command.add_argument('--interface', action='append', default=[],
                         help='limit interception to this interface; repeat as needed')


def parser():
    from . import __version__
    root = argparse.ArgumentParser(prog='qlfw', description=(
        'Quantum Leap firewall: QL owns packet policy, connection tracking and verdicts.'))
    root.add_argument('--version', action='version', version=f'Quantum Leap Firewall (QL {__version__})')
    commands = root.add_subparsers(dest='command', required=True)
    validate = commands.add_parser('validate', help='validate a policy without changing networking')
    validate.add_argument('--policy', required=True)
    inspect = commands.add_parser('inspect', help='evaluate one raw IP packet without changing networking')
    inspect.add_argument('--policy', required=True)
    data = inspect.add_mutually_exclusive_group(required=True)
    data.add_argument('--packet', help='file containing one raw IPv4/IPv6 packet')
    data.add_argument('--hex', help='one raw IP packet encoded as hexadecimal')
    inspect.add_argument('--hook', choices=('input', 'output', 'forward'), default='forward')
    inspect.add_argument('--in-interface')
    inspect.add_argument('--out-interface')
    hooks = commands.add_parser('hooks', help='inspect or explicitly remove Linux packet-delivery hooks')
    actions = hooks.add_subparsers(dest='action', required=True)
    show = actions.add_parser('show', help='print hooks; do not install them')
    _hooks(show)
    remove = actions.add_parser('remove', help='remove only QL-owned packet-delivery hooks')
    remove.add_argument('--nft', default='nft', help='nft executable (default: nft)')
    run = commands.add_parser('run', help='run the QL packet decision engine on a Linux queue')
    run.add_argument('--policy', required=True)
    _hooks(run)
    run.add_argument('--install-hooks', action='store_true',
                     help='explicitly install hooks after binding the queue; requires CAP_NET_ADMIN')
    run.add_argument('--nft', default='nft', help='nft executable used only for installing hooks')
    run.add_argument('--log-drops', action='store_true', help='emit dropped-packet metadata as JSON')
    commands.add_parser('demo', help='verify QL firewall decisions and a real suite-2 session on loopback')
    return root


def _run(args, engine):
    from .firewall import Policy
    from .firewall_queue import NFQueue, install_hooks
    stopping, reloading = threading.Event(), threading.Event()
    previous = {}

    def stop_signal(_signum, _frame):
        stopping.set()

    def reload_signal(_signum, _frame):
        reloading.set()

    def stop():
        if reloading.is_set():
            reloading.clear()
            try:
                policy = Policy.load(args.policy)
                engine.replace_policy(policy)
                _emit({'event': 'policy_reloaded', 'policy': str(Path(args.policy).resolve())})
            except (OSError, ValueError, TypeError) as error:
                _emit({'ok': False, 'event': 'reload_rejected', 'error': str(error),
                       'active_policy_retained': True}, error=True)
        return stopping.is_set()

    def verdict(decision, metadata):
        if args.log_drops and not decision['accepted']:
            _emit({'event': 'drop', 'decision': decision, 'packet': metadata})

    if threading.current_thread() is threading.main_thread():
        for signum, handler in ((signal.SIGINT, stop_signal), (signal.SIGTERM, stop_signal)):
            previous[signum] = signal.signal(signum, handler)
        if hasattr(signal, 'SIGHUP'):
            previous[signal.SIGHUP] = signal.signal(signal.SIGHUP, reload_signal)
    try:
        with NFQueue(engine, queue=args.queue, on_verdict=verdict) as queue:
            if args.install_hooks:
                install_hooks(queue=args.queue, hooks=tuple(args.hook or ['forward']),
                              interfaces=tuple(args.interface), nft=args.nft)
            _emit({'event': 'ready', 'engine': 'Quantum Leap', 'queue': args.queue,
                   'hooks_installed': args.install_hooks,
                   'hooks': args.hook or ['forward'], 'fail_open': False,
                   'pid': os.getpid(), 'policy_sha256': engine.policy.digest})
            queue.run(stop=stop)
        _emit({'event': 'stopped', 'hooks_retained': True, 'stats': engine.snapshot()})
        return 0
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == 'hooks':
            from .firewall_queue import remove_hooks, render_hooks
            if args.action == 'show':
                print(render_hooks(queue=args.queue, hooks=tuple(args.hook or ['forward']),
                                   interfaces=tuple(args.interface)), end='')
            else:
                remove_hooks(nft=args.nft)
                _emit({'removed': True, 'table': 'inet qlfw'})
            return 0
        if args.command == 'demo':
            from .firewall_demo import run_demo
            _emit(run_demo())
            return 0
        from .firewall import Firewall, Policy
        policy = Policy.load(args.policy)
        if args.command == 'validate':
            _emit({'valid': True, 'default': 'drop', 'policy': str(Path(args.policy).resolve()),
                   'policy_sha256': policy.digest, 'rules': len(policy.rules),
                   'native_peers': len(policy.ql_peers)})
            return 0
        engine = Firewall(policy)
        if args.command == 'inspect':
            if args.packet:
                from .files import read_regular
                raw = read_regular(args.packet, 65535)
            else:
                if len(args.hex) > 131070:
                    raise ValueError('packet exceeds 65535 bytes')
                raw = bytes.fromhex(args.hex)
            decision = engine.evaluate_ip(raw, hook=args.hook, in_interface=args.in_interface,
                                          out_interface=args.out_interface)
            _emit({'decision': decision.as_dict(), 'stats': engine.snapshot()})
            return 0
        return _run(args, engine)
    except KeyboardInterrupt:
        _emit({'ok': False, 'error': 'interrupted; installed queue hooks remain fail closed'}, error=True)
        return 130
    except (OSError, ValueError, TypeError, RuntimeError) as error:
        _emit({'ok': False, 'error': str(error)}, error=True)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
