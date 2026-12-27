"""Command-line interface for basemark.

    basemark baseline [PATH...]      record a .imago baseline
    basemark check [PATH...]         compare against the baseline (exit 1 on drift)
    basemark sign [--key PATH]       sign the baseline (.imago.sig)
    basemark verify                  verify the baseline signature
    basemark [PATH...]               alias for `basemark check`

Exit codes: 0 clean, 1 findings present (drift / coverage gap / integrity),
2 usage or input error. `basemark check --json` emits the shared Gossamer finding
envelope (schema/finding-envelope.schema.json), which is the invocation the
gossamer-suite registry uses.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from basemark._version import __version__
from basemark.canon import FORMATS, SPEC_VERSIONS
from basemark import baseline as bsl
from basemark import discover
from basemark import signing
from basemark import envelope as env


def _parse_format_overrides(values):
    overrides = {}
    for item in values or []:
        path, _, fmt = item.rpartition(":")
        if not path or fmt not in FORMATS:
            raise argparse.ArgumentTypeError(
                f"--format-override expects PATH:FMT (fmt one of {', '.join(FORMATS)})"
            )
        overrides[path] = fmt
    return overrides


def _add_scan_args(parser):
    parser.add_argument("paths", nargs="*", default=["."],
                        help="files or directories to scan (default: current directory)")
    parser.add_argument("--baseline", default=bsl.DEFAULT_BASELINE,
                        help="baseline path (default: .imago)")
    parser.add_argument("--format", choices=FORMATS, default=None,
                        help="force all files to be treated as this format")
    parser.add_argument("--format-override", action="append", default=None,
                        metavar="PATH:FMT",
                        help="force a specific file to a format (repeatable)")
    parser.add_argument("--strip-field", action="append", default=[],
                        metavar="DOTTED",
                        help="remove this dotted field before hashing (repeatable)")
    parser.add_argument("--include", action="append", default=None,
                        metavar="GLOB", help="only scan paths matching GLOB")
    parser.add_argument("--exclude", action="append", default=None,
                        metavar="GLOB", help="skip paths matching GLOB")


def _add_signature_args(parser):
    parser.add_argument("--allowed-signers", default=None,
                        help="allowed_signers trust anchor (default: $BASEMARK_ALLOWED_SIGNERS or .github/allowed_signers)")
    parser.add_argument("--identity", default=None,
                        help="signer identity (default: first principal in allowed_signers)")


def cmd_baseline(args):
    overrides = _parse_format_overrides(args.format_override)
    entries, gaps = bsl.build_entries(
        args.paths, include=args.include, exclude=args.exclude,
        fmt_override=args.format, strip_fields=args.strip_field,
        format_overrides=overrides,
    )
    if gaps:
        # Fail closed: never record a baseline that skips unparseable config.
        for rel, msg in gaps:
            print(f"error: {rel}: {msg}", file=sys.stderr)
        print(f"error: {len(gaps)} file(s) could not be canonicalized; "
              "fix them before recording", file=sys.stderr)
        return 2
    options = {key: value for key, value in (
        ("format", args.format),
        ("strip_fields", args.strip_field),
        ("format_overrides", overrides),
    ) if value}
    doc = bsl.document(entries, options=options)
    bsl.write(args.baseline, doc)
    print(f"recorded {len(entries)} configuration file(s) in {args.baseline}")
    for fmt in FORMATS:
        n = sum(1 for e in entries.values() if e["format"] == fmt)
        if n:
            print(f"  {fmt:12} {n}")
    return 0


def cmd_baseline_info(args):
    try:
        entries = bsl.load(args.baseline)
    except bsl.BaselineError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    by_fmt = {}
    for e in entries.values():
        by_fmt[e["format"]] = by_fmt.get(e["format"], 0) + 1
    print(f"baseline: {args.baseline} ({len(entries)} file(s))")
    for fmt in FORMATS:
        if by_fmt.get(fmt):
            print(f"  {fmt:12} {by_fmt[fmt]}  (spec {SPEC_VERSIONS[fmt]})")
    return 0


def _verify_signature(baseline_path, data, args):
    """Return (findings, warnings) for the baseline signature, if any.

    `data` is the exact baseline bytes the caller will also parse, so
    verification and comparison cover the same read (no TOCTOU window).
    """
    allowed = signing.resolve_allowed_signers(args.allowed_signers)
    try:
        warnings, _sig = signing.check_detached_signature(
            baseline_path, data=data, allowed_signers=allowed,
            identity=args.identity,
            # Deleting .sig must not downgrade tamper to a warning.
            require_signature=args.require_signature or allowed is not None,
        )
        return [], warnings
    except signing.SignatureError as exc:
        return [bsl.integrity_finding(str(baseline_path), str(exc))], []


def cmd_check(args):
    overrides = _parse_format_overrides(args.format_override)
    baseline_path = Path(args.baseline)
    findings = []
    warnings = []

    if not baseline_path.is_file():
        findings.append(bsl.no_baseline_finding())
    else:
        # One bounded read: the bytes signature-verified below are the bytes
        # parsed and compared, so a swap between read and compare is detected.
        try:
            data = signing.read_bounded(
                baseline_path, bsl.MAX_BASELINE_BYTES, "baseline file")
        except signing.SignatureError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        sig_findings, sig_warnings = _verify_signature(baseline_path, data, args)
        findings.extend(sig_findings)
        warnings.extend(sig_warnings)

        try:
            recorded = bsl.parse_bytes(data, source=str(baseline_path))
            options = bsl.parse_options(data)
        except bsl.BaselineError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        entries, gaps = bsl.build_entries(
            args.paths, include=args.include, exclude=args.exclude,
            fmt_override=args.format or options.get("format"),
            strip_fields=args.strip_field or options.get("strip_fields", []),
            format_overrides=overrides or options.get("format_overrides", {}),
        )
        for rel, msg in gaps:
            findings.append(bsl.gap_finding(rel, msg))
        findings.extend(bsl.compare(recorded, entries))

    if args.json:
        report = env.build_envelope(findings, repo=".", warnings=warnings or None)
        print(json.dumps(report, indent=2))
    else:
        findings = env.assign_ids(findings)
        _print_human(findings, warnings)

    # Exit 1 if any finding gates. Gap (non_scored) and integrity findings
    # gate; drift/format findings gate. Every basemark finding gates.
    return 1 if findings else 0


def _print_human(findings, warnings):
    if not findings:
        print("basemark: clean — no drift detected")
    else:
        print(f"basemark: {len(findings)} finding(s)\n")
        for f in findings:
            non = " [non-scored]" if f.get("non_scored") else ""
            print(f"  {f.get('id','?'):14} {f['severity']:8} "
                  f"{f['category']}{non}")
            print(f"      {f['title']}")
            if f.get("evidence"):
                print(f"      {f['evidence']}")
        print()
    for w in warnings:
        print(f"  warning: {w}", file=sys.stderr)


def cmd_sign(args):
    baseline_path = Path(args.baseline)
    if not baseline_path.is_file():
        print(f"error: baseline does not exist: {baseline_path}", file=sys.stderr)
        return 2
    try:
        sig = signing.sign_detached(baseline_path, key=args.key)
    except signing.SignatureError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"signed {baseline_path} -> {sig}")
    return 0


def cmd_verify(args):
    baseline_path = Path(args.baseline)
    if not baseline_path.is_file():
        print(f"error: baseline does not exist: {baseline_path}", file=sys.stderr)
        return 2
    allowed = signing.resolve_allowed_signers(args.allowed_signers)
    try:
        signing.verify_detached(
            baseline_path, allowed_signers=allowed, identity=args.identity,
        )
    except signing.SignatureError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"verified {baseline_path}")
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="basemark",
        description="Configuration drift detection for IAM JSON, Dockerfiles, "
                    "Kubernetes manifests and nginx configuration.",
    )
    parser.add_argument("--version", action="version", version=f"basemark {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_base = sub.add_parser("baseline", help="record a baseline")
    _add_scan_args(p_base)
    p_base.add_argument("--info", action="store_true",
                        help="print baseline info instead of recording")
    p_base.set_defaults(func=_dispatch_baseline)

    p_check = sub.add_parser("check", help="compare against the baseline")
    _add_scan_args(p_check)
    p_check.add_argument("--json", action="store_true",
                         help="emit the Gossamer finding envelope as JSON")
    _add_signature_args(p_check)
    p_check.add_argument("--require-signature", action="store_true",
                         help="fail if the baseline has no signature")
    p_check.set_defaults(func=cmd_check)

    p_sign = sub.add_parser("sign", help="sign the baseline")
    p_sign.add_argument("--baseline", default=bsl.DEFAULT_BASELINE,
                        help="baseline path (default: .imago)")
    p_sign.add_argument("--key", default=None, help="signing key (private or .pub)")
    p_sign.set_defaults(func=cmd_sign)

    p_verify = sub.add_parser("verify", help="verify the baseline signature")
    p_verify.add_argument("--baseline", default=bsl.DEFAULT_BASELINE,
                          help="baseline path (default: .imago)")
    _add_signature_args(p_verify)
    p_verify.set_defaults(func=cmd_verify)

    return parser


def _dispatch_baseline(args):
    if args.info:
        return cmd_baseline_info(args)
    return cmd_baseline(args)


_COMMANDS = ("baseline", "check", "sign", "verify")
_VALUE_FLAGS = {
    "--baseline", "--format", "--format-override", "--strip-field",
    "--include", "--exclude", "--allowed-signers", "--identity", "--key",
}


def _normalize_argv(argv):
    """Put the subcommand first, defaulting to `check`.

    argparse subparsers overwrite flags given before the subcommand with their
    defaults, which would silently drop e.g. --require-signature.
    """
    if argv and argv[0] in ("-h", "--help", "--version"):
        return argv
    skip = False
    for i, token in enumerate(argv):
        if skip:
            skip = False
        elif token == "--":
            break
        elif token.startswith("-"):
            skip = token in _VALUE_FLAGS
        elif token in _COMMANDS:
            return [token, *argv[:i], *argv[i + 1:]]
        else:
            break
    return ["check", *argv]


def main(argv=None):
    parser = build_parser()
    argv = sys.argv[1:] if argv is None else list(argv)
    args = parser.parse_args(_normalize_argv(argv))
    try:
        return args.func(args)
    except (bsl.BaselineError, signing.SignatureError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
