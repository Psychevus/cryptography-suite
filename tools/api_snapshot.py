#!/usr/bin/env python3
"""Snapshot the public surface: Python API, CLI, exit codes, and schemas.

RFC-0010 freezes the root API, the documented public submodules, the CLI
commands, options, and exit codes, and the JSON schemas at RC1. This tool
renders all of them as deterministic text so that any change shows up as a
reviewed diff of ``tests/contract/snapshots/public-surface.txt``:

    python tools/api_snapshot.py --check    # fail if the surface changed
    python tools/api_snapshot.py --update   # record an intended change

The rendering does not depend on the Python version or hash seed: signatures
are built from their parameters, sets are sorted, and constructors whose
signature Python itself renders differently across versions (enums and
protocols) are not rendered.
"""

from __future__ import annotations

import argparse
import dataclasses
import enum
import importlib
import inspect
import sys
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = ROOT / "tests" / "contract" / "snapshots" / "public-surface.txt"

#: Every module whose ``__all__`` is public: the root, the documented
#: submodules, and the provider distributions.
MODULES = (
    "cryptography_suite",
    "cryptography_suite.audit",
    "cryptography_suite.audit.chain",
    "cryptography_suite.audit.fanout",
    "cryptography_suite.context",
    "cryptography_suite.cose",
    "cryptography_suite.envelope",
    "cryptography_suite.errors",
    "cryptography_suite.legacy",
    "cryptography_suite.lifecycle",
    "cryptography_suite.migration",
    "cryptography_suite.policy",
    "cryptography_suite.protector",
    "cryptography_suite.providers",
    "cryptography_suite.providers.conformance",
    "cryptography_suite.providers.hierarchical",
    "cryptography_suite.providers.hpke",
    "cryptography_suite.providers.quorum",
    "cryptography_suite.streaming",
    "cryptography_suite_aws_kms",
    "cryptography_suite_azure_keyvault",
    "cryptography_suite_gcp_kms",
    "cryptography_suite_hashicorp_vault",
    "cryptography_suite_opentelemetry",
)


def _value(value: Any) -> str:
    """A repr that is stable across Python versions and hash seeds."""
    if isinstance(value, enum.Enum):
        return f"{type(value).__name__}.{value.name}"
    if isinstance(value, frozenset | set):
        items = ", ".join(sorted(_value(item) for item in value))
        return f"{type(value).__name__}({{{items}}})"
    if isinstance(value, tuple):
        inner = ", ".join(_value(item) for item in value)
        return f"({inner}{',' if len(value) == 1 else ''})"
    if isinstance(value, Mapping):
        pairs = ", ".join(
            f"{_value(key)}: {_value(item)}"
            for key, item in sorted(value.items(), key=lambda pair: repr(pair[0]))
        )
        return f"{{{pairs}}}"
    if inspect.isroutine(value) or inspect.isclass(value):
        return f"<{getattr(value, '__qualname__', type(value).__name__)}>"
    return repr(value)


def _annotation(annotation: Any) -> str:
    if annotation is inspect.Parameter.empty:
        return ""
    if isinstance(annotation, str):
        return annotation
    return getattr(annotation, "__qualname__", repr(annotation))


def _signature(function: Any, *, drop_first: bool = False) -> str:
    signature = inspect.signature(function)
    parameters = list(signature.parameters.values())
    if drop_first and parameters:
        parameters = parameters[1:]
    rendered: list[str] = []
    keyword_marker = False
    for parameter in parameters:
        kind = parameter.kind
        if kind is parameter.KEYWORD_ONLY and not keyword_marker:
            rendered.append("*")
            keyword_marker = True
        text = parameter.name
        if kind is parameter.VAR_POSITIONAL:
            text, keyword_marker = "*" + text, True
        elif kind is parameter.VAR_KEYWORD:
            text = "**" + text
        annotation = _annotation(parameter.annotation)
        if annotation:
            text += f": {annotation}"
        if parameter.default is not parameter.empty:
            text += f" = {_value(parameter.default)}"
        rendered.append(text)
        if kind is parameter.POSITIONAL_ONLY and (
            parameter is parameters[-1]
            or parameters[parameters.index(parameter) + 1].kind
            is not parameter.POSITIONAL_ONLY
        ):
            rendered.append("/")
    returns = _annotation(signature.return_annotation)
    return f"({', '.join(rendered)})" + (f" -> {returns}" if returns else "")


def _is_protocol(cls: type) -> bool:
    return bool(getattr(cls, "_is_protocol", False))


def _class(cls: type) -> Iterator[str]:
    bases = [base.__name__ for base in cls.__bases__ if base is not object]
    kind = "protocol" if _is_protocol(cls) else "class"
    header = f"{kind} {cls.__name__}"
    if bases and not _is_protocol(cls):
        header += f"({', '.join(bases)})"
    if issubclass(cls, enum.Enum):
        yield header
        for member in cls:
            yield f"    {member.name} = {_value(member.value)}"
        return
    if not _is_protocol(cls) and (
        dataclasses.is_dataclass(cls) or "__init__" in vars(cls)
    ):
        header += _signature(cls.__init__, drop_first=True)
    yield header
    for name, member in sorted(vars(cls).items()):
        if name.startswith("_"):
            continue
        if isinstance(member, property):
            getter = member.fget
            returns = (
                ""
                if getter is None
                else _annotation(inspect.signature(getter).return_annotation)
            )
            yield f"    property {name}: {returns}"
        elif isinstance(member, classmethod):
            signature = _signature(member.__func__, drop_first=True)
            yield f"    classmethod {name}{signature}"
        elif isinstance(member, staticmethod):
            yield f"    staticmethod {name}{_signature(member.__func__)}"
        elif inspect.isfunction(member):
            yield f"    method {name}{_signature(member, drop_first=True)}"
        elif dataclasses.is_dataclass(cls) and name in {
            field.name for field in dataclasses.fields(cls)
        }:
            continue
        else:
            yield f"    attribute {name} = {_value(member)}"


def _module(name: str) -> Iterator[str]:
    module = importlib.import_module(name)
    yield f"module {name}"
    for export in sorted(getattr(module, "__all__", ())):
        value = getattr(module, export)
        if inspect.isclass(value):
            lines = list(_class(value))
            if value.__name__ != export:
                lines[0] += f"  # exported as {export}"
            yield from ("  " + line for line in lines)
        elif inspect.isroutine(value):
            yield f"  function {export}{_signature(value)}"
        elif hasattr(value, "__args__") and not isinstance(value, str | bytes):
            members = sorted(_annotation(arg) for arg in value.__args__)
            yield f"  type {export} = {' | '.join(members)}"
        else:
            yield f"  constant {export}: {type(value).__name__} = {_value(value)}"
    yield ""


def _cli() -> Iterator[str]:
    cli = importlib.import_module("cryptography_suite.cli.main")
    yield "cli cryptosuite"
    parser = cli._build_parser(sys.stdout)

    def options(command: argparse.ArgumentParser, indent: str) -> Iterator[str]:
        for action in command._actions:
            if isinstance(action, argparse._SubParsersAction):
                for sub_name, sub in sorted(action.choices.items()):
                    yield f"{indent}command {sub_name}"
                    yield from options(sub, indent + "  ")
                continue
            if not action.option_strings or action.dest == "help":
                continue
            text = f"{indent}option {' | '.join(action.option_strings)}"
            if action.metavar:
                text += f" {action.metavar}"
            if action.choices:
                text += f" {{{', '.join(map(str, action.choices))}}}"
            if action.required:
                text += " required"
            yield text

    yield from options(parser, "  ")
    yield "  exit 0 success"
    yield "  exit 2 USAGE_INVALID"
    for code, (category, exit_code) in sorted(
        cli._ERROR_CLASSES.items(), key=lambda item: (item[1][1], item[0].value)
    ):
        yield f"  exit {exit_code} {code.value} ({category})"
    yield "  exit 70 any other code (internal)"
    yield ""


def _schemas() -> Iterator[str]:
    yield "schemas"
    cli = importlib.import_module("cryptography_suite.cli.main")
    config = importlib.import_module("cryptography_suite.cli.config")
    policy = importlib.import_module("cryptography_suite.policy")
    chain = importlib.import_module("cryptography_suite.audit.chain")
    migration = importlib.import_module("cryptography_suite.migration")
    codec = importlib.import_module("cryptography_suite.envelope.codec")
    suites = importlib.import_module("cryptography_suite.envelope.suites")
    yield f"  envelope {codec.FORMAT_NAME} {codec.MAJOR_VERSION}.{codec.MINOR_VERSION}"
    yield f"  envelope magic {codec.MAGIC.hex()}"
    for identifier, profile in sorted(codec.PROFILE_NAMES.items()):
        yield f"  envelope profile {identifier} {profile}"
    yield f"  envelope suite {suites.SUITE_1_ID} {suites.SUITE_1_NAME}"
    for schema in sorted(
        (
            cli.STATUS_SCHEMA,
            config.PROVIDER_CONFIG_SCHEMA,
            config.CONTEXT_SCHEMA,
            policy.SCHEMA,
            "cs-audit/1",
            chain.SCHEMA,
            chain.HYBRID_SCHEMA,
            migration.RECEIPT_SCHEMA,
            migration.INVENTORY_SCHEMA,
            migration.KEY_IMPORT_SCHEMA,
        )
    ):
        yield f"  json {schema}"
    yield ""


def render() -> str:
    lines = [
        "# The public surface of cryptography-suite and its provider",
        "# distributions. Generated by tools/api_snapshot.py; any change is a",
        "# deliberate API, CLI, or format change and belongs in CHANGELOG.md.",
        "",
    ]
    for name in MODULES:
        lines.extend(_module(name))
    lines.extend(_cli())
    lines.extend(_schemas())
    return "\n".join(lines).rstrip("\n") + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="fail on any change")
    mode.add_argument("--update", action="store_true", help="rewrite the snapshot")
    arguments = parser.parse_args()
    current = render()
    if arguments.update:
        SNAPSHOT.parent.mkdir(parents=True, exist_ok=True)
        SNAPSHOT.write_text(current, encoding="utf-8", newline="\n")
        print(f"Wrote {SNAPSHOT.relative_to(ROOT)}.")
        return 0
    recorded = SNAPSHOT.read_text(encoding="utf-8") if SNAPSHOT.is_file() else ""
    if recorded == current:
        print("The public surface matches the snapshot.")
        return 0
    import difflib

    sys.stdout.writelines(
        difflib.unified_diff(
            recorded.splitlines(keepends=True),
            current.splitlines(keepends=True),
            "recorded",
            "current",
        )
    )
    print(
        "\nThe public surface changed. If the change is intended, run "
        "python tools/api_snapshot.py --update and record it in CHANGELOG.md."
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
