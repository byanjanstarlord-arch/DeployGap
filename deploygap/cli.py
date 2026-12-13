"""Collect local inputs, run the analysis, and emit the selected report."""

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from tempfile import NamedTemporaryFile

from .exploration_models import ExplorationLimits
from .exploration_reporter import render_exploration_json, render_exploration_text
from .explorer import explore
from .models import DeploymentStep, InputError, Resource, ResourceId, SecurityRule
from .parser import parse_dependencies, parse_manifests, parse_namespaces, parse_rules, parse_steps
from .policy_evaluator import NamespaceInventory
from .reporter import render_json, render_text
from .security_engine import analyze
from .simulator import simulate
from .witness import export_ordered_plan


def _add_common_options(command: argparse.ArgumentParser) -> None:
    command.add_argument("--before", required=True, type=Path, help="Initial manifest file.")
    command.add_argument("--after", required=True, type=Path, help="Expected final manifest file.")
    command.add_argument("--steps", required=True, type=Path, help="Ordered deployment steps file.")
    command.add_argument("--rules", required=True, type=Path, help="Security assertions file.")
    command.add_argument("--format", choices=("text", "json"), default="text", help="Report format.")
    command.add_argument("--output", type=Path, help="Write the report to this file.")
    command.add_argument("--namespaces", type=Path, help="Static Namespace inventory YAML.")
    command.add_argument(
        "--advanced-network-policy", action="store_true",
        help="Enable Phase 3 policy syntax for legacy ingress assertions.",
    )
    command.add_argument(
        "--fail-on-no-candidates",
        action="store_true",
        help="Return exit 3 when any rule has no candidates and there are no violations.",
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="deploygap", description="Analyze Kubernetes deployment ingress."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    analyze_command = commands.add_parser("analyze", help="Replay and analyze local deployment YAML.")
    _add_common_options(analyze_command)

    explore_command = commands.add_parser("explore", help="Explore dependency-respecting orders.")
    _add_common_options(explore_command)
    defaults = ExplorationLimits()
    explore_command.add_argument("--dependencies", type=Path, help="Explicit dependency YAML file.")
    explore_command.add_argument(
        "--max-states", type=int, default=defaults.max_states, help="Maximum evaluated state visits."
    )
    explore_command.add_argument(
        "--max-orderings", type=int, default=defaults.max_orderings, help="Maximum completed candidates."
    )
    explore_command.add_argument(
        "--max-witnesses", type=int, default=defaults.max_witnesses, help="Maximum retained unsafe witnesses."
    )
    explore_command.add_argument("--export-witness", type=Path, help="Write a replayable steps YAML file.")
    explore_command.add_argument("--witness-id", help="Choose a retained witness to export.")
    return parser


def _write_report(destination: Path, report: str) -> None:
    # Replace only after the entire report has been written successfully.
    temporary_path: Path | None = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=destination.parent, delete=False
        ) as temporary:
            temporary_path = Path(temporary.name)
            temporary.write(report)
        temporary_path.replace(destination)
    except OSError as error:
        detail = error.strerror or type(error).__name__
        raise InputError(f"{destination}: cannot write report ({detail})") from error
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def _check_output_paths(args: argparse.Namespace) -> None:
    inputs = [args.before, args.after, args.steps, args.rules, args.namespaces]
    outputs = [args.output]
    if args.command == "explore":
        inputs.append(args.dependencies)
        outputs.append(args.export_witness)

    output_paths = [path.resolve() for path in outputs if path is not None]
    if not output_paths:
        return
    input_paths = {path.resolve() for path in inputs if path is not None}
    for path in output_paths:
        if path in input_paths:
            raise InputError("report output must be different from every input file")
    if len(output_paths) != len(set(output_paths)):
        raise InputError("report output and witness export must use different files")


def _inputs(args: argparse.Namespace) -> tuple[
    dict[ResourceId, Resource], dict[ResourceId, Resource],
    tuple[DeploymentStep, ...], tuple[SecurityRule, ...], NamespaceInventory | None, bool,
]:
    rules = parse_rules(args.rules)
    namespaces = parse_namespaces(args.namespaces) if args.namespaces is not None else None
    advanced = args.advanced_network_policy or namespaces is not None or any(
        rule.uses_advanced_policy for rule in rules
    )
    return (
        parse_manifests(args.before, advanced=advanced),
        parse_manifests(args.after, advanced=advanced),
        parse_steps(args.steps), rules, namespaces, advanced,
    )


def _analyze_report(args: argparse.Namespace) -> tuple[int, str]:
    before, after, steps, rules, namespaces, advanced = _inputs(args)
    results = analyze(simulate(before, after, steps), rules, namespaces=namespaces, advanced=advanced)
    exit_code = 0
    if any(result.status == "VIOLATION" for result in results):
        exit_code = 1
    elif args.fail_on_no_candidates and any(result.status == "NO_CANDIDATES" for result in results):
        exit_code = 3
    if args.format == "json":
        return exit_code, render_json(results)
    return exit_code, render_text(results, strict_coverage_failed=exit_code == 3)


def _explore_report(args: argparse.Namespace) -> tuple[int, str]:
    if args.witness_id is not None and args.export_witness is None:
        raise InputError("--witness-id requires --export-witness")
    limits = ExplorationLimits(args.max_states, args.max_orderings, args.max_witnesses)
    dependencies = parse_dependencies(args.dependencies) if args.dependencies is not None else ()
    before, after, steps, rules, namespaces, advanced = _inputs(args)
    result = explore(
        before, after, steps, rules,
        dependencies=dependencies,
        limits=limits,
        namespaces=namespaces,
        advanced=advanced,
    )
    exit_code = result.exit_code(fail_on_no_candidates=args.fail_on_no_candidates)
    if args.format == "json":
        report = render_exploration_json(result, strict=args.fail_on_no_candidates)
    else:
        report = render_exploration_text(result, strict=args.fail_on_no_candidates)
    if args.export_witness is not None:
        witnesses = (*result.unsafe_witnesses, result.safe_witness, result.coverage_limited_witness)
        selected = next(
            (
                witness for witness in witnesses
                if witness is not None and (args.witness_id is None or witness.witness_id == args.witness_id)
            ),
            None,
        )
        if selected is None:
            detail = (
                "no witness was retained" if args.witness_id is None
                else f"unknown witness ID {args.witness_id!r}"
            )
            raise InputError(f"cannot export witness: {detail}")
        _write_report(args.export_witness, export_ordered_plan(selected))
    return exit_code, report


def main(argv: Sequence[str] | None = None) -> int:
    """Run DeployGap and return its documented analysis exit code."""
    args = _parser().parse_args(argv)
    try:
        _check_output_paths(args)
        if args.command == "explore":
            exit_code, report = _explore_report(args)
        else:
            exit_code, report = _analyze_report(args)
        if args.output is None:
            print(report, end="")
        else:
            _write_report(args.output, report)
    except (InputError, OSError, UnicodeError) as error:
        print(f"deploygap: error: {error}", file=sys.stderr)
        return 2

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
