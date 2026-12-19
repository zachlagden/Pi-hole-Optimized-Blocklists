import argparse
import sys

from evals import run, snapshot


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="evals", description="Offline-from-CI eval of the triage bot's prompts.")
    sub = parser.add_subparsers(dest="command", required=True)
    snap = sub.add_parser("snapshot", help="collect frozen evidence for the review cases")
    snap.add_argument("--issue", type=int, action="append")
    snap.add_argument("--refresh", action="store_true")
    runner = sub.add_parser("run", help="run the prompts in the working tree against the snapshots and score them")
    runner.add_argument("--name", required=True)
    runner.add_argument("--effort", default="medium", choices=["low", "medium", "high"])
    runner.add_argument("--small-effort", default=None, choices=["low", "medium", "high"])
    runner.add_argument("--only", default=",".join(run.SETS))
    runner.add_argument("--issue", type=int, action="append")
    runner.add_argument("--workers", type=int, default=6)
    options = parser.parse_args(argv)
    if options.command == "snapshot":
        snapshot.collect(set(options.issue) if options.issue else None, options.refresh)
        return 0
    only = set(options.only.split(","))
    return run.run(options.name, options.effort, options.small_effort, only, options.workers, set(options.issue) if options.issue else None)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
