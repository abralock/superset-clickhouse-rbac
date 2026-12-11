"""CLI: python -m dd_sync {incremental,full}. One JSON result line on stdout."""
from __future__ import annotations

import argparse
import dataclasses
import json
import logging
import os
import sys
import traceback
from datetime import datetime, timezone
from typing import Mapping, Optional, Sequence

from .clickhouse import ClickHouseClient, FindingStore
from .config import Settings
from .defectdojo import DefectDojoClient
from .http import make_session
from .sync import GuardError, run_full, run_incremental


def main(argv: Optional[Sequence[str]] = None, env: Optional[Mapping[str, str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="dd_sync",
                                     description="Sync DefectDojo findings into ClickHouse")
    parser.add_argument("mode", choices=["incremental", "full"])
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    env = os.environ if env is None else env

    logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                        format="%(levelname)s %(name)s: %(message)s")
    try:
        s = Settings.from_env(env)
        dd = DefectDojoClient.from_settings(s)
        store = FindingStore(ClickHouseClient(s.ch_url, s.ch_user, s.ch_password,
                                              make_session(s.ch_verify)))
        run = run_incremental if args.mode == "incremental" else run_full
        result = run(s, dd, store, datetime.now(timezone.utc))
    except GuardError as e:
        print("guard: %s" % e, file=sys.stderr)
        return 2
    except Exception:
        traceback.print_exc()
        return 1
    print(json.dumps(dataclasses.asdict(result)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
