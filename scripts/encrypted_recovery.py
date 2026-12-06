"""Offline encrypted recovery CLI, exclusively synthetic local PostgreSQL in this phase."""

import argparse
import importlib.util
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import sqlalchemy as sa  # noqa: E402

from careertrack.recovery import EncryptedRecovery, RecoveryDenied, load_keys  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["backup", "ledger", "restore"])
    parser.add_argument("--artifact", required=True)
    parser.add_argument("--ledger")
    parser.add_argument("--confirm-synthetic", required=True, action="store_true")
    args = parser.parse_args()
    engines = []
    try:
        operation = EncryptedRecovery(load_keys(os.environ["CAREERTRACK_BACKUP_KEY_FILE"]))
        variable = {
            "backup": "CAREERTRACK_BACKUP_DATABASE_URL",
            "ledger": "CAREERTRACK_BACKUP_DATABASE_URL",
            "restore": "CAREERTRACK_RESTORE_DATABASE_URL",
        }[args.action]
        engine = sa.create_engine(os.environ[variable], hide_parameters=True)
        engines.append(engine)
        if args.action == "restore":
            if not args.ledger:
                raise RecoveryDenied("latest_ledger_required")
            security = sa.create_engine(
                os.environ["CAREERTRACK_RECOVERY_SESSION_DATABASE_URL"], hide_parameters=True
            )
            engines.append(security)
            result = operation.restore(
                engine, security, args.artifact, args.ledger, confirm_synthetic=True
            )
        elif args.action == "ledger":
            result = operation.export_ledger(engine, args.artifact, confirm_synthetic=True)
        else:
            spec = importlib.util.find_spec("pgserver")
            binary = Path(spec.origin).parent / "pginstall/bin/pg_dump"
            result = operation.backup(engine, binary, args.artifact, confirm_synthetic=True)
        print(json.dumps(result, sort_keys=True))
        return 0
    except RecoveryDenied as error:
        print(json.dumps({"status": "rejected", "code": error.code}))
        return 2
    except Exception:
        print(json.dumps({"status": "rejected", "code": "configuration_or_operation_failed"}))
        return 2
    finally:
        for engine in engines:
            engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
