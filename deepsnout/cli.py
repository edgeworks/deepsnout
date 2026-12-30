"""Container entry points and host-admin recovery; normal work uses the GUI."""
import argparse
import getpass
import json
import logging
import os
import sys
from sqlalchemy import select, delete
from . import __version__
from .config import Config
from .db import make_engine, initialize, transaction, User, LoginSession, State, now, audit
from .security import initialize_secrets, validate_password, PASSWORDS


def main():
    parser = argparse.ArgumentParser(prog="deepsnout")
    parser.add_argument("command", choices=["secrets", "init", "migrate-v2", "migrate-v3", "migrate-v4", "migrate-v5", "serve", "ingest-worker",
        "analysis-worker", "insight-worker", "setup-token",
        "worker-health", "reset-password", "version", "validate-cohorts",
        "retire-legacy-detectors", "analyze-backlog", "archive-legacy"])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--username")
    parser.add_argument("--role", choices=["ingest", "analysis", "insight"],
                        default="analysis")
    parser.add_argument("--shards", default="0,1,2,3",
                        help="For analysis-worker: stable host shards, for example 0,2")
    parser.add_argument("--recover-interrupted", action="store_true",
                        help="With migrate-v2, mark stopped v1 jobs as failed")
    parser.add_argument("--confirm", action="store_true",
                        help="Apply the selected retirement or archival command")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if args.command == "version":
        print(__version__)
        return
    config = Config()
    if args.command == "analyze-backlog":
        from .backlog import analyze_backlog, ScanLimit, MAX_ROWS
        try:
            report = analyze_backlog(config)
        except ScanLimit:
            sys.exit(f"Backlog analysis exceeds {MAX_ROWS:,} rows. No partial report generated.")
        except Exception:
            # Do not print database errors, paths, evidence or credentials into an export.
            sys.exit("Backlog analysis failed. Check database access and schema locally.")
        print(json.dumps(report, indent=2, sort_keys=True))
        return
    initialize_secrets(config.data_dir)
    if args.command == "secrets":
        destination = os.getenv("DEEPSNOUT_DB_SECRET_EXPORT")
        if destination:
            from pathlib import Path
            target = Path(destination)
            target.parent.mkdir(parents=True, exist_ok=True)
            from .security import create_secret
            password = (config.data_dir / "db_password").read_text()
            create_secret(target, password)
            if target.read_text() != password:
                raise RuntimeError("DB password export does not match application secret; restore consistent secret volumes")
            target.chmod(0o444)
            import secrets
            admin = target.parent / "admin_password"
            create_secret(admin, secrets.token_urlsafe(36))
            admin.chmod(0o444)
        if os.geteuid() == 0 and os.getenv("DEEPSNOUT_CHOWN_UID"):
            uid = int(os.environ["DEEPSNOUT_CHOWN_UID"])
            os.chown(config.data_dir, uid, uid)
            for name in ["app_key", "setup_token", "db_password"]:
                os.chown(config.data_dir / name, uid, uid)
                (config.data_dir / name).chmod(0o600)
        return
    if args.command == "setup-token":
        print((config.data_dir / "setup_token").read_text().strip())
        return
    if args.command == "serve":
        import uvicorn
        from .web import create_app
        uvicorn.run(create_app(config), host=args.host, port=args.port,
                    proxy_headers=False, server_header=False, access_log=False)
        return
    engine = make_engine(config)
    if args.command == "migrate-v2":
        from .db import migrate_v2
        print(migrate_v2(engine, recover_interrupted=args.recover_interrupted))
        return
    if args.command == "migrate-v3":
        from .db import migrate_v3
        print(migrate_v3(engine))
        return
    if args.command == "migrate-v5":
        from .db import migrate_v5
        print(migrate_v5(engine))
        return
    if args.command == "migrate-v4":
        from .db import migrate_v4
        print(migrate_v4(engine))
        return
    if args.command == "archive-legacy":
        from .promotion import archive_legacy
        with transaction(engine) as db:
            result = archive_legacy(db, confirm=args.confirm)
        print(json.dumps(result, sort_keys=True))
        return
    if args.command == "retire-legacy-detectors":
        from .cleanup import preview_retirement, retire_legacy_detectors
        initialize(engine)
        with transaction(engine) as db:
            preview = preview_retirement(db)
            if args.confirm:
                print(json.dumps(retire_legacy_detectors(db), indent=2, sort_keys=True))
            else:
                print(json.dumps(preview, indent=2, sort_keys=True))
                print("Preview only. Back up PostgreSQL and stop the workers, "
                      "then rerun with --confirm to disable DS-EXEC-001/002 "
                      "and permanently delete DS-NET-001 findings.")
        return
    if args.command == "validate-cohorts":
        from .temporal_validation import run_temporal_shadow_validation
        with transaction(engine) as db:
            report = run_temporal_shadow_validation(db, clock=now())
        print(json.dumps(report, indent=2, sort_keys=True))
    elif args.command == "init":
        initialize(engine)
        print("Database schema ready. Retrieve the setup token and open the GUI.")
    elif args.command in ("ingest-worker", "analysis-worker", "insight-worker"):
        initialize(engine)
        from .worker import run_role
        role = args.command.removesuffix("-worker")
        shards = tuple(int(v) for v in args.shards.split(",")) if role == "analysis" else None
        run_role(engine, config, role, shards=shards)
    elif args.command == "worker-health":
        with transaction(engine) as db:
            key = "worker_" + args.role
            if args.role == "analysis":
                shards = tuple(sorted(set(int(v) for v in args.shards.split(","))))
                key += "_" + "_".join(map(str, shards))
            def fresh(k):
                row = db.get(State, k)
                return bool(row and now() - row.value.get("heartbeat", 0) < 600)

            healthy = fresh(key)
            if args.role == "analysis" and len(shards) > 1:
                # Also support checking a group of independently locked writers.
                healthy = healthy or all(fresh(f"worker_analysis_{i}") for i in shards)
        sys.exit(0 if healthy else 1)
    elif args.command == "reset-password":
        if not args.username:
            parser.error("reset-password requires --username")
        password = getpass.getpass("New password: ")
        if password != getpass.getpass("Repeat password: "):
            parser.error("Passwords differ")
        validate_password(password)
        with transaction(engine) as db:
            user = db.scalar(select(User).where(User.username == args.username.lower()))
            if not user:
                parser.error("User not found")
            user.password = PASSWORDS.hash(password)
            db.execute(delete(LoginSession).where(LoginSession.user_id == user.id))
            audit(db, "host-admin", "password.recovered", user.id)
        print("Password replaced; sessions invalidated.")


if __name__ == "__main__":
    main()
