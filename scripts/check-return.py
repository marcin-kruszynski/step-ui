"""Compare stopped copies only. Never authorize a CA rollback or start services."""
from contextlib import closing
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile


def snapshot(folder, target):
    target.mkdir()
    for suffix in ('', '-wal', '-journal'):
        source = folder / ('certs.db' + suffix)
        if source.is_symlink():
            raise ValueError
        if suffix and not source.exists():
            continue
        if not source.is_file() or (not suffix and not source.stat().st_size):
            raise ValueError
        shutil.copyfile(source, target / source.name)
    return target / 'certs.db'


def compare(old, current):
    if (old / 'certs.db').samefile(current / 'certs.db'):
        raise ValueError
    with tempfile.TemporaryDirectory() as work:
        a = snapshot(old, Path(work) / 'before')
        b = snapshot(current, Path(work) / 'after')
        with closing(sqlite3.connect(b)) as db:
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute('ATTACH DATABASE ? AS saved', (str(a),))
            for schema, version in [('saved', 0), ('main', 400)]:
                if db.execute(f'PRAGMA {schema}.integrity_check').fetchall() != [('ok',)] or \
                        db.execute(f'PRAGMA {schema}.user_version').fetchone() != (version,):
                    raise ValueError
            # Ignore routine login timestamps and new login audit entries.
            # Compare identities, password hashes, policy, journal and artifacts.
            tables = ['certificates', 'certificate_artifacts', 'ca_settings', 'app_settings',
                      'alert_history', 'session_policies', 'admin_users', 'inventory_metadata',
                      'admin_sessions', 'operation_keys', 'operation_authorities', 'operations', 'audit_events']
            differences = []
            for table in tables:
                columns = [r[1] for r in db.execute(f'PRAGMA saved.table_info({table})')]
                if not columns:
                    if table not in ('inventory_metadata', 'operations', 'operation_keys', 'operation_authorities'):
                        raise ValueError
                    if db.execute(f'SELECT 1 FROM main.{table} LIMIT 1').fetchone():
                        differences.append(table)
                    continue
                names = ','.join('"' + c.replace('"', '""') + '"' for c in columns
                                 if not (table == 'admin_users' and c == 'updated_at'))
                saved = f'SELECT {names} FROM saved.{table}'
                now = f'SELECT {names} FROM main.{table}'
                if db.execute(f'{saved} EXCEPT {now} LIMIT 1').fetchone() or (
                        table not in ('audit_events','admin_sessions') and db.execute(f'{now} EXCEPT {saved} LIMIT 1').fetchone()):
                    differences.append(table)
            if db.execute("""SELECT 1 FROM main.audit_events WHERE id NOT IN
                    (SELECT id FROM saved.audit_events) AND coalesce(action,'') NOT IN
                    ('admin.login','oidc.login') LIMIT 1""").fetchone():
                differences.append('audit activity')
            if db.execute("SELECT 1 FROM operations WHERE state IN ('started','unknown','signed','inventory_failed') LIMIT 1").fetchone():
                differences.append('unresolved signing')
            return differences


if __name__ == '__main__':
    try:
        before, after, baseline, observed = map(Path, sys.argv[1:])
        changed = compare(before, after)
        seen = set()
        for field in ('issuer', 'access'):
            a, b = baseline / field, observed / field
            if any(p.is_symlink() or not p.is_file() or not p.read_bytes().strip() for p in (a,b)):
                raise ValueError
            for path in (a,b):
                stat = path.stat()
                identity = (stat.st_dev, stat.st_ino)
                if identity in seen:
                    raise ValueError
                seen.add(identity)
            if a.read_bytes() != b.read_bytes():
                changed.append(field)
    except (OSError, sqlite3.Error, ValueError):
        print('Stop. Verify both stopped copies, schema versions and independent evidence.', file=sys.stderr)
        sys.exit(2)
    if changed:
        sys.exit('Keep writes stopped. Reconcile with the issuer and access records. Changed ' + ', '.join(changed))
    print('Compared panel records. Keep writes stopped until independent CA and access checks pass.')
