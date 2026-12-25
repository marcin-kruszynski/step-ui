"""Run only on a stopped disposable inventory copy inside the lab."""
import sqlite3
import sys

with sqlite3.connect('file:/inventory/certs.db?mode=rw', uri=True) as db:
    cert, = db.execute("SELECT cert_id FROM audit_events WHERE action='archived'").fetchone()
    if sys.argv[1] == 'proof':
        changed = db.execute("UPDATE operations SET proof='' WHERE certificate_id=? AND kind='issue' AND state='completed' AND proof<>''", (cert,))
    else:
        changed = db.execute("DELETE FROM audit_events WHERE cert_id=? AND action='issued'", (cert,))
    if changed.rowcount != 1:
        sys.exit(1)
