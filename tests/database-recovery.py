"""Exercise bootstrap, migration, and restore using disposable databases and an empty inventory."""
import hashlib
import os
import secrets
import sqlite3
import subprocess
import tempfile
import time
from pathlib import Path

binary = Path('target/release/RustPing').resolve()
with tempfile.TemporaryDirectory(prefix='rustping-recovery-') as temp:
    root = Path(temp)
    path = root / 'rustping_enterprise.db'
    env = dict(os.environ, RUSTPING_INITIAL_ADMIN_SHA256=hashlib.sha256(secrets.token_bytes(32)).hexdigest(),
               ROCKET_ADDRESS='127.0.0.1', ROCKET_PORT='0')
    (root / 'devices.json').write_text('[]')

    def boot():
        # Stop the isolated instance once initialization commits. A socket is unnecessary.
        with subprocess.Popen([binary], cwd=root, env=env, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as child:
            try:
                for _ in range(200):
                    if path.exists():
                        with sqlite3.connect(path) as conn:
                            if conn.execute("SELECT count(*) FROM sqlite_master WHERE name='sessions'").fetchone()[0]:
                                if conn.execute('SELECT count(*) FROM users').fetchone()[0]:
                                    return
                    if child.poll() is not None:
                        break
                    time.sleep(0.025)
                raise RuntimeError('Database initialization failed')
            finally:
                if child.poll() is None:
                    child.terminate()
                child.wait(timeout=5)

    boot()
    with sqlite3.connect(path) as conn, sqlite3.connect(root / 'backup.db') as backup:
        conn.execute("INSERT INTO sensor_logs VALUES ('fixture','sample','localhost','Up','Down','N/A','2026-12-06 12:00:00')")
        conn.commit()
        conn.backup(backup)
        assert backup.execute('PRAGMA integrity_check').fetchone() == ('ok',)
        assert backup.execute('PRAGMA foreign_key_check').fetchall() == []
    # Reconstruct a pre-session, pre-WebSocket schema in the isolated copy.
    with sqlite3.connect(path) as conn:
        conn.execute('DROP TRIGGER invalidate_password_sessions')
        conn.execute('DROP TABLE sessions')
        conn.execute('ALTER TABLE devices DROP COLUMN ws_status')
    boot()
    with sqlite3.connect(path) as conn:
        assert 'ws_status' in [c[1] for c in conn.execute('PRAGMA table_info(devices)')]
        assert conn.execute("SELECT COUNT(*) FROM sensor_logs WHERE id='fixture'").fetchone() == (1,)
    with sqlite3.connect(root / 'backup.db') as source, sqlite3.connect(root / 'restored.db') as restored:
        source.backup(restored)
        assert restored.execute('PRAGMA integrity_check').fetchone() == ('ok',)
        assert restored.execute("SELECT http_status FROM sensor_logs WHERE id='fixture'").fetchone() == ('Down',)
        assert restored.execute('SELECT COUNT(*) FROM users').fetchone() == (1,)
    print('PASS: fresh bootstrap, representative migration, preserved history, SQLite backup and restore, integrity and foreign-key checks')
