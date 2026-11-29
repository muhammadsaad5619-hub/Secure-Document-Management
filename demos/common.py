"""
demos/common.py  --  shared helpers for the 7 attack demos  [Member B]

SAFETY: every demo builds a THROW-AWAY copy of the application in a temporary
folder, seeds it with the fake users (alice, bob, carol, admin) and attacks
only that copy. Nothing outside this project is contacted and the real
app.db / storage/ are never touched.

The requests go through the complete Flask stack (sessions, CSRF tokens,
@authorize, audit logging), exactly as a browser's requests would.

Each demo prints to the screen AND saves the same text to
docs/evidence/<n>_<name>.txt for the report.
"""
from __future__ import annotations

import io
import re
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import seed as seed_module  # noqa: E402
from app import create_app  # noqa: E402
from app.config import Config  # noqa: E402
from app.extensions import db  # noqa: E402
from app.models import AuditLog  # noqa: E402

PASSWORD = seed_module.TEST_PASSWORD
EVIDENCE_DIR = ROOT / "docs" / "evidence"
WIDTH = 78


class DemoConfig(Config):
    """Real settings (CSRF ON), with fixed demo-only secrets so the demos run
    even before a .env file exists. The per-IP rate limiter is off because
    every demo request comes from the same test client."""
    SECRET_KEY = "demo-only-secret-key-0123456789abcdef"
    AUDIT_KEY = "demo-only-audit-key-0123456789abcdef"
    RATELIMIT_ENABLED = False


class Tee:
    """Write everything printed to the console and to an evidence file."""

    def __init__(self, path: Path):
        self.console = sys.stdout
        path.parent.mkdir(parents=True, exist_ok=True)
        self.file = path.open("w", encoding="utf-8", newline="\n")

    def write(self, text: str) -> int:
        self.console.write(text)
        return self.file.write(text)

    def flush(self) -> None:
        self.console.flush()
        self.file.flush()


class Browser:
    """A logged-in user. Adds the CSRF token to every POST like a real form."""

    def __init__(self, app, username: str | None = None):
        self.client = app.test_client()
        self.username = username or "(anonymous)"
        if username:
            response = self.post("/login", {"username": username, "password": PASSWORD},
                                 token_page="/login")
            assert response.status_code == 302, f"demo login failed for {username}"

    def get(self, path: str):
        return self.client.get(path)

    def post(self, path: str, data: dict | None = None, token_page: str = "/account",
             files: dict | None = None):
        page = self.client.get(token_page).get_data(as_text=True)
        token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
        form = {**(data or {}), "csrf_token": token}
        if files:
            form.update({name: (io.BytesIO(content), filename)
                         for name, (filename, content) in files.items()})
            return self.client.post(path, data=form, content_type="multipart/form-data")
        return self.client.post(path, data=form)


class Demo:
    """Temporary seeded application + pretty printing."""

    def __init__(self, number: int, name: str, title: str, threat: str, asset: str):
        sys.stdout = Tee(EVIDENCE_DIR / f"{number}_{name}.txt")
        self.folder = Path(tempfile.mkdtemp(prefix="sdms_demo_"))
        self.db_path = self.folder / "app.db"
        self.storage_dir = self.folder / "storage"
        self.app = create_app(
            DemoConfig,
            SQLALCHEMY_DATABASE_URI="sqlite:///" + self.db_path.as_posix(),
            STORAGE_DIR=str(self.storage_dir),
        )
        self.ids = seed_module.seed(self.app, verbose=False)
        self.users = self.ids["users"]
        self.failed = False

        print("=" * WIDTH)
        print(f"ATTACK DEMO #{number}: {title}")
        print("=" * WIDTH)
        print(f"Threat : {threat}")
        print(f"Asset  : {asset}")
        print("Target : temporary local copy of the app, FAKE seeded data only")
        print("Users  : alice (owner), bob (viewer of 1 document), carol (no access), admin")

    # ---- output helpers -------------------------------------------------
    def section(self, text: str) -> None:
        print(f"\n--- {text} " + "-" * max(WIDTH - len(text) - 5, 3))

    def step(self, text: str) -> None:
        print(f"\n[STEP] {text}")

    def info(self, text: str) -> None:
        print(f"       {text}")

    def http(self, who: Browser, method: str, path: str, response) -> None:
        print(f"       {who.username:<6} {method:<4} {path}")
        print(f"              -> HTTP {response.status_code} {response.status.split(' ', 1)[1]}")

    def check(self, description: str, passed: bool) -> None:
        """One expected-vs-actual line. Any FAIL makes the script exit 1."""
        self.failed = self.failed or not passed
        print(f"  [{'PASS' if passed else 'FAIL'}] {description}")

    # ---- audit helpers --------------------------------------------------
    def last_audit_id(self) -> int:
        with self.app.app_context():
            row = db.session.query(AuditLog).order_by(AuditLog.id.desc()).first()
            return row.id if row else 0

    def audit_since(self, after_id: int, action: str | None = None) -> list[AuditLog]:
        with self.app.app_context():
            query = db.session.query(AuditLog).filter(AuditLog.id > after_id)
            if action:
                query = query.filter_by(action=action)
            rows = query.order_by(AuditLog.id).all()
            db.session.expunge_all()
            return rows

    def show_audit(self, rows: list[AuditLog]) -> None:
        names = {user_id: name for name, user_id in self.users.items()}
        print(f"       {'id':>3}  {'user':<6} {'action':<18} {'result':<7} {'document':<10} details")
        for row in rows:
            doc = (row.doc_id[:8] + "..") if row.doc_id else "-"
            print(f"       {row.id:>3}  {names.get(row.user_id, '-'):<6} {row.action:<18} "
                  f"{row.result:<7} {doc:<10} {row.details}")

    # ---- finish ---------------------------------------------------------
    def finish(self, limitation: str) -> None:
        self.section("Limitation (stated in the report)")
        for line in limitation.strip().splitlines():
            print(f"  {line.strip()}")
        print("\n" + "=" * WIDTH)
        print("RESULT: " + ("ATTACK FAILED - the system defended as designed"
                            if not self.failed else "UNEXPECTED - a check did not pass"))
        print("=" * WIDTH)
        failed = self.failed
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()            # release the SQLite file (needed on Windows)
        shutil.rmtree(self.folder, ignore_errors=True)
        sys.stdout.flush()
        sys.exit(1 if failed else 0)
