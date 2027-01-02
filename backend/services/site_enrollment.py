"""Hospital operator invitations. No chart contents, raw tokens or patient identifiers in logs."""
import hashlib
import re
import secrets
from contextlib import closing, contextmanager

from .site_scope import ScopeDenied, StoreUnavailable

INVITE_DDL = """CREATE TABLE IF NOT EXISTS site_invitations (
    chart_digest CHAR(64) PRIMARY KEY,
    email_digest CHAR(64) NOT NULL UNIQUE,
    token_digest CHAR(64) UNIQUE,
    issued_by INT NOT NULL,
    expires_at DATETIME NOT NULL,
    patient_id INT UNIQUE,
    accepted_at DATETIME,
    FOREIGN KEY (issued_by) REFERENCES users(id),
    FOREIGN KEY (patient_id) REFERENCES users(id)
) ENGINE=InnoDB"""

DOCTOR_DDL = """CREATE TABLE IF NOT EXISTS site_doctors (
    doctor_id VARCHAR(150) PRIMARY KEY,
    user_id INT NOT NULL UNIQUE,
    FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB"""


class EnrollmentConflict(ValueError):
    pass


@contextmanager
def transaction(db):
    if not db.site.hospital or not db.is_connected:
        raise StoreUnavailable()
    try:
        with closing(db._get_raw_connection()) as conn, closing(conn.cursor()) as cur:
            cur.execute("START TRANSACTION")
            try:
                yield cur
                conn.commit()
            except Exception:
                conn.rollback()
                raise
    except (EnrollmentConflict, ScopeDenied):
        raise
    except Exception as exc:
        if exc.args and exc.args[0] == 1062:
            raise EnrollmentConflict("Duplicate enrollment.") from exc
        raise StoreUnavailable("Site database unavailable.") from exc


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _audit(cur, action, actor):
    cur.execute("""INSERT INTO audit_logs(record_uuid, action, status, performed_by)
                   VALUES (%s, %s, 'COMPLETED', %s)""",
                ("ENROLL-" + secrets.token_hex(12), action, actor))


def issue_invitation(db, admin, email, chart_ref, revoke=False):
    """Only issue after independent identity matching by the hospital registrar."""
    db.site.require(admin.get("hospital_id"))
    if admin.get("role") != "admin":
        raise ScopeDenied()
    if (not isinstance(email, str) or len(email) > 120 or not re.fullmatch(r"[^@\s]+@[^@\s]+", email)
            or not isinstance(chart_ref, str) or not re.fullmatch(r"[A-Za-z0-9_-]{4,80}", chart_ref)):
        raise EnrollmentConflict("Provide the verified email and local chart reference.")
    email = email.lower()
    chart = digest(db.site.store + "/chart/" + chart_ref.upper())
    addr = digest(db.site.store + "/email/" + email)
    token = None if revoke else secrets.token_urlsafe(32)
    with transaction(db) as cur:
        cur.execute("SELECT id FROM users WHERE email=%s", (email,))
        if cur.fetchone():
            raise EnrollmentConflict("Existing account requires manual reconciliation.")
        cur.execute("""SELECT chart_digest, email_digest, patient_id FROM site_invitations
                       WHERE chart_digest=%s OR email_digest=%s FOR UPDATE""", (chart, addr))
        existing = cur.fetchall()
        if existing:
            if (len(existing) != 1 or existing[0]["chart_digest"] != chart
                    or existing[0]["email_digest"] != addr or existing[0]["patient_id"] is not None):
                raise EnrollmentConflict("Existing link requires manual reconciliation.")
            cur.execute("""UPDATE site_invitations SET token_digest=%s, issued_by=%s,
                           expires_at=DATE_ADD(UTC_TIMESTAMP(), INTERVAL 30 MINUTE)
                           WHERE chart_digest=%s AND patient_id IS NULL""",
                        (digest(token) if token else None, admin["id"], chart))
        elif revoke:
            raise EnrollmentConflict("No matching invitation.")
        else:
            cur.execute("""INSERT INTO site_invitations(chart_digest,email_digest,token_digest,issued_by,expires_at)
                           VALUES (%s,%s,%s,%s,DATE_ADD(UTC_TIMESTAMP(), INTERVAL 30 MINUTE))""",
                        (chart, addr, digest(token), admin["id"]))
        _audit(cur, "PATIENT_INVITATION_REVOKED" if revoke else "PATIENT_INVITATION_ISSUED", admin["id"])
    return token


def accept_invitation(db, hospital, name, email, password_hash, token):
    db.site.require(hospital["hospital_id"])
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        return False
    addr = digest(db.site.store + "/email/" + email.lower())
    with transaction(db) as cur:
        cur.execute("""SELECT chart_digest FROM site_invitations
                       WHERE token_digest=%s AND email_digest=%s AND patient_id IS NULL
                       AND expires_at>UTC_TIMESTAMP() FOR UPDATE""", (digest(token), addr))
        row = cur.fetchone()
        if not row:
            return False
        cur.execute("""INSERT INTO users(name,email,password_hash,role,hospital_id,hospital_name,is_verified)
                       VALUES (%s,%s,%s,'patient',%s,%s,TRUE)""",
                    (name, email.lower(), password_hash, db.site.hospital, hospital["hospital_name"]))
        patient_id = cur.lastrowid
        cur.execute("""UPDATE site_invitations SET token_digest=NULL,patient_id=%s,accepted_at=UTC_TIMESTAMP()
                       WHERE chart_digest=%s AND patient_id IS NULL AND expires_at>UTC_TIMESTAMP()""",
                    (patient_id, row["chart_digest"]))
        if cur.rowcount != 1:
            raise EnrollmentConflict("Invitation expired.")
        _audit(cur, "PATIENT_LINKED", patient_id)
    return True


def has_link(db, user, doctor_id=None):
    if user["role"] == "admin":
        return True
    with transaction(db) as cur:
        if user["role"] == "doctor":
            cur.execute("SELECT 1 FROM site_doctors WHERE user_id=%s AND doctor_id=%s", (user["id"], doctor_id))
        elif user["role"] in ("lab_tech", "pharmacist"):
            # A current operator-provisioned account is the site's staff assignment.
            cur.execute("""SELECT 1 FROM users WHERE id=%s AND role=%s AND hospital_id=%s
                           AND is_verified=TRUE AND email=%s""",
                        (user["id"], user["role"], db.site.hospital, user["email"]))
        elif user["role"] == "patient":
            cur.execute("SELECT 1 FROM site_invitations WHERE patient_id=%s AND email_digest=%s",
                        (user["id"], digest(db.site.store + "/email/" + user["email"].lower())))
        else:
            return False
        return bool(cur.fetchone())
