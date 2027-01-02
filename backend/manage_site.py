"""Provision an independent reviewer via the hospital's operator console."""
import argparse
import getpass
import os
import re

from services.site_scope import Site
from services.deployment import check_deployment


def add_reviewer(name, email, password):
    check_deployment(os.environ)
    site = Site.from_env(os.environ)
    if not site.hospital:
        raise RuntimeError("A dedicated hospital is required.")
    site.preflight()
    from services.auth_security import validate_password_strength
    from services.db_service import db_service, hash_password
    from services.site_enrollment import transaction

    name, email = name.strip(), email.strip().lower()
    if not 1 <= len(name) <= 100 or len(email) > 120 or not re.fullmatch(r"[^@\s]+@[^@\s]+", email):
        raise ValueError("Check the name and email.")
    valid, reason = validate_password_strength(password, email=email, name=name)
    if not valid:
        raise ValueError(reason)
    with transaction(db_service) as cursor:
        cursor.execute("SELECT id FROM users WHERE role='admin' AND hospital_id=%s LIMIT 1", (site.hospital,))
        if not cursor.fetchone():
            raise RuntimeError("Complete the initial administrator bootstrap first.")
        cursor.execute("""INSERT INTO users(name,email,password_hash,role,hospital_id,hospital_name,is_verified)
                          VALUES (%s,%s,%s,'admin',%s,%s,TRUE)""",
                       (name, email, hash_password(password), site.hospital, site.hospital))
        cursor.execute("""INSERT INTO audit_logs(record_uuid,action,status)
                          VALUES (%s,'ADMIN_PROVISIONED_BY_OPERATOR','CREATED')""",
                       ("ADMIN-" + str(cursor.lastrowid),))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--add-admin", action="store_true", required=True,
                        help="Grant a new, independent administrator full local admin permissions.")
    parser.parse_args()
    if not os.isatty(0):
        raise SystemExit("An interactive operator terminal is required.")
    name = input("Full name > ")
    email = input("Institutional email > ")
    password = getpass.getpass("New password > ")
    if password != getpass.getpass("Confirm > "):
        raise SystemExit("Passwords differ.")
    try:
        with Site.from_env(os.environ).runtime_lock():
            add_reviewer(name, email, password)
    except Exception:
        raise SystemExit("Administrator creation failed. Check the account details and site configuration.") from None
    print("Site administrator created. Complete MFA enrollment before use.")
