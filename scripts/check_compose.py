"""Render each topology with disposable values. No Docker daemon or live environment required."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[1]


def render(command, files, env, empty):
    opts = ["--env-file", str(empty)]
    for path in files:
        opts.extend(["-f", str(ROOT / path)])
    p = subprocess.run([*command, *opts, "config", "--format", "json"], env=env,
                       cwd=ROOT, capture_output=True, text=True, timeout=60)
    if p.returncode:
        raise RuntimeError(f"Failed to render {files}: {p.stderr[:400]}")
    return json.loads(p.stdout)


def main(binary):
    command = [binary] if binary else ["docker", "compose"]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        empty = root / "empty.env"
        empty.touch()
        env = {k:v for k,v in os.environ.items() if k.upper() in {
            "PATH","SYSTEMROOT","TEMP","TMP","HOME","USERPROFILE","LOCALAPPDATA","APPDATA","COMSPEC"}}
        env.update(PUBLIC_BASE_URL="https://site.example.invalid", GANACHE_URL="https://node.example.invalid",
                   SHC_SITE_ID="HOSP-CI", SHC_SITE_STORE_ID=str(uuid.uuid4()), CLAMAV_HOST="scanner.example.invalid",
                   SHC_SECRET_DIR=str(root), SHC_REGISTRY_MANIFEST=str(root/"deployment.json"),
                   SHC_IMAGE_REPO="registry.example.invalid/portal", SHC_IMAGE_SHA256="a"*64, SHC_MANIFEST_SHA256="b"*64)
        for k in ("MYSQL_PASSWORD","MYSQL_ROOT_PASSWORD","MFA_ENCRYPTION_KEY","KMS_MASTER_KEK",
                  "HOSPITAL_A_KEK","HOSPITAL_B_KEK","CUSTODIAN_API_TOKEN"):
            env[k] = secrets.token_hex(32)
        for key in ("docker-compose.yml","docker-compose.staging-2hospitals.yml","docker-compose.site.yml"):
            render(command, [key], env, empty)
            print("PASS Compose", key)
        for bootstrap in (False, True):
            stack = ["docker-compose.production.yml"] + (["docker-compose.provision.yml"] if bootstrap else [])
            config = render(command, stack, env, empty)
            services = config["services"]
            assert set(services) == {"mysql","portal","gateway"}
            portal, gateway, sql = [services[k] for k in ("portal","gateway","mysql")]
            for service in services.values():
                assert re.search(r"@sha256:[0-9a-f]{64}$", service["image"])
                assert "build" not in service
            for service in (gateway, portal):
                assert service["read_only"] and "ALL" in service["cap_drop"]
                assert "no-new-privileges:true" in service["security_opt"]
            assert not sql.get("ports") and not portal.get("ports")
            assert len(gateway["ports"]) == 1 and gateway["ports"][0]["host_ip"] == "127.0.0.1"
            assert not set(sql["networks"]).intersection(gateway["networks"])
            assert config["networks"]["accounts"]["internal"]
            assert portal["environment"]["SHC_ENV"] == "production"
            assert not any(env[k] in json.dumps(config) for k in ("MYSQL_PASSWORD","MYSQL_ROOT_PASSWORD","KMS_MASTER_KEK","MFA_ENCRYPTION_KEY"))
            grants = lambda service: {s["source"] for s in service["secrets"]}
            assert grants(gateway) == {"tls_key","tls_chain"}
            assert grants(sql) == {"mysql_password","mysql_root_password"}
            assert grants(portal) == {"mysql_password","mfa_encryption_key","kms_master_kek","redis_url",
                                      "ganache_url"} | ({"bootstrap_admin_email","bootstrap_admin_password"} if bootstrap else set())
            print("PASS Compose", " + ".join(stack), "image pins, networks, ports and secret grants")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without optimization.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compose", help="Path to a standalone Docker Compose v2 executable")
    main(parser.parse_args().compose)
