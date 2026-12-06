"""Enable reversible Unity startup logging for the local client."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path

from client_patch import require_game_stopped

ROOT = Path(__file__).resolve().parent.parent
STATE = ROOT / "state/client-diagnostics"


def prepare(client):
    require_game_stopped()
    client = Path(client).resolve()
    path = client / "PetitPlanet_Data/boot.config"
    original = path.read_bytes()
    changed = b"".join(line for line in original.splitlines(keepends=True)
                       if line.split(b"=", 1)[0].strip() != b"nolog")
    STATE.mkdir(parents=True, exist_ok=True)
    backup = STATE / "original.boot.config"
    report_path = STATE / "manifest.json"
    if report_path.exists():
        old = json.loads(report_path.read_text(encoding="utf-8"))
        current_hash = hashlib.sha256(original).hexdigest()
        if old["client"] != str(client) or current_hash not in (old["original_sha256"], old["logging_sha256"]):
            raise ValueError("boot.config has other changes; refusing to overwrite its backup")
        if not backup.exists() or hashlib.sha256(backup.read_bytes()).hexdigest() != old["original_sha256"]:
            raise ValueError("Original boot.config backup is missing or changed")
    else:
        if backup.exists():
            raise FileExistsError("An unrelated boot.config backup already exists")
        backup.write_bytes(original)
        report = dict(client=str(client), original_sha256=hashlib.sha256(original).hexdigest(),
                      logging_sha256=hashlib.sha256(changed).hexdigest(),
                      log=str(ROOT / "state/client.log"), change="Remove only the nolog boot option")
        report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    if changed != original:
        temporary = path.with_name("boot.config.petitplanet-logging.tmp")
        if temporary.exists():
            raise FileExistsError(str(temporary))
        try:
            temporary.write_bytes(changed)
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
    print("Startup logging is ready. Log: " + str(ROOT / "state/client.log"))


def restore():
    require_game_stopped()
    report = json.loads((STATE / "manifest.json").read_text(encoding="utf-8"))
    backup = (STATE / "original.boot.config").read_bytes()
    path = Path(report["client"]) / "PetitPlanet_Data/boot.config"
    if (hashlib.sha256(backup).hexdigest() != report["original_sha256"] or
            hashlib.sha256(path.read_bytes()).hexdigest() not in (report["original_sha256"], report["logging_sha256"])):
        raise ValueError("boot.config changed; refusing to overwrite it")
    path.write_bytes(backup)
    print("Original startup logging setting restored.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "restore"))
    parser.add_argument("--client", type=Path, default=Path(r"D:\PetitPlanet Game"))
    args = parser.parse_args()
    prepare(args.client) if args.action == "prepare" else restore()
