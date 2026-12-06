"""Add the scene-config primary/backup dispatch redirects to the existing patch."""
from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

from client_patch import HASHES, atomic_copy, digest, patch_dispatch_asset, require_game_stopped

ROOT = Path(__file__).resolve().parent.parent
STAGING = ROOT / "state/client-patch"
REPAIR = ROOT / "state/dispatch-redirect-repair"
RELATIVE = "PetitPlanet_Data/sharedassets0.assets"


def stage():
    import UnityPy
    manifest = json.loads((STAGING / "manifest.json").read_text(encoding="utf-8"))
    source = Path(manifest["client"]) / RELATIVE
    if digest(source) != HASHES[RELATIVE]:
        raise ValueError("Unsupported scene configuration fingerprint")
    original = source.read_bytes()
    patched, info = patch_dispatch_asset(original, manifest["origin"])
    REPAIR.mkdir(parents=True, exist_ok=True)
    target = REPAIR / "sharedassets0.assets"
    target.write_bytes(patched)
    before = {o.path_id: o.get_raw_data() for o in UnityPy.load(str(source)).objects}
    after = {o.path_id: o.get_raw_data() for o in UnityPy.load(str(target)).objects}
    if set(before) != set(after) or any(len(after[k]) != len(before[k]) for k in before):
        raise ValueError("Serialized object sizes or identities changed")
    changed = [k for k in before if before[k] != after[k]]
    if changed != [4]:
        raise ValueError("Unexpected objects changed in the scene configuration")
    report = dict(client=manifest["client"], original_sha256=HASHES[RELATIVE],
        patched_sha256=digest(target), size=len(patched), independent_reader="UnityPy 1.25.4",
        changed_object_ids=changed, other_objects_unchanged=True, **info,
        applied=False, actual_client_dispatch_verified=False)
    (REPAIR / "manifest.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def apply():
    require_game_stopped()
    report_path = REPAIR / "manifest.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    manifest_path = STAGING / "manifest.json"
    original_manifest = manifest_path.read_bytes()
    manifest = json.loads(original_manifest)
    client_target = Path(manifest["client"]) / RELATIVE
    staged_target = STAGING / RELATIVE
    replacement = REPAIR / "sharedassets0.assets"
    if report["client"] != manifest["client"] or digest(replacement) != report["patched_sha256"]:
        raise ValueError("Dispatch repair integrity verification failed")
    if report["applied"] and digest(client_target) == report["patched_sha256"]:
        return report
    if digest(client_target) != HASHES[RELATIVE]:
        raise ValueError("Scene configuration has other changes")
    backup = STAGING / "originals" / RELATIVE
    backup.parent.mkdir(parents=True, exist_ok=True)
    if backup.exists():
        if digest(backup) != HASHES[RELATIVE]:
            raise ValueError("Scene configuration backup has changed")
    else:
        shutil.copy2(client_target, backup)
    try:
        atomic_copy(replacement, client_target)
        staged_target.parent.mkdir(parents=True, exist_ok=True)
        atomic_copy(replacement, staged_target)
        if digest(client_target) != report["patched_sha256"]:
            raise ValueError("Installed dispatch configuration failed verification")
        manifest["files"] = [r for r in manifest["files"] if r["path"] != RELATIVE]
        manifest["files"].append(dict(path=RELATIVE, original_sha256=HASHES[RELATIVE],
            patched_sha256=report["patched_sha256"], size=report["size"]))
        manifest["game_dispatch"] = dict(serialized_sizes_preserved=True, dispatch_urls=report["dispatch_urls"])
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    except Exception:
        atomic_copy(backup, client_target)
        manifest_path.write_bytes(original_manifest)
        raise
    report["applied"] = True
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("stage", "apply"))
    args = parser.parse_args()
    print(json.dumps(stage() if args.action == "stage" else apply(), indent=2))
