"""Repair the SDK archive compression while preserving the existing URL patch."""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

from client_patch import HASHES, atomic_copy, digest, patch_sdk, require_game_stopped

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "analysis"))
from unity_assets import bundle_files, repack_bundle

RELATIVE = "PetitPlanet_Data/StreamingAssets/MiHoYoSDKRes/PC/mihoyo_sdk_res"
STAGING = ROOT / "state/client-patch"
REPAIR = ROOT / "state/sdk-bundle-repair"


def stage():
    import UnityPy
    manifest = json.loads((STAGING / "manifest.json").read_text(encoding="utf-8"))
    original = STAGING / "originals" / RELATIVE
    if digest(original) != HASHES[RELATIVE]:
        raise ValueError("Original SDK backup fingerprint is invalid")
    current_record = next(row for row in manifest["files"] if row["path"] == RELATIVE)
    files = bundle_files(original)
    candidates = [name for name in files if not name.endswith(".resS")]
    if len(candidates) != 1:
        raise ValueError("Unexpected SDK bundle directory")
    files[candidates[0]], _ = patch_sdk(files[candidates[0]], manifest["origin"])
    packed = repack_bundle(original, files)
    REPAIR.mkdir(parents=True, exist_ok=True)
    target = REPAIR / "mihoyo_sdk_res"
    target.write_bytes(packed)
    if bundle_files(target) != files:
        raise ValueError("Repaired archive failed complete content comparison")
    environment = UnityPy.load(str(target))
    objects = list(environment.objects)
    text_assets = [obj.read() for obj in objects if obj.type.name == "TextAsset"]
    matches = [asset for asset in text_assets if asset.m_Name == "server_pc"]
    if len(matches) != 1:
        raise ValueError("Independent reader could not find the SDK configuration")
    raw_script = matches[0].m_Script
    if isinstance(raw_script, bytes):
        raw_script = raw_script.decode("utf-8")
    profiles = json.loads(raw_script)
    local_profiles = [p for p in profiles if p.get("game_key") == "hyg_cn"]
    if not local_profiles or any(not p["url"]["loadConfig"].startswith(manifest["origin"] + "/") for p in local_profiles):
        raise ValueError("Independent SDK URL verification failed")
    result = dict(client=manifest["client"], relative=RELATIVE, origin=manifest["origin"],
        previous_sha256=current_record["patched_sha256"], repaired_sha256=digest(target),
        size=len(packed), independent_reader="UnityPy 1.25.4", objects=len(objects),
        text_assets=len(text_assets), complete_content_comparison=True,
        actual_client_acceptance_verified=False, applied=False)
    (REPAIR / "manifest.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def apply():
    require_game_stopped()
    report_path = REPAIR / "manifest.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    manifest_path = STAGING / "manifest.json"
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    client_target = Path(manifest["client"]) / RELATIVE
    staged_target = STAGING / RELATIVE
    replacement = REPAIR / "mihoyo_sdk_res"
    if digest(replacement) != report["repaired_sha256"]:
        raise ValueError("Repaired archive has changed")
    if (report["applied"] and digest(client_target) == report["repaired_sha256"]
            and digest(staged_target) == report["repaired_sha256"]):
        return report
    if (report["client"] != manifest["client"] or
            digest(client_target) != report["previous_sha256"] or
            digest(staged_target) != report["previous_sha256"]):
        raise ValueError("Current client does not match the SDK patch being repaired")
    previous = REPAIR / "previous-patched-sdk.bundle"
    if previous.exists():
        if digest(previous) != report["previous_sha256"]:
            raise ValueError("An unrelated repair backup exists")
    else:
        shutil.copy2(client_target, previous)
    committed = []
    try:
        for destination in (client_target, staged_target):
            atomic_copy(replacement, destination)
            committed.append(destination)
            if digest(destination) != report["repaired_sha256"]:
                raise ValueError("Installed SDK archive failed fingerprint verification")
        record = next(row for row in manifest["files"] if row["path"] == RELATIVE)
        record.update(patched_sha256=report["repaired_sha256"], size=report["size"])
        manifest["sdk_archive_compression"] = "LZ4HC with raw fallback for incompressible blocks"
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    except Exception:
        for destination in reversed(committed):
            atomic_copy(previous, destination)
        manifest_path.write_bytes(manifest_bytes)
        raise
    report["applied"] = True
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("stage", "apply"))
    args = parser.parse_args()
    print(json.dumps(stage() if args.action == "stage" else apply(), indent=2))
