"""Stage, apply, or restore the exact CNRELWin1.0.0 URL redirect patch."""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import shutil
import struct
import sys
from ctypes import wintypes
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "analysis"))
from literals import BINARY_SHA256
from native_static import PE
from unity_assets import bundle_files, repack_bundle, text_assets

HASHES = {
    "GameAssembly.dll": BINARY_SHA256,
    "PetitPlanet_Data/resources.assets": "e8d5a6418c75e08a16e18ec132cc61f2a36a9688b7d6d4ecb87c21b1b310b735",
    "PetitPlanet_Data/StreamingAssets/MiHoYoSDKRes/PC/mihoyo_sdk_res": "37280d418e4d32ff68f66ff7cc20c8a0caa235e975c119fe556c8539a483b650",
    "PetitPlanet_Data/sharedassets0.assets": "3e8641a95ffa1bf0407af782485c995aefb2384bbf05542fda454b359e7abfe3",
}


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def native_hash(data, salt):
    value = 0x4E67C6A7
    for char in data:
        value = (value ^ salt ^ (((value << 5) + (value >> 2) + char) & 0xFFFFFFFF)) & 0xFFFFFFFF
    return value


def patch_binary(path, origin):
    pe = PE(path)
    raw = bytearray(pe.data)
    url_rva, version_rva, salt_rva, check_rva = 0x4943714, 0x4943819, 0x494385A, 0x494385E
    original = pe.read(url_rva, 0x104).split(b"\0", 1)[0]
    version = pe.read(version_rva, 64).split(b"\0", 1)[0]
    salt = pe.u32(salt_rva)
    if native_hash(original + version, salt) != pe.u32(check_rva):
        raise ValueError("Original native dispatch checksum does not match")
    replacement = origin.encode("ascii")
    if len(replacement) >= 0x104:
        raise ValueError("Dispatch URL is too long")
    start = pe.offset(url_rva)
    raw[start:start + 0x104] = replacement.ljust(0x104, b"\0")
    struct.pack_into("<I", raw, pe.offset(check_rva), native_hash(replacement + version, salt))
    if len(raw) != len(pe.data):
        raise ValueError("Native image size changed")
    if native_hash(raw[start:start + 0x104].split(b"\0", 1)[0] + version, salt) != struct.unpack_from("<I", raw, pe.offset(check_rva))[0]:
        raise ValueError("Patched native dispatch checksum failed")
    return bytes(raw), dict(dispatch_url=origin, version=version.decode(),
        original_checksum_verified=True, patched_checksum_verified=True,
        changed_rvas=[hex(url_rva), hex(check_rva)])


def patch_sdk(data, origin):
    assets = [a for a in text_assets(data) if a["name"] == "server_pc"]
    if len(assets) != 1:
        raise ValueError("Expected exactly one SDK server_pc TextAsset")
    original = assets[0]["content"]
    config = json.loads(original)
    changed = 0
    def visit(value):
        nonlocal changed
        if isinstance(value, str) and value.startswith(("https://", "http://")):
            old, local = urlsplit(value), urlsplit(origin)
            changed += 1
            return urlunsplit((local.scheme, local.netloc, old.path, old.query, old.fragment))
        if isinstance(value, dict):
            return {k: visit(v) for k, v in value.items()}
        if isinstance(value, list):
            return [visit(v) for v in value]
        return value
    profiles = 0
    for index, profile in enumerate(config):
        if profile.get("game_key") == "hyg_cn":
            config[index] = visit(profile)
            profiles += 1
    if not profiles:
        raise ValueError("Missing hyg_cn SDK profile")
    replacement = json.dumps(config, ensure_ascii=False, separators=(",", ":")).encode()
    if len(replacement) > len(original) or data.count(original) != 1:
        raise ValueError("SDK configuration cannot be replaced in place")
    patched = data.replace(original, replacement.ljust(len(original), b" "), 1)
    check = next(a for a in text_assets(patched) if a["name"] == "server_pc")
    if json.loads(check["content"]) != config:
        raise ValueError("Patched SDK TextAsset failed verification")
    return patched, dict(rewritten_urls=changed, profiles=profiles, serialized_size_preserved=True)


def patch_dispatch_asset(data, origin):
    replacements = []
    for host in ("prod-global-cn-dp0001.hygxbgd.com", "prod-global-cn-dp0002.hygxbgd.com"):
        previous = ("https://" + host + "/query_region_list").encode("ascii")
        if data.count(previous) != 1:
            raise ValueError("Expected one serialized primary/backup CN dispatch URL")
        position = data.index(previous)
        if struct.unpack_from("<I", data, position - 4)[0] != len(previous):
            raise ValueError("Dispatch URL is not the expected Unity serialized string")
        # Repeated path separators preserve the exact serialized string length;
        # the HTTP service normalizes them before routing. No object offsets or
        # neighboring configuration fields need to change.
        suffix = b"query_region_list"
        padding = len(previous) - len(origin.encode("ascii")) - len(suffix)
        if padding < 1:
            raise ValueError("Local dispatch URL does not fit the serialized field")
        replacement = origin.encode("ascii") + b"/" * padding + suffix
        data = data.replace(previous, replacement, 1)
        replacements.append(dict(offset=position, bytes=len(previous), url=replacement.decode()))
    return data, dict(serialized_sizes_preserved=True, dispatch_urls=replacements)


def stage(client, output, port=21011):
    client, output = Path(client).resolve(), Path(output).resolve()
    if output.exists():
        raise FileExistsError("Staging directory already exists; choose a new --stage")
    if not 0 < port < 65536:
        raise ValueError("Invalid HTTP port")
    for relative, expected in HASHES.items():
        if digest(client / relative) != expected:
            raise ValueError("Unsupported file fingerprint: " + relative)
    origin = f"http://127.0.0.1:{port}"
    binary, native_info = patch_binary(client / "GameAssembly.dll", origin)
    resources, builtin_info = patch_sdk((client / "PetitPlanet_Data/resources.assets").read_bytes(), origin)
    bundle_path = client / "PetitPlanet_Data/StreamingAssets/MiHoYoSDKRes/PC/mihoyo_sdk_res"
    files = bundle_files(bundle_path)
    candidates = [name for name in files if not name.endswith(".resS")]
    if len(candidates) != 1:
        raise ValueError("Unexpected SDK bundle contents")
    files[candidates[0]], bundle_info = patch_sdk(files[candidates[0]], origin)
    bundle = repack_bundle(bundle_path, files)
    game_config, game_config_info = patch_dispatch_asset((client / "PetitPlanet_Data/sharedassets0.assets").read_bytes(), origin)
    contents = dict(zip(HASHES, (binary, resources, bundle, game_config)))
    output.mkdir(parents=True)
    records = []
    for relative, data in contents.items():
        path = output / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        records.append(dict(path=relative, original_sha256=HASHES[relative],
                            patched_sha256=digest(path), size=len(data)))
    if bundle_files(output / records[2]["path"]) != files:
        raise ValueError("Repacked SDK bundle did not round trip")
    if any(digest(client / rel) != expected for rel, expected in HASHES.items()):
        raise ValueError("Original client files changed while staging")
    result = dict(client=str(client), origin=origin, build="CNRELWin1.0.0", files=records,
        native=native_info, builtin_sdk=builtin_info, bundled_sdk=bundle_info, game_dispatch=game_config_info,
        applied=False, actual_client_acceptance_verified=False)
    (output / "manifest.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def require_game_stopped():
    if os.name != "nt":
        return
    class ProcessEntry(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateToolhelp32Snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)
    kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.Process32FirstW.argtypes = kernel.Process32NextW.argtypes = (wintypes.HANDLE, ctypes.POINTER(ProcessEntry))
    handle = kernel.CreateToolhelp32Snapshot(2, 0)
    if handle == ctypes.c_void_p(-1).value:
        raise OSError(ctypes.get_last_error(), "Cannot enumerate game processes")
    try:
        row = ProcessEntry()
        row.dwSize = ctypes.sizeof(row)
        exists = kernel.Process32FirstW(handle, ctypes.byref(row))
        while exists:
            if row.szExeFile.lower() == "petitplanet.exe":
                raise RuntimeError("Close PetitPlanet before applying or restoring the patch")
            exists = kernel.Process32NextW(handle, ctypes.byref(row))
    finally:
        kernel.CloseHandle(handle)


def atomic_copy(source, destination):
    temporary = destination.with_name(destination.name + ".petitplanet-local.tmp")
    if temporary.exists():
        raise FileExistsError(str(temporary))
    try:
        shutil.copy2(source, temporary)
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def apply_or_restore(staging, restore=False):
    require_game_stopped()
    staging = Path(staging).resolve()
    manifest = json.loads((staging / "manifest.json").read_text(encoding="utf-8"))
    client = Path(manifest["client"]).resolve()
    records = manifest["files"]
    recorded = {r["path"] for r in records}
    legacy = set(HASHES) - {"PetitPlanet_Data/sharedassets0.assets"}
    if recorded not in (set(HASHES), legacy) or len(records) != len(recorded):
        raise ValueError("Invalid patch manifest file list")
    backup = staging / "originals"
    for record in records:
        relative = record["path"]
        if record["original_sha256"] != HASHES[relative] or digest(staging / relative) != record["patched_sha256"]:
            raise ValueError("Staging integrity failed: " + relative)
        expected = record["patched_sha256"] if restore else record["original_sha256"]
        if digest(client / relative) != expected:
            raise ValueError("Client has changed or operation already performed: " + relative)
        saved = backup / relative
        if restore:
            if not saved.is_file() or digest(saved) != record["original_sha256"]:
                raise ValueError("Original backup is missing or has changed")
        elif saved.exists() and digest(saved) != record["original_sha256"]:
            raise ValueError("Refusing to overwrite a different backup")
    if not restore:
        for record in records:
            saved = backup / record["path"]
            saved.parent.mkdir(parents=True, exist_ok=True)
            if not saved.exists():
                shutil.copy2(client / record["path"], saved)
            if digest(saved) != record["original_sha256"]:
                raise ValueError("Backup verification failed")
    committed = []
    try:
        for record in records:
            relative = record["path"]
            atomic_copy((backup if restore else staging) / relative, client / relative)
            committed.append(record)
            if digest(client / relative) != record["original_sha256" if restore else "patched_sha256"]:
                raise ValueError("Installed file verification failed")
    except Exception:
        for record in reversed(committed):
            atomic_copy((staging if restore else backup) / record["path"], client / record["path"])
        raise
    manifest["applied"] = not restore
    (staging / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return dict(applied=not restore, client=str(client), backup=str(backup), files=len(records))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("stage", "apply", "restore"))
    parser.add_argument("--client", type=Path, default=Path(r"D:\PetitPlanet Game"))
    parser.add_argument("--stage", type=Path, default=ROOT / "state/client-patch")
    parser.add_argument("--port", type=int, default=21011)
    args = parser.parse_args()
    result = stage(args.client, args.stage, args.port) if args.action == "stage" else apply_or_restore(args.stage, args.action == "restore")
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
