#!/usr/bin/env python3

import argparse
import fcntl
import hashlib
import json
import os
import re
import uuid

from pathlib import Path


GENERATION_PATTERN = re.compile(r"[0-9a-f]{32}")
VERSION_PATTERN = re.compile(r"(?:preview|[0-9]+\.[0-9]+)")
HASH_PATTERN = re.compile(r"[0-9a-f]{64}")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def validate_generation_id(value):
    require(
        isinstance(value, str)
        and GENERATION_PATTERN.fullmatch(value),
        "Invalid generation ID."
    )


def validate_version_id(value):
    require(
        isinstance(value, str)
        and VERSION_PATTERN.fullmatch(value),
        "Invalid documentation version ID."
    )


def get_versions(manifest):
    require(
        manifest.get("schemaVersion") == 1,
        "Unsupported manifest schema."
    )

    versions = manifest.get("versions")

    require(
        isinstance(versions, list),
        "Invalid manifest versions."
    )

    result = {}

    for version in versions:
        version_id = version.get("id")

        validate_version_id(version_id)

        require(
            version_id not in result,
            f"Duplicate version: {version_id}"
        )

        validate_generation_id(version.get("generationId"))

        require(
            version.get("hasApiReference") is True,
            f"Missing API reference: {version_id}"
        )

        result[version_id] = version

    return result


def get_bundle_path(storage, version):
    version_id = version["id"]
    generation_id = version["generationId"]

    validate_version_id(version_id)
    validate_generation_id(generation_id)

    return storage / "generations" / version_id / generation_id


def validate_bundle(bundle, version):
    require(bundle.is_dir(), f"Missing bundle: {bundle}")

    for path in bundle.rglob("*"):
        require(
            not path.is_symlink(),
            f"Symbolic links are not allowed: {path}"
        )

        require(
            path.is_file() or path.is_dir(),
            f"Unsupported filesystem entry: {path}"
        )

    guides = read_json(bundle / "docs" / "docs-index.json")

    require(
        isinstance(guides, list) and len(guides) > 0,
        "Invalid guides index."
    )

    for guide in guides:
        slug = guide.get("Slug") or guide.get("slug")

        require(
            isinstance(slug, str) and slug,
            "Missing guide slug."
        )

        segments = slug.split("/")

        require(
            all(
                segment
                and segment not in (".", "..")
                and "\\" not in segment
                and ":" not in segment
                and "%" not in segment
                for segment in segments
            ),
            f"Invalid guide slug: {slug}"
        )

        path = bundle / "docs" / f"{slug}.json"

        require(
            path.is_file(),
            f"Missing guide: {slug}"
        )

    api = read_json(bundle / "api" / "index.json")

    require(
        api.get("schemaVersion") == 1,
        "Unsupported API index schema."
    )

    require(
        set(api.get("targetFrameworks", []))
        == set(version.get("targetFrameworks", [])),
        "Target framework mismatch."
    )

    types = api.get("types")

    require(
        isinstance(types, list) and len(types) > 0,
        "Invalid API type index."
    )

    seen = set()

    for item in types:
        type_id = item.get("id")

        require(
            isinstance(type_id, str)
            and HASH_PATTERN.fullmatch(type_id),
            "Invalid API type ID."
        )

        require(
            type_id not in seen,
            f"Duplicate API type: {type_id}"
        )

        seen.add(type_id)

        path = bundle / "api" / "types" / f"{type_id}.json"

        require(
            path.is_file(),
            f"Missing API type: {type_id}"
        )


def atomic_write(path, content):
    temporary = path.parent / f".manifest-{uuid.uuid4().hex}.tmp"

    try:
        with temporary.open("xb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())

        os.chmod(temporary, 0o644)

        os.replace(temporary, path)

        directory_fd = os.open(path.parent, os.O_DIRECTORY)

        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

    finally:
        temporary.unlink(missing_ok=True)


def publish(root, publication_id):
    validate_generation_id(publication_id)

    storage = root / "documentation"
    history = root / "documentation-history"

    incoming = root / "staging" / publication_id

    descriptor_path = incoming / "publication.json"
    candidate_manifest_path = incoming / "versions.json"
    candidate_bundle = incoming / "bundle"

    active_manifest_path = storage / "versions.json"

    descriptor = read_json(descriptor_path)

    require(
        descriptor.get("schemaVersion") == 1,
        "Unsupported publication schema."
    )

    require(
        descriptor.get("publicationId") == publication_id,
        "Publication ID mismatch."
    )

    version_id = descriptor.get("documentationId")
    generation_id = descriptor.get("generationId")

    validate_version_id(version_id)
    validate_generation_id(generation_id)

    require(
        sha256(candidate_manifest_path)
        == descriptor.get("manifestSha256"),
        "Candidate manifest checksum mismatch."
    )

    candidate_manifest = read_json(candidate_manifest_path)
    candidate_versions = get_versions(candidate_manifest)

    require(
        version_id in candidate_versions,
        "Candidate version is missing."
    )

    candidate = candidate_versions[version_id]

    require(
        candidate["generationId"] == generation_id,
        "Candidate generation mismatch."
    )

    validate_bundle(candidate_bundle, candidate)

    validate_checksums(
        candidate_bundle,
        incoming / "checksums.json",
        descriptor
    )

    storage.mkdir(parents=True, exist_ok=True)
    history.mkdir(parents=True, exist_ok=True)

    lock_path = root / ".remote-publication.lock"

    with lock_path.open("a+b") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)

        current_hash = (
            sha256(active_manifest_path)
            if active_manifest_path.exists()
            else None
        )

        require(
            "expectedManifestSha256" in descriptor
            and current_hash
            == descriptor["expectedManifestSha256"],
            "Production manifest changed. Rebuild publication."
        )

        current_manifest = (
            read_json(active_manifest_path)
            if active_manifest_path.exists()
            else {"schemaVersion": 1, "versions": []}
        )

        current_versions = get_versions(current_manifest)

        validate_release_transition(
            current_versions.get(version_id),
            candidate
        )

        expected_other_versions = {
            key: value
            for key, value in current_versions.items()
            if key != version_id
        }

        candidate_other_versions = {
            key: value
            for key, value in candidate_versions.items()
            if key != version_id
        }

        require(
            expected_other_versions == candidate_other_versions,
            "Publication modifies unrelated documentation versions."
        )

        target = get_bundle_path(storage, candidate)

        require(
            not target.exists(),
            "Generation already exists."
        )

        target.parent.mkdir(parents=True, exist_ok=True)

        require(
            candidate_bundle.stat().st_dev
            == target.parent.stat().st_dev,
            "Staging and storage must use the same filesystem."
        )

        for key, version in candidate_versions.items():
            if key != version_id:
                validate_bundle(
                    get_bundle_path(storage, version),
                    version
                )

        os.rename(candidate_bundle, target)

        if active_manifest_path.exists():
            snapshot_id = uuid.uuid4().hex

            atomic_write(
                history / f"{snapshot_id}.json",
                active_manifest_path.read_bytes()
            )

            print(f"Rollback snapshot: {snapshot_id}")

        atomic_write(
            active_manifest_path,
            candidate_manifest_path.read_bytes()
        )

        print(f"Published version: {version_id}")
        print(f"Active generation: {generation_id}")


    def validate_checksums(bundle, checksum_path, descriptor):
        require(
            sha256(checksum_path)
            == descriptor.get("bundleChecksumsSha256"),
            "Bundle checksum inventory mismatch."
    )

    expected = read_json(checksum_path)

    require(
        isinstance(expected, dict) and expected,
        "Invalid checksum inventory."
    )

    actual = {}

    for path in bundle.rglob("*"):
        require(
            not path.is_symlink(),
            f"Symbolic links are not allowed: {path}"
        )

        if path.is_dir():
            continue

        require(
            path.is_file(),
            f"Invalid filesystem entry: {path}"
        )

        relative = path.relative_to(bundle).as_posix()

        actual[relative] = sha256(path)

    require(
        actual.keys() == expected.keys(),
        "Bundle file inventory mismatch."
    )

    for name, expected_hash in expected.items():
        require(
            actual[name] == expected_hash,
            f"Bundle checksum mismatch: {name}"
        )

    def parse_release_version(value):
        require(
            isinstance(value, str),
            "Invalid release version."
    )

    match = re.fullmatch(
        r"(0|[1-9][0-9]*)\."
        r"(0|[1-9][0-9]*)\."
        r"(0|[1-9][0-9]*)"
        r"(?:-([0-9A-Za-z-]+"
        r"(?:\.[0-9A-Za-z-]+)*))?",
        value
    )

    require(
        match is not None,
        f"Invalid release version: {value}"
    )

    major, minor, patch, prerelease = match.groups()

    identifiers = []

    if prerelease:
        for part in prerelease.split("."):
            if part.isdigit():
                identifiers.append((0, int(part)))
            else:
                identifiers.append((1, part.lower()))

    return (
        int(major),
        int(minor),
        int(patch),
        0 if prerelease else 1,
        tuple(identifiers)
    )


def validate_release_transition(previous, candidate):
    new_version = parse_release_version(
        candidate.get("releaseVersion")
    )

    require(
        new_version[:3] >= (0, 2, 0),
        "Unsupported documentation release."
    )

    expected_id = (
        "preview"
        if new_version[3] == 0
        else f"{new_version[0]}.{new_version[1]}"
    )

    expected_channel = (
        "preview"
        if new_version[3] == 0
        else "stable"
    )

    require(
        candidate.get("id") == expected_id,
        "Release version ID mismatch."
    )

    require(
        candidate.get("channel") == expected_channel,
        "Release channel mismatch."
    )

    for field in (
        "releaseCommitSha",
        "documentationCommitSha",
        "apiReferenceCommitSha"
    ):
        value = candidate.get(field)

        require(
            isinstance(value, str)
            and re.fullmatch(
                r"(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})",
                value
            ),
            f"Invalid revision: {field}"
        )

    if previous is None:
        return

    old_version = parse_release_version(
        previous["releaseVersion"]
    )

    require(
        new_version >= old_version,
        "Documentation release downgrade is not allowed."
    )

    if new_version == old_version:
        require(
            candidate["releaseCommitSha"].lower()
            == previous["releaseCommitSha"].lower(),
            "Release commit cannot be changed."
        )

        require(
            set(candidate.get("targetFrameworks", []))
            == set(previous.get("targetFrameworks", [])),
            "Released target frameworks cannot be changed."
        )

    def list_snapshots(root):
        history = root / "documentation-history"

    if not history.exists():
        print("No manifest snapshots found.")
        return

    snapshots = sorted(
        history.glob("*.json"),
        key=lambda path: path.stat().st_mtime,
        reverse=True
    )

    for snapshot in snapshots:
        if not GENERATION_PATTERN.fullmatch(snapshot.stem):
            continue

        manifest = read_json(snapshot)

        versions = get_versions(manifest)

        releases = ", ".join(
            version["releaseVersion"]
            for version in versions.values()
        )

        print(f"{snapshot.stem}  {releases}")


def rollback(root, snapshot_id):
    validate_generation_id(snapshot_id)

    storage = root / "documentation"
    history = root / "documentation-history"

    active_manifest_path = storage / "versions.json"
    snapshot_path = history / f"{snapshot_id}.json"

    lock_path = root / ".remote-publication.lock"

    with lock_path.open("a+b") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)

        require(
            active_manifest_path.is_file(),
            "Active manifest does not exist."
        )

        require(
            snapshot_path.is_file(),
            "Rollback snapshot does not exist."
        )

        manifest = read_json(snapshot_path)

        versions = get_versions(manifest)

        require(
            bool(versions),
            "Cannot restore an empty manifest."
        )

        for version in versions.values():
            validate_bundle(
                get_bundle_path(storage, version),
                version
            )

        recovery_id = uuid.uuid4().hex

        atomic_write(
            history / f"{recovery_id}.json",
            active_manifest_path.read_bytes()
        )

        atomic_write(
            active_manifest_path,
            snapshot_path.read_bytes()
        )

        print(f"Restored snapshot: {snapshot_id}")
        print(f"Recovery snapshot: {recovery_id}")

def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--root",
        default="/srv/ultimateauth"
    )

    operations = parser.add_mutually_exclusive_group(
        required=True
    )

    operations.add_argument("--publication-id")
    operations.add_argument("--rollback")
    operations.add_argument(
        "--list-snapshots",
        action="store_true"
    )

    args = parser.parse_args()

    root = Path(args.root).resolve()

    if args.list_snapshots:
        list_snapshots(root)

    elif args.rollback:
        rollback(root, args.rollback)

    else:
        publish(root, args.publication_id)

if __name__ == "__main__":
    main()
