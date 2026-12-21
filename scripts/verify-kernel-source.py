#!/usr/bin/env python3
"""Bind an exact upstream arm64 kernel artifact to trusted release pins."""
import argparse
import hashlib
import io
import json
import os
import re
import selectors
import stat
import struct
import subprocess
import sys
import time
import zipfile
import zlib
from pathlib import Path

REPOSITORY = "veltile/vmicro"
# The numeric GitHub repository ID does not change when the organisation is
# renamed (bewray -> veltile): 1494298072 still identifies the same upstream.
REPOSITORY_ID = 1494298072
WORKFLOW = ".github/workflows/kernel.yml"
ARTIFACT = "kernel-arm64"
MAX_API = 128 * 1024
MAX_ARCHIVE = 64 * 1024 * 1024
MEMBER_LIMITS = {"Image": 128 * 1024 * 1024, ".config": 2 * 1024 * 1024, "SHA256SUMS": 1024}


def fail_unless(condition, message):
    if not condition:
        raise ValueError(message)


def validate(value, regex, label):
    fail_unless(re.fullmatch(regex, value), f"invalid {label}")
    return value


def positive_id(value):
    return int(validate(value, r"[1-9][0-9]{0,19}", "GitHub ID"))


def matches_number(value, expected):
    return type(value) is int and value == expected


def json_object(pairs):
    result = {}
    for key, value in pairs:
        fail_unless(key not in result, f"duplicate GitHub response field: {key}")
        result[key] = value
    return result


def github_api(endpoint):
    # gh's normal authenticated HTTPS client; do not take API URLs, host,
    # tokens, or response files from the archive.
    command = ["gh", "api", "--hostname", "github.com", "--method", "GET",
               f"repos/{REPOSITORY}/{endpoint}"]
    deadline = time.monotonic() + 45
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process, selectors.DefaultSelector() as poll:
        poll.register(process.stdout, selectors.EVENT_READ)
        response = bytearray()
        try:
            while True:
                remaining = deadline - time.monotonic()
                fail_unless(remaining > 0 and poll.select(remaining), "GitHub API timed out")
                chunk = os.read(process.stdout.fileno(), 8192)
                if not chunk:
                    break
                response.extend(chunk)
                fail_unless(len(response) <= MAX_API, "GitHub response exceeded size bound")
            fail_unless(process.wait(timeout=max(0, deadline - time.monotonic())) == 0,
                        f"GitHub API request failed: {endpoint}")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
    document = json.loads(response, object_pairs_hook=json_object)
    fail_unless(isinstance(document, dict), "GitHub response was not an object")
    return document


def verify_run(run, run_id, attempt, head):
    fail_unless(matches_number(run.get("id"), run_id)
                and matches_number(run.get("run_attempt"), attempt)
                and run.get("head_sha") == head and run.get("path") == WORKFLOW
                and run.get("status") == "completed" and run.get("conclusion") == "success",
                "GitHub run or attempt does not match successful kernel workflow pins")
    for field in ("repository", "head_repository"):
        repo = run.get(field)
        fail_unless(isinstance(repo, dict) and repo.get("full_name") == REPOSITORY
                    and matches_number(repo.get("id"), REPOSITORY_ID),
                    f"GitHub {field} does not match trusted upstream")


def verify_artifact(artifact, artifact_id, name, run_id, head, archive_sha):
    fail_unless(matches_number(artifact.get("id"), artifact_id)
                and artifact.get("name") == name and artifact.get("expired") is False
                and artifact.get("digest") == "sha256:" + archive_sha,
                "GitHub artifact does not match ID, name, freshness or digest pins")
    run = artifact.get("workflow_run")
    fail_unless(isinstance(run, dict) and matches_number(run.get("id"), run_id)
                and run.get("head_sha") == head
                and matches_number(run.get("repository_id"), REPOSITORY_ID)
                and matches_number(run.get("head_repository_id"), REPOSITORY_ID),
                "GitHub artifact does not belong to pinned upstream run/head")
    size = artifact.get("size_in_bytes")
    fail_unless(type(size) is int and 0 < size <= MAX_ARCHIVE, "invalid GitHub archive size")
    return size


def archive_snapshot(path, size, archive_sha):
    fail_unless(path.is_absolute(), "archive path must be absolute")
    # O_NONBLOCK prevents waiting on an unexpected special file before fstat.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        metadata = os.fstat(stream.fileno())
        fail_unless(stat.S_ISREG(metadata.st_mode) and metadata.st_size == size,
                    "archive is not a regular file of pinned size")
        data = stream.read(size + 1)
    fail_unless(len(data) == size and hashlib.sha256(data).hexdigest() == archive_sha,
                "archive bytes do not match the pinned GitHub artifact")
    return data


def reject_zip64_extra(data, start, end):
    while start < end:
        fail_unless(start + 4 <= end, "malformed ZIP extra header")
        field, size = struct.unpack_from("<HH", data, start)
        fail_unless(field != 1, "ZIP64 extra fields are unsupported")
        start += 4 + size
        fail_unless(start <= end, "malformed ZIP extra length")


def verify_standard_directory(data):
    # ZipFile can override classic bounds from a ZIP64 locator. Restrict to
    # exact classic layout before calling it, including the local headers.
    end = len(data) - 22
    fail_unless(end >= 0, "truncated ZIP archive")
    fail_unless((end < 20 or data[end - 20:end - 16] != b"PK\x06\x07")
                and (end < 56 or data[end - 56:end - 52] != b"PK\x06\x06"),
                "ZIP64 footer or locator is unsupported")
    signature, disk, dir_disk, disk_count, count, dir_size, dir_offset, comment = (
        struct.unpack_from("<4s4H2LH", data, end)
    )
    fail_unless(signature == b"PK\x05\x06" and disk == dir_disk == comment == 0
                and disk_count == count == len(MEMBER_LIMITS)
                and 0 < dir_size <= 16 * 1024 and dir_offset + dir_size == end,
                "unsupported ZIP directory layout")
    # ZipFile walks by byte size, not the entry count in the footer.
    cursor = dir_offset
    members = []
    for _ in range(count):
        fail_unless(cursor + 46 <= end and data[cursor:cursor + 4] == b"PK\x01\x02",
                    "malformed ZIP directory entry")
        flags, method = struct.unpack_from("<2H", data, cursor + 8)
        crc, compressed, raw = struct.unpack_from("<3I", data, cursor + 16)
        namesize, extrasize, note, disk_start = struct.unpack_from("<4H", data, cursor + 28)
        offset, = struct.unpack_from("<I", data, cursor + 42)
        fail_unless(disk_start == 0 and 0xffffffff not in (compressed, raw, offset),
                    "ZIP64 or split archive is unsupported")
        name_start = cursor + 46
        extra_start = name_start + namesize
        cursor = extra_start + extrasize + note
        fail_unless(cursor <= end, "truncated ZIP directory entry")
        reject_zip64_extra(data, extra_start, extra_start + extrasize)
        members.append((offset, flags, method, crc, compressed, raw, data[name_start:extra_start]))
    fail_unless(cursor == end, "ZIP directory entry count mismatch")
    verify_standard_local_headers(data, members, dir_offset)


def verify_standard_local_headers(data, members, dir_offset):
    members.sort(key=lambda member: member[0])
    fail_unless(members[0][0] == 0, "unexpected data before ZIP members")
    for index, (offset, flags, method, crc, compressed, raw, name) in enumerate(members):
        boundary = members[index + 1][0] if index + 1 < len(members) else dir_offset
        fail_unless(offset + 30 <= boundary <= dir_offset
                    and data[offset:offset + 4] == b"PK\x03\x04",
                    "invalid local ZIP header position")
        local_flags, local_method = struct.unpack_from("<2H", data, offset + 6)
        local_crc, local_compressed, local_raw = struct.unpack_from("<3I", data, offset + 14)
        namesize, extrasize = struct.unpack_from("<2H", data, offset + 26)
        fail_unless(0xffffffff not in (local_compressed, local_raw),
                    "ZIP64 local sizes are unsupported")
        extra_start = offset + 30 + namesize
        payload = extra_start + extrasize
        after_data = payload + compressed
        fail_unless(after_data <= boundary and flags == local_flags and method == local_method
                    and data[offset + 30:extra_start] == name,
                    "local ZIP header does not match central entry")
        reject_zip64_extra(data, extra_start, payload)
        values = (crc, compressed, raw)
        local_values = (local_crc, local_compressed, local_raw)
        if flags & 8:
            fail_unless(local_values in ((0, 0, 0), values), "invalid ZIP descriptor header")
            if boundary - after_data == 16 and data[after_data:after_data + 4] == b"PK\x07\x08":
                after_data += 4
            fail_unless(boundary - after_data == 12
                        and struct.unpack_from("<3I", data, after_data) == values,
                        "invalid or nonstandard ZIP data descriptor")
        else:
            fail_unless(after_data == boundary and local_values == values,
                        "invalid ZIP member bounds or local sizes")


def verify_members(data, image_sha):
    verify_standard_directory(data)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        fail_unless(len(entries) == len(MEMBER_LIMITS)
                    and {entry.filename for entry in entries} == MEMBER_LIMITS.keys(),
                    "archive must contain exactly Image, .config and SHA256SUMS")
        hashes = {}
        checksums = b""
        for entry in entries:
            name = entry.filename
            limit = MEMBER_LIMITS[name]
            fail_unless(entry.orig_filename == name and entry.create_system == 3
                        and stat.S_ISREG(entry.external_attr >> 16)
                        and 0 < entry.file_size <= limit
                        and entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                        and not entry.flag_bits & 1, f"unsupported archive member: {name}")
            digest = hashlib.sha256()
            total = 0
            with archive.open(entry) as stream:
                while chunk := stream.read(1024 * 1024):
                    total += len(chunk)
                    fail_unless(total <= limit, f"oversized archive member: {name}")
                    digest.update(chunk)
                    if name == "SHA256SUMS":
                        checksums += chunk
            fail_unless(total == entry.file_size, f"truncated archive member: {name}")
            hashes[name] = digest.hexdigest()
    fail_unless(hashes["Image"] == image_sha, "uncompressed Image does not match independent pin")
    wanted = f"{hashes['Image']}  Image\n{hashes['.config']}  .config\n".encode("ascii")
    fail_unless(checksums == wanted, "internal kernel artifact checksums do not match member bytes")


def verify(args):
    # The artifact response carries a run ID but no attempt. Refuse any rerun
    # instead of inferring which attempt uploaded the pinned artifact.
    fail_unless(args.attempt == 1, "only first-attempt runs without reruns are supported")
    fail_unless(args.artifact_name == ARTIFACT, "unsupported artifact name")
    head = validate(args.head, r"[0-9a-f]{40}", "workflow head")
    archive_sha = validate(args.archive_sha256, r"[0-9a-f]{64}", "archive digest")
    image_sha = validate(args.image_sha256, r"[0-9a-f]{64}", "Image digest")
    endpoint = f"actions/runs/{args.run}"
    verify_run(github_api(f"{endpoint}/attempts/{args.attempt}"), args.run, args.attempt, head)
    artifact = github_api(f"actions/artifacts/{args.artifact}")
    size = verify_artifact(artifact, args.artifact, args.artifact_name, args.run, head, archive_sha)
    verify_members(archive_snapshot(args.archive, size, archive_sha), image_sha)
    verify_run(github_api(endpoint), args.run, args.attempt, head)
    return {
        "schema_version": 1, "source": "authenticated-github-api",
        "repository": REPOSITORY, "repository_id": REPOSITORY_ID, "workflow": WORKFLOW,
        "run_id": args.run, "run_attempt": args.attempt, "head": head, "artifact_id": args.artifact,
        "artifact_name": args.artifact_name, "archive_sha256": archive_sha,
        "archive_size": size, "image_sha256": image_sha,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("run", type=positive_id)
    parser.add_argument("attempt", type=positive_id)
    parser.add_argument("head")
    parser.add_argument("artifact", type=positive_id)
    parser.add_argument("artifact_name")
    parser.add_argument("archive_sha256")
    parser.add_argument("image_sha256")
    try:
        print(json.dumps(verify(parser.parse_args()), sort_keys=True))
    except (ValueError, OSError, RuntimeError, subprocess.TimeoutExpired,
            zipfile.BadZipFile, zlib.error, RecursionError) as error:
        print(f"kernel source verification refused: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
