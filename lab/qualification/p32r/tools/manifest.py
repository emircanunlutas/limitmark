"""Hash an explicit file tree without following links. Manifests cover bytes, not provenance."""
import argparse
import hashlib
import json
from pathlib import Path


def manifest(root, destination):
    if not root.is_dir() or root.is_symlink():
        raise ValueError("Manifest root must be a regular directory")
    output = {}
    for path in sorted(root.rglob("*")):
        if path == destination:
            continue
        if path.is_symlink():
            raise ValueError(f"Unexpected symlink: {path.relative_to(root)}")
        if path.is_dir():
            continue
        if not path.is_file():
            raise ValueError(f"Unexpected node: {path.relative_to(root)}")
        with path.open("rb") as stream:
            output[path.relative_to(root).as_posix()] = {"sha256": hashlib.file_digest(stream, "sha256").hexdigest(),
                                                        "bytes": stream.tell()}
    if not output:
        raise ValueError("Empty evidence tree")
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["create", "verify"])
    parser.add_argument("root", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    actual = manifest(args.root.absolute(), args.destination.absolute())
    if args.action == "create":
        with args.destination.open("x", encoding="utf-8") as stream:
            json.dump(actual, stream, indent=2, sort_keys=True)
            stream.write("\n")
    else:
        expected = json.loads(args.destination.read_text(encoding="utf-8"))
        if actual != expected:
            raise SystemExit(f"Manifest mismatch: {sorted(key for key in actual.keys() | expected.keys() if actual.get(key) != expected.get(key))}")
    print(f"{args.action}: {len(actual)} files")
