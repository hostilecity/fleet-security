#!/usr/bin/env python3
"""Prints the software bill of materials of one agent binary (TRUST-PACK, FR-6.15), as CycloneDX 1.6 JSON.

    scripts/release-sbom.py VERSION TARGET BINARY > fleet-agent-VERSION-TARGET.cdx.json   (run from agent/)
    scripts/release-sbom.py --self-test

What is in it, from `cargo tree` (the dependencies and features this target is built with) and Cargo.lock:

- the binary itself, with its SHA-256, so the file says which binary it describes;
- every crate linked into it (scope `required`), with the checksum in Cargo.lock;
- every crate used only while building it: procedural macros, build scripts, and what those use (scope
  `excluded`, which CycloneDX defines as not part of what is delivered);
- Rust's standard library, by the pinned toolchain's version. For this target it brings the musl C library
  that is linked in; its version is the toolchain's choice and is not stated here.

Test-only dependencies are left out: they are in no release. The output has no time and no random id, so two
builds of one commit give the same bytes; the release workflow publishes the file only if they do. A crate
without a checksum (a path or git dependency) is an error, not an entry with a gap.
"""
import hashlib
import json
import re
import subprocess
import sys
import tomllib

NODE = re.compile(r"(\d+) (\S+) v(\S+)( \(proc-macro\))?(?: \((?!\*|proc-macro)[^)]*\))? \| ([^|]*?)(?: \(\*\))?")
REPOSITORY = "https://github.com/hostilecity/fleet-security"


def cargo_tree(target, edges):
    # No colour, whatever CARGO_TERM_COLOR says (the workflows set it to always): its codes would be read as text.
    command = ["cargo", "--color", "never", "tree", "--locked", "--target", target, "--edges", edges, "--prefix", "depth", "--format", " {p} | {l}"]
    return subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True).stdout


def parse_tree(text):
    """The crates of a `cargo tree`, the root first: {(name, version): {"macro", "license", "uses"}}."""
    crates, path = {}, []
    for line in filter(None, text.splitlines()):
        match = NODE.fullmatch(line)
        if not match:
            raise SystemExit(f"release-sbom: cannot read this line of cargo tree: {line!r}")
        depth, name, version, macro, license_ = match.groups()
        key = (name, version)
        crate = crates.setdefault(key, {"macro": bool(macro), "license": license_, "uses": set()})
        if crate["license"] != license_:
            raise SystemExit(f"release-sbom: two licences for {name} {version}")
        del path[int(depth):]
        if path:
            crates[path[-1]]["uses"].add(key)
        path.append(key)
    return crates


def linked(crates):
    """What the root links in: everything it reaches without passing through a procedural macro."""
    root = next(iter(crates))
    found, queue = {root}, [root]
    while queue:
        for key in crates[queue.pop()]["uses"]:
            if key not in found and not crates[key]["macro"]:
                found.add(key)
                queue.append(key)
    return found


def purl(key):
    return f"pkg:cargo/{key[0]}@{key[1].replace('+', '%2B')}"


def bill(version, target, binary_sha256, rust, normal, everything, checksums):
    root = next(iter(everything))
    if next(iter(normal)) != root:
        raise SystemExit("release-sbom: the two trees have different roots")
    shipped = linked(normal)
    main_ref = f"fleet-agent@{version}"
    std_ref = f"rust-std@{rust}"

    components = [{
        "type": "library", "bom-ref": std_ref, "name": "rust-std", "version": rust, "scope": "required",
        "description": f"Rust's standard library for {target}, from the pinned toolchain, with the C library it links in",
    }]
    dependencies = [{"ref": std_ref}]
    for key in sorted(everything):
        crate = everything[key]
        uses = sorted(purl(used) for used in crate["uses"])
        if key == root:
            dependencies.append({"ref": main_ref, "dependsOn": sorted([*uses, std_ref])})
            continue
        if key not in checksums:
            raise SystemExit(f"release-sbom: {key[0]} {key[1]} has no checksum in Cargo.lock")
        component = {
            "type": "library", "bom-ref": purl(key), "name": key[0], "version": key[1],
            "scope": "required" if key in shipped else "excluded",
            "hashes": [{"alg": "SHA-256", "content": checksums[key]}],
            "purl": purl(key),
        }
        if crate["license"]:
            component["licenses"] = [{"expression": crate["license"].replace("/", " OR ")}]
        components.append(component)
        dependencies.append({"ref": purl(key), **({"dependsOn": uses} if uses else {})})

    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {
            "component": {
                "type": "application", "bom-ref": main_ref, "name": "fleet-agent", "version": version,
                "hashes": [{"alg": "SHA-256", "content": binary_sha256}],
                "licenses": [{"license": {"id": "MIT"}}],
                "externalReferences": [{"type": "vcs", "url": REPOSITORY}],
                "properties": [{"name": "fleet-agent:target", "value": target}],
            },
        },
        "components": components,
        "dependencies": dependencies,
    }


def self_test():
    normal = parse_tree("0 app v0.1.0 (/somewhere) | MIT\n1 a v1.0.0 | MIT/Apache-2.0\n2 b v2.0.0+spec-1 | ISC\n"
                        "1 derive v3.0.0 (proc-macro) | MIT\n2 quote v4.0.0 | MIT\n1 b v2.0.0+spec-1 | ISC (*)\n")
    everything = parse_tree("0 app v0.1.0 (/somewhere) | MIT\n1 a v1.0.0 | MIT/Apache-2.0\n2 b v2.0.0+spec-1 | ISC\n2 cc v5.0.0 | MIT\n"
                            "1 derive v3.0.0 (proc-macro) | MIT\n2 quote v4.0.0 | MIT\n1 b v2.0.0+spec-1 | ISC (*)\n")
    checksums = {key: "0" * 64 for key in everything if key[0] != "app"}
    arguments = ("1.2.3", "x86_64-unknown-linux-musl", "f" * 64, "1.0.0", normal, everything)
    result = bill(*arguments, checksums)
    scopes = {c["name"]: c["scope"] for c in result["components"]}
    assert scopes == {"rust-std": "required", "a": "required", "b": "required", "cc": "excluded", "derive": "excluded", "quote": "excluded"}, scopes
    by_ref = {d["ref"]: d.get("dependsOn", []) for d in result["dependencies"]}
    assert by_ref["fleet-agent@1.2.3"] == ["pkg:cargo/a@1.0.0", "pkg:cargo/b@2.0.0%2Bspec-1", "pkg:cargo/derive@3.0.0", "rust-std@1.0.0"], by_ref
    assert by_ref["pkg:cargo/a@1.0.0"] == ["pkg:cargo/b@2.0.0%2Bspec-1", "pkg:cargo/cc@5.0.0"], by_ref
    assert result["components"][1]["licenses"] == [{"expression": "MIT OR Apache-2.0"}]
    for broken in (lambda: bill(*arguments, {}), lambda: parse_tree("0 app\n")):
        try:
            broken()
        except SystemExit:
            continue
        raise AssertionError("a crate without a checksum, or a line that cannot be read, must stop the script")
    print("release-sbom self-test: ok")


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    if len(sys.argv) != 4:
        raise SystemExit("usage: release-sbom.py VERSION TARGET BINARY")
    version, target, binary = sys.argv[1:]
    with open(binary, "rb") as file:
        sha256 = hashlib.file_digest(file, "sha256").hexdigest()
    with open("rust-toolchain.toml", "rb") as file:
        rust = tomllib.load(file)["toolchain"]["channel"]
    with open("Cargo.lock", "rb") as file:
        packages = tomllib.load(file)["package"]
    checksums = {(p["name"], p["version"]): p["checksum"] for p in packages if "checksum" in p}
    trees = [parse_tree(cargo_tree(target, edges)) for edges in ("normal", "no-dev")]
    print(json.dumps(bill(version, target, sha256, rust, *trees, checksums), indent=2))


if __name__ == "__main__":
    main()
