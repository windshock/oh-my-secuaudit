#!/usr/bin/env python3
"""Extract compiled Spring MVC mappings from one executable Spring Boot JAR."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tempfile
import zipfile

EXTRACTOR = Path(__file__).with_name("ExtractOas.java")


def jar_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def manifest_value(raw, key):
    lines = []
    for line in raw.decode("utf-8", errors="replace").replace("\r\n", "\n").split("\n"):
        if line.startswith(" ") and lines:
            lines[-1] += line[1:]
        else:
            lines.append(line)
    for line in lines:
        if line.startswith(key + ":"):
            return line.split(":", 1)[1].strip()
    return None


def unpack_boot(jar, destination):
    with zipfile.ZipFile(jar) as archive:
        try:
            start_class = manifest_value(archive.read("META-INF/MANIFEST.MF"), "Start-Class")
        except KeyError as exc:
            raise ValueError("JAR has no META-INF/MANIFEST.MF") from exc
        if not start_class:
            raise ValueError("JAR has no Start-Class; expected an executable Spring Boot JAR")
        classes = libraries = 0
        for entry in archive.infolist():
            name = PurePosixPath(entry.filename)
            if entry.is_dir() or name.is_absolute() or ".." in name.parts:
                continue
            if name.parts[:2] == ("BOOT-INF", "classes"):
                classes += 1
            elif name.parts[:2] == ("BOOT-INF", "lib") and name.suffix == ".jar":
                libraries += 1
            else:
                continue
            target = destination.joinpath(*name.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(entry) as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)
        if not classes or not libraries:
            raise ValueError("JAR lacks BOOT-INF/classes or BOOT-INF/lib; unsupported layout")
        return start_class


def java_tools(home):
    base = Path(home) / "bin" if home else None
    java = str(base / "java") if base else shutil.which("java")
    javac = str(base / "javac") if base else shutil.which("javac")
    if not java or not javac or not Path(java).is_file() or not Path(javac).is_file():
        raise RuntimeError("java and javac are required; use --java-home to select a JDK")
    return java, javac


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jar", type=Path, help="executable Spring Boot JAR")
    parser.add_argument("output", type=Path, help="OpenAPI JSON output")
    parser.add_argument("--app-name", help="OpenAPI title; defaults to the JAR stem")
    parser.add_argument("--java-home", default=os.environ.get("JAVA_HOME"), help="JDK home; defaults to JAVA_HOME or PATH")
    parser.add_argument("--source-commit", help="audited source commit, if independently verified")
    args = parser.parse_args()
    jar = args.jar.resolve(strict=True)
    if not jar.is_file():
        parser.error("JAR path is not a regular file")
    java, javac = java_tools(args.java_home)
    with tempfile.TemporaryDirectory(prefix="secuaudit-oas-") as work:
        root = Path(work)
        unpacked = root / "unpacked"
        start_class = unpack_boot(jar, unpacked)
        tool_classes = root / "tool"
        tool_classes.mkdir()
        compiled = subprocess.run([javac, "-encoding", "UTF-8", "-d", str(tool_classes), str(EXTRACTOR)],
                                  capture_output=True, text=True)
        if compiled.returncode:
            raise RuntimeError(f"endpoint extractor compilation failed: {compiled.stderr[-1500:]}")
        intermediate = root / "result.json"
        completed = subprocess.run([java, "-Xmx2g", "-cp", str(tool_classes), "ExtractOas",
                                    str(unpacked), start_class, args.app_name or jar.stem, str(intermediate)],
                                   capture_output=True, text=True)
        if completed.returncode:
            raise RuntimeError(f"endpoint extraction failed: {completed.stderr[-1500:] or completed.stdout[-1500:]}")
        document = json.loads(intermediate.read_text())
    meta = document.setdefault("x-secuaudit-extraction", {})
    meta["jarSha256"] = jar_sha256(jar)
    meta["jarName"] = jar.name
    if args.source_commit:
        meta["sourceCommit"] = args.source_commit
    meta["operationCount"] = sum(len(methods) for methods in document.get("paths", {}).values())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n")
    print(f"{args.output}: {meta['operationCount']} operations; jar sha256={meta['jarSha256']}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
