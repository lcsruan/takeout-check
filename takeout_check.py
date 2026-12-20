#!/usr/bin/env python3
"""Read-only, offline Google Photos Takeout audit. Python 3.9+."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sys
import zipfile
from contextlib import nullcontext

PHOTOS = set("jpg jpeg jpe png heic heif avif gif webp bmp tif tiff dng cr2 cr3 nef arw rw2 raf orf ico".split())
VIDEOS = set("mp4 mov m4v avi webm mkv mpg mpeg 3gp mts m2ts wmv mod asf".split())
BLOCK = 65536
LARGE = 8 * 1024**2
MAX_JSON = 2 * 1024**2
RULES = {
    "EMPTY": ("high", "Empty file"),
    "HEADER": ("high", "File header does not match the extension. Try opening the file."),
    "READ": ("high", "Read failed. Check permissions and archive integrity."),
    "JSON": ("warning", "Could not parse the metadata as a JSON object"),
    "TIME": ("info", "Capture time is missing or invalid"),
    "GEO": ("info", "Coordinates are invalid or out of range"),
    "NO_MEDIA": ("info", "No matching media file in this folder"),
    "NO_SIDECAR": ("info", "No matching metadata sidecar in this folder"),
    "UNCERTAIN": ("info", "Uncertain match. Compare the filename with the metadata title."),
    "DUPLICATE": ("info", "Identical content, possibly from different albums"),
    "SKIP": ("info", "Skipped a link, special file or oversized metadata file"),
}
YEAR = re.compile(r"(?<!\d)((?:19|20)\d\d)(?!\d)")
SUFFIX = re.compile(r"(?i)\.supplemental-metadata(?=\(\d+\)$|$)")
NUMBER = re.compile(r"^(.+)\.([^.]+)\((\d+)\)$")


def ext(name):
    return name.rpartition(".")[2].lower() if "." in name else ""


def media(name):
    return ext(name) in PHOTOS or ext(name) in VIDEOS


def header_ok(data, kind):
    if kind in ("jpg", "jpeg", "jpe"):
        return data.startswith(b"\xff\xd8\xff")
    if kind == "png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if kind in ("mp4", "heic", "heif"):
        if len(data) < 12:
            return False
        if data[4:8] == b"ftyp":
            brand = data[8:12]
            heif = (b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1")
            if kind == "mp4":
                return brand not in heif[:4]
            return brand not in (b"mp41", b"mp42", b"qt  ")
        return kind == "mp4" and data[4:8] in (b"moov", b"mdat", b"free", b"wide", b"skip")
    return True


def taken_year(obj):
    try:
        stamp = obj["photoTakenTime"]["timestamp"]
        if isinstance(stamp, bool) or not isinstance(stamp, (str, int)):
            return None
        return str(datetime.fromtimestamp(int(stamp), timezone.utc).year)
    except (KeyError, TypeError, ValueError, OSError, OverflowError):
        return None


def valid_geo(point):
    if not isinstance(point, dict):
        return False
    for key, bound in (("latitude", 90), ("longitude", 180)):
        value = point.get(key)
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            return False
        try:
            if not -bound <= float(value) <= bound:
                return False
        except (ValueError, OverflowError):
            return False
    return True


def digest(stream, size, sample=False):
    h = hashlib.sha256()
    if sample:
        for offset in (0, (size - BLOCK) // 2, size - BLOCK):
            stream.seek(offset)
            chunk = stream.read(BLOCK)
            if len(chunk) != BLOCK:
                raise OSError("short read")
            h.update(chunk)
    else:
        total = 0
        while True:
            chunk = stream.read(1024**2)
            if not chunk:
                break
            total += len(chunk)
            h.update(chunk)
        if total != size:
            raise OSError("size changed")
    return h.digest()


class Audit:
    def __init__(self, archive):
        self.archive = archive
        self.counts = Counter(dict.fromkeys(
            "photos videos bytes paired missing_media missing_sidecar damaged duplicates duplicate_bytes".split(), 0))
        self.years = Counter()
        self.rules = Counter()
        self.issues = []
        self.sizes = defaultdict(list)

    def flag(self, rule, path, **extra):
        self.rules[rule] += 1
        self.issues.append(dict(rule=rule, severity=RULES[rule][0], path=path, **extra))

    def open(self, ref):
        return self.archive.open(ref) if self.archive else open(ref, "rb")

    def inspect(self, path, ref, size):
        self.counts["photos" if ext(path) in PHOTOS else "videos"] += 1
        self.counts["bytes"] += size
        if not size:
            self.flag("EMPTY", path)
        else:
            try:
                with self.open(ref) as stream:
                    head = stream.read(32)
                    # Drain ZIP members for CRC checks. Avoid repeated decompression.
                    fingerprint = None
                    if self.archive:
                        h = hashlib.sha256(head)
                        while True:
                            chunk = stream.read(1024**2)
                            if not chunk:
                                break
                            h.update(chunk)
                        fingerprint = h.digest()
                if header_ok(head, ext(path)):
                    self.sizes[size].append((path, ref, fingerprint))
                    return
                self.flag("HEADER", path)
            except Exception:
                self.flag("READ", path)
        self.counts["damaged"] += 1

    def sidecar(self, path, ref, size):
        if size > MAX_JSON:
            self.flag("SKIP", path)
            return None
        try:
            with self.open(ref) as stream:
                data = stream.read(MAX_JSON + 1)
        except Exception:
            self.flag("READ", path)
            return None
        try:
            obj = json.loads(data)
            if not isinstance(obj, dict):
                raise ValueError
            return obj
        except (ValueError, RecursionError):
            self.flag("JSON" if data else "EMPTY", path)
            return None

    def folder(self, prefix, entries):
        names = defaultdict(list)
        pending = []
        for name, ref, size in entries:
            path = prefix + name
            if media(name):
                self.inspect(path, ref, size)
                names[name].append(path)
            elif ext(name) == "json":
                pending.append((name, ref, size))

        matches = defaultdict(list)
        uncertain = set()
        for name, ref, size in pending:
            path = prefix + name
            base = SUFFIX.sub("", name[:-5])
            stem, dot, tail = base.rpartition(".")
            if dot and tail and "supplemental-metadata".startswith(tail.lower()) and media(stem):
                base = stem
            numbered = NUMBER.match(base)
            if numbered:
                base = numbered.expand(r"\1(\3).\2")
            obj = self.sidecar(path, ref, size)
            title = (obj or {}).get("title")
            if not isinstance(title, str):
                title = ""
            if not media(base) and not (obj and ("photoTakenTime" in obj or
                    (media(title) and "albumData" not in obj))):
                continue
            year = taken_year(obj) if obj is not None else None
            if obj is not None:
                if not year:
                    self.flag("TIME", path)
                if any(k in obj and not valid_geo(obj[k]) for k in ("geoData", "geoDataExif")):
                    self.flag("GEO", path)
            if base in names:
                if media(title) and title != base and not numbered:
                    # Numbered copies often keep the original title.
                    original = re.sub(r"\(\d+\)(?=\.[^.]+$)", "", base)
                    if original != title:
                        uncertain.add(base)
                        self.flag("UNCERTAIN", path, title=title)
                        continue
                matches[base].append((path, year))
            elif not numbered and title in names and (not media(base) or title.startswith(base)):
                matches[title].append((path, year))
            elif title in names and not numbered:
                uncertain.add(title)
                self.flag("UNCERTAIN", path, title=title)
            else:
                self.counts["missing_media"] += 1
                self.flag("NO_MEDIA", path)

        for name, paths in names.items():
            links = matches[name]
            year = None
            if len(links) == len(paths) == 1:
                self.counts["paired"] += 1
                year = links[0][1]
            elif links or len(paths) > 1:
                self.flag("UNCERTAIN", paths[0], sidecars=[x[0] for x in links])
            elif name not in uncertain:
                self.counts["missing_sidecar"] += 1
                self.flag("NO_SIDECAR", paths[0])
            fallback = YEAR.search(name) or YEAR.search(prefix)
            self.years[year or (fallback[1] if fallback else "unknown")] += len(paths)

    def group(self, items, size, sample):
        groups = defaultdict(list)
        for path, ref, fingerprint in items:
            try:
                if fingerprint is None:
                    with self.open(ref) as stream:
                        fingerprint = digest(stream, size, sample)
                groups[fingerprint].append((path, ref, None))
            except Exception:
                self.flag("READ", path)
                self.counts["damaged"] += 1
        return (g for g in groups.values() if len(g) > 1)

    def duplicates(self):
        for size, items in self.sizes.items():
            if len(items) < 2:
                continue
            candidates = [items]
            if size >= LARGE and not self.archive:
                candidates = self.group(items, size, True)
            for batch in candidates:
                for group in self.group(batch, size, False):
                    for path, _, _ in group[1:]:
                        self.counts["duplicates"] += 1
                        self.counts["duplicate_bytes"] += size
                        self.flag("DUPLICATE", path, same_as=group[0][0], bytes=size)

    def walk(self, root):
        stack = [(root, "")]
        while stack:
            folder, prefix = stack.pop()
            entries = []
            try:
                with os.scandir(folder) as it:
                    for e in it:
                        path = prefix + e.name
                        try:
                            if e.is_symlink() or getattr(os.path, "isjunction", lambda p: False)(e.path):
                                self.flag("SKIP", path)
                            elif e.is_dir(follow_symlinks=False):
                                stack.append((e.path, path + "/"))
                            elif not e.is_file(follow_symlinks=False):
                                self.flag("SKIP", path)
                            elif media(e.name) or ext(e.name) == "json":
                                entries.append((e.name, e.path, e.stat(follow_symlinks=False).st_size))
                        except OSError:
                            self.flag("READ", path)
            except OSError:
                self.flag("READ", prefix or ".")
            self.folder(prefix, sorted(entries))

    def zip_walk(self):
        folders = defaultdict(list)
        for item in self.archive.infolist():
            if item.is_dir():
                continue
            if (item.external_attr >> 28) == 10:
                self.flag("SKIP", item.filename)
                continue
            parent, slash, name = item.filename.rpartition("/")
            if media(name) or ext(name) == "json":
                folders[parent + slash].append((name, item, item.file_size))
        for prefix in sorted(folders):
            self.folder(prefix, sorted(folders[prefix], key=lambda x: x[0]))

    def report(self):
        self.duplicates()
        n = self.counts["photos"] + self.counts["videos"]
        sample = min(n, max(10, math.ceil(math.sqrt(n))))
        check = ("Open one file from the copy and verify that it displays or plays."
                 if n == 1 else
                 f"Check {sample} files from different years on the copy. Open photos and seek through videos.")
        return dict(schema_version="1.0", summary=dict(self.counts, media=n,
                    high=sum(v for k, v in self.rules.items() if RULES[k][0] == "high")),
                    years=dict(sorted(self.years.items())), rule_counts=dict(self.rules),
                    findings=self.issues, recovery=[
                        "Copy all export parts to a separate drive. Keep the originals.",
                        check if n else "Check that you selected the Google Photos folder or its ZIP file.",
                        "Compare albums, important dates and the list of export parts before exporting again."])


def scan(source):
    path = Path(source)
    if path.is_symlink():
        raise ValueError("Select the actual folder or ZIP file instead of a symbolic link.")
    if not path.exists():
        raise ValueError("Input path does not exist.")
    if not (path.is_dir() or path.is_file()):
        raise ValueError("Select a folder or ZIP file.")
    with (nullcontext() if path.is_dir() else zipfile.ZipFile(path)) as archive:
        audit = Audit(archive)
        if archive:
            audit.zip_walk()
        else:
            audit.walk(path)
        return audit.report()


def human(report):
    s = report["summary"]
    print("Takeout Check | Local export audit")
    print("Media {media} | Paired {paired} | Possibly missing media {missing_media}".format(**s))
    print("Missing sidecars {missing_sidecar} | Media with errors {damaged}".format(**s))
    print("High-priority issues {high} | Photos {photos} | Videos {videos} | {bytes:,} bytes".format(**s))
    print("Duplicate copies {duplicates} | Potential savings {duplicate_bytes:,} bytes".format(**s))
    years = "  ".join(f"{y}: {v}" for y, v in report["years"].items())
    print("Year (capture time, then filename or folder):", years or "none")
    print("This scan covers only the selected input. Other parts or albums may contain missing files.")
    print("A sidecar match does not guarantee that a photo or video will open.")
    for rule, count in report["rule_counts"].items():
        print(f"  [{rule}] {count} - {RULES[rule][1]}")
    issues = report["findings"]
    for issue in sorted(issues, key=lambda i: ("high", "warning", "info").index(i["severity"]))[:20]:
        match = f" (same as {issue['same_as']!r})" if "same_as" in issue else ""
        print(f"  {issue['rule']}  {issue['path']!r}{match}")
    if len(issues) > 20:
        print("Showing the first 20 findings. Use --json to see all findings.")
    print("\nRecovery checklist")
    for step in report["recovery"]:
        print("  [ ]", step)


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", help="Google Photos folder or one ZIP")
    parser.add_argument("--json", action="store_true", help="print JSON to stdout")
    parser.add_argument("-o", "--output", help="also create a NEW JSON report (never overwrite)")
    args = parser.parse_args()
    try:
        report = scan(args.path)
        if args.output:
            with open(args.output, "x", encoding="utf-8") as out:
                json.dump(report, out, indent=2)
        if args.json:
            json.dump(report, sys.stdout, indent=2)
            print()
        else:
            human(report)
        return int(bool(report["summary"]["high"] or not report["summary"]["media"]))
    except FileExistsError:
        message = "The report already exists. Choose a new filename."
    except zipfile.BadZipFile:
        message = "Cannot open this ZIP file. Check the format or download this part again."
    except KeyboardInterrupt:
        message = "Scan interrupted."
    except Exception as error:
        message = f"Scan or output failed. Check the path, permissions and file format. {error}"
    print(message, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
