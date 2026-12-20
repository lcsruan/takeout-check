# Takeout Check 0.1.0

Audit an offline Google Photos Takeout export before relying on it. Count photos and videos, review likely missing pairs, flag damaged headers and estimate duplicate bytes. The CLI, error messages and recovery checklist are in English.

**No cloud access. No uploads, extraction, deletion, renaming, repairs or automatic backup.** The only file the CLI creates is a new JSON report you explicitly request with `-o`. Existing paths are refused. Reports contain private filenames. Keep them outside the export. Avoid redirecting stdout onto an existing file because the shell can truncate it before Python starts.

## Run

Copy just takeout_check.py. Python 3.9+ with the standard library is sufficient. On Windows replace python3 with py.

```sh
python3 takeout_check.py "/path/to/Takeout/Google Photos"
python3 takeout_check.py "takeout-001.zip" --json
python3 takeout_check.py "Google Photos" -o audit.json
```

Select a Photos folder or one ZIP. A folder scan ignores nested ZIPs. For multiple parts, review each ZIP separately or scan a combined, already extracted tree. A sidecar in another part may look missing. Use a stable local copy with enough time for decompression. Only scan trusted archives.

## Example terminal excerpt

```text
Takeout Check | Local export audit
Media 4 | Paired 1 | Possibly missing media 1
Missing sidecars 3 | Media with errors 2
High-priority issues 2 | Photos 3 | Videos 1 | 27 bytes
Duplicate copies 1 | Potential savings 11 bytes
```

Counts overlap. Pairing means a matching name was found, even if the JSON is broken. A clean scan cannot establish cloud completeness or prove every frame decodes. Compare important dates with the source, copy all parts to another drive and play samples from that copy before making any changes.

## Machine output

`--json` prints schema_version "1.0", summary, years, rule_counts, findings and recovery. Each finding has rule, severity and relative path. DUPLICATE adds same_as and bytes. The terminal lists up to 20 examples. Exit 0 means media found with no high issues, 1 means high issues or no media, 2 means input/output failure or interruption. Check warnings and skipped entries even on exit 0.

| Stable rule | Meaning |
| --- | --- |
| EMPTY | Empty media or JSON file |
| HEADER | Unexpected signature, possibly a mislabeled file |
| READ | Read, archive CRC or permission failure |
| JSON | Invalid JSON or non-object root |
| TIME | Missing or invalid photoTakenTime.timestamp in Unix seconds |
| GEO | Present geoData or geoDataExif has invalid latitude or longitude |
| NO_MEDIA | Unmatched sidecar in this directory |
| NO_SIDECAR | No local JSON companion |
| UNCERTAIN | Conflicting titles or ambiguous matches |
| DUPLICATE | Extra copy with matching size and full SHA-256 |
| SKIP | Link, special file or JSON larger than 2 MiB |

## Scope and performance

- Extension-based discovery. JPEG and PNG signatures and basic HEIC/HEIF and MP4 container headers are checked. Other recognized formats count toward totals and receive size, pairing and duplicate checks. ZIP media are streamed to verify CRC. Local files with unique sizes only need header reads. No codec validation.
- Pairing is case-sensitive within each directory. Handles .jpg.json, .jpg.supplemental-metadata.json, numbered copies and some truncated names via title. Edited photos and album metadata can produce extra notices. Missing GPS is fine. Years prefer UTC capture time, then a four-digit year in the name or path, then unknown.
- Local files of at least 8 MiB with equal sizes are sampled at the start, middle and end before full hashing. ZIP media are hashed while streaming. Abnormal media are excluded. Duplicate bytes are logical estimates. Hard links, shared blocks and intentional album copies can reduce actual savings.
- Memory scales with entries and findings. Media payloads are read in chunks up to 1 MiB. ZIP central directories and report data stay in memory.

## Verify

```sh
python3 -m unittest -v
python3 benchmark.py
```

Tests create temporary fixtures. The optional Linux benchmark generates a ZIP64 archive with 100,000 tiny synthetic JPEG headers, verifies all 100,000 missing sidecars and prints scan seconds and process peak RSS in KiB. This measures entry overhead. Real video archives will take longer.
