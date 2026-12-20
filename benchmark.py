"""Generate a temporary ZIP64 archive and audit 100,000 synthetic media entries."""
import resource
import tempfile
import time
import zipfile
from pathlib import Path
from takeout_check import scan

with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp) / "stress.zip"
    with zipfile.ZipFile(path, "w") as z:
        for i in range(100000):
            z.writestr(f"Photos from 2020/{i:06}.jpg", b"\xff\xd8\xff" + i.to_bytes(4, "big"))
    del z
    start = time.monotonic()
    result = scan(path)
    assert result["summary"]["media"] == result["summary"]["missing_sidecar"] == 100000
    assert not result["summary"]["high"] and not result["summary"]["duplicates"]
    print(result["summary"], time.monotonic()-start, resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
