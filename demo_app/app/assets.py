"""Content-addressed local assets prevent stale verification handlers after updates."""

from functools import lru_cache
from hashlib import sha256
from pathlib import Path

STATIC = Path(__file__).resolve().parents[1] / "static"


@lru_cache(maxsize=256)
def _version(path, modified, size):
    return sha256(Path(path).read_bytes()).hexdigest()[:16]


def asset_url(name):
    path = (STATIC / name).resolve()
    if not path.is_relative_to(STATIC.resolve()):
        raise ValueError("Asset must be inside the static directory")
    metadata = path.stat()
    version = _version(str(path), metadata.st_mtime_ns, metadata.st_size)
    return "/static/" + name + "?v=" + version
