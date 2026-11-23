"""Credential-free source fingerprint for reproducible verification artifacts."""
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def source_fingerprint(root=ROOT, scope="project"):
    """Hash shipped source, tests and selected models, never local credentials/data."""
    digest = hashlib.sha256()
    files = []
    for folder in ("demo_app/app", "demo_app/templates", "demo_app/static", "sessionlock", "tests", "scripts"):
        files.extend(path for path in (root / folder).rglob("*")
                     if path.is_file() and path.suffix in {".py", ".js", ".html", ".css", ".json"})
    files.extend(path for path in (root / "instance/models").glob("triage-v*.joblib") if path.is_file())
    if scope == "security":
        decorative_scripts = {"atelier.js", "auth-motion.js", "signin-live.js", "signin-wallpaper.js",
                              "signin-motion.js", "pulse.js", "languages.js"}
        files = [path for path in files if path.suffix not in {".html", ".css"}
                 and not (path.parent == root / "demo_app/static" and path.name in decorative_scripts)]
    elif scope != "project":
        raise ValueError("Unknown verification scope")
    digest.update(scope.encode())
    for path in sorted(files):
        digest.update(str(path.relative_to(root)).encode())
        digest.update(b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()

