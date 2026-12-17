"""Safe project ZIP and folder validation, extraction, and file inventory."""

from __future__ import annotations

import hashlib
import posixpath
import shutil
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

MAX_FILES = 5000
MAX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024  # 50 MB
MAX_FILE_BYTES = 512 * 1024  # 512 KB per analyzed source file

IGNORED_DIRS = {
    "node_modules",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    "target",
    "vendor",
    ".idea",
    ".vscode",
    "coverage",
    "htmlcov",
}

SECRET_FILENAMES = {
    ".env",
    ".env.local",
    ".env.development",
    ".env.production",
    ".env.staging",
    "secrets.json",
    "secrets.yml",
    "secrets.yaml",
    "credentials.json",
    ".npmrc",
    ".pypirc",
}

SECRET_EXTENSIONS = {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"}
SAFE_ENV_TEMPLATES = {".env.example", ".env.sample", ".env.template"}

LANGUAGE_BY_EXT = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".json": "json",
    ".toml": "toml",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".html": "html",
    ".htm": "html",
    ".css": "css",
    ".sql": "sql",
    ".md": "markdown",
    ".sh": "shell",
    ".txt": "text",
}

MANIFEST_FILENAMES = {
    "requirements.txt",
    "requirements-dev.txt",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "package.json",
    "dockerfile",
    ".env.example",
    ".env.sample",
    ".env.template",
}

LOCKFILE_FILENAMES = {
    "poetry.lock",
    "uv.lock",
    "pipfile.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "requirements.lock",
}


class IngestionError(ValueError):
    """Raised when an uploaded archive or folder violates safety or format constraints."""


@dataclass
class SourceFile:
    """Validated, safe-to-analyze file extracted from a project ZIP or folder."""

    rel_path: str
    abs_path: Path
    language: str
    size_bytes: int
    lines: list[str]
    sha256: str
    is_manifest: bool = False
    is_lockfile: bool = False

    @property
    def text(self) -> str:
        return "\n".join(self.lines)


@dataclass
class IngestionResult:
    """Output of safe ZIP or directory extraction and filtering."""

    root_dir: Path
    project_name: str
    files: list[SourceFile] = field(default_factory=list)
    ignored_counts: dict[str, int] = field(default_factory=dict)
    excluded_secrets: list[str] = field(default_factory=list)
    oversized_files: list[str] = field(default_factory=list)
    has_git: bool = False
    git_root: Path | None = None

    def cleanup(self) -> None:
        if self.root_dir.exists():
            shutil.rmtree(self.root_dir, ignore_errors=True)


def _is_secret_path(rel_parts: tuple[str, ...], filename_lower: str) -> bool:
    if filename_lower in SAFE_ENV_TEMPLATES:
        return False
    if filename_lower in SECRET_FILENAMES:
        return True
    if filename_lower.startswith(".env."):
        return True
    if filename_lower.startswith("id_rsa") or filename_lower.startswith("id_ed25519"):
        return True
    ext = Path(filename_lower).suffix
    if ext in SECRET_EXTENSIONS:
        return True
    return any("secret" in part.lower() and part.lower().endswith((".json", ".yml", ".yaml", ".env")) for part in rel_parts[-1:])


def _is_ignored_dir_parts(dir_parts: tuple[str, ...]) -> bool:
    return any(part in IGNORED_DIRS or part.endswith(".egg-info") for part in dir_parts)


def _detect_language(filename: str) -> str:
    lower = filename.lower()
    if lower == "dockerfile" or lower.startswith("dockerfile."):
        return "dockerfile"
    if lower in SAFE_ENV_TEMPLATES:
        return "env_template"
    ext = Path(lower).suffix
    return LANGUAGE_BY_EXT.get(ext, "other")


def _detect_single_top_dir(entries: list[str]) -> str | None:
    """If all non-empty entries sit under one top-level folder, return that folder name."""
    top_levels: set[str] = set()
    for raw in entries:
        cleaned = raw.strip("/")
        if not cleaned:
            continue
        first = cleaned.split("/", 1)[0]
        top_levels.add(first)
        if len(top_levels) > 1:
            return None
    if len(top_levels) == 1:
        candidate = next(iter(top_levels))
        if all("/" in raw.strip("/") for raw in entries if raw.strip("/")):
            return candidate
    return None


def _build_source_file(rel_posix: str, abs_path: Path, raw_bytes: bytes, ignored_counts: dict[str, int]) -> SourceFile | None:
    if b"\x00" in raw_bytes[:4096]:
        ignored_counts["binary_or_unreadable"] += 1
        return None
    try:
        decoded = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        try:
            decoded = raw_bytes.decode("latin-1")
        except UnicodeDecodeError:
            ignored_counts["binary_or_unreadable"] += 1
            return None

    filename_lower = abs_path.name.lower()
    return SourceFile(
        rel_path=rel_posix,
        abs_path=abs_path,
        language=_detect_language(abs_path.name),
        size_bytes=len(raw_bytes),
        lines=decoded.splitlines(),
        sha256=hashlib.sha256(raw_bytes).hexdigest(),
        is_manifest=filename_lower in MANIFEST_FILENAMES or filename_lower.startswith("requirements"),
        is_lockfile=filename_lower in LOCKFILE_FILENAMES,
    )


def ingest_zip(zip_path: Path, extract_root: Path, project_name_hint: str | None = None) -> IngestionResult:
    """Safely validate, extract, and inventory a project ZIP archive."""
    if not zip_path.exists():
        raise IngestionError("Archive file does not exist.")
    if not zipfile.is_zipfile(zip_path):
        raise IngestionError("Uploaded file is not a valid ZIP archive.")

    extract_root.mkdir(parents=True, exist_ok=True)
    resolved_root = extract_root.resolve()

    ignored_counts: dict[str, int] = {
        "ignored_dirs": 0,
        "secrets": 0,
        "oversized": 0,
        "binary_or_unreadable": 0,
    }
    excluded_secrets: list[str] = []
    oversized_files: list[str] = []
    extracted_git = False

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_FILES:
            raise IngestionError(f"Archive contains {len(infos)} entries, exceeding max limit ({MAX_FILES}).")

        total_declared = sum(max(0, info.file_size) for info in infos)
        if total_declared > MAX_UNCOMPRESSED_BYTES:
            raise IngestionError(
                f"Archive uncompressed size ({total_declared // (1024 * 1024)} MB) exceeds 50 MB limit."
            )

        non_dir_names = [i.filename.replace("\\", "/") for i in infos if not i.is_dir()]
        wrapper_dir = _detect_single_top_dir(non_dir_names)

        total_written = 0
        for info in infos:
            raw_name = info.filename.replace("\\", "/")
            if not raw_name or raw_name.endswith("/"):
                continue

            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                continue

            norm_name = posixpath.normpath(raw_name)
            if norm_name.startswith("../") or norm_name == ".." or posixpath.isabs(norm_name):
                raise IngestionError(f"Blocked unsafe archive path (Zip Slip): {info.filename}")

            parts = tuple(p for p in norm_name.split("/") if p and p != ".")
            if wrapper_dir and parts and parts[0] == wrapper_dir:
                parts = parts[1:]
            if not parts:
                continue

            if parts[0] == ".git":
                extracted_git = True
                target = (resolved_root / Path(*parts)).resolve()
                if not str(target).startswith(str(resolved_root)):
                    raise IngestionError(f"Blocked unsafe .git path: {info.filename}")
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, open(target, "wb") as dst:
                    data = src.read(MAX_FILE_BYTES * 4)
                    total_written += len(data)
                    if total_written > MAX_UNCOMPRESSED_BYTES:
                        raise IngestionError("Archive exceeded 50 MB uncompressed safety cap during extraction.")
                    dst.write(data)
                continue

            if _is_ignored_dir_parts(parts[:-1]):
                ignored_counts["ignored_dirs"] += 1
                continue

            rel_posix = "/".join(parts)
            filename_lower = parts[-1].lower()

            if _is_secret_path(parts, filename_lower):
                ignored_counts["secrets"] += 1
                excluded_secrets.append(rel_posix)
                continue

            if info.file_size > MAX_FILE_BYTES:
                ignored_counts["oversized"] += 1
                oversized_files.append(rel_posix)
                continue

            target = (resolved_root / Path(*parts)).resolve()
            if not str(target).startswith(str(resolved_root)):
                raise IngestionError(f"Blocked path traversal entry: {info.filename}")

            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src:
                raw_bytes = src.read(MAX_FILE_BYTES + 1)

            total_written += len(raw_bytes)
            if total_written > MAX_UNCOMPRESSED_BYTES:
                raise IngestionError("Archive exceeded 50 MB uncompressed safety cap during extraction.")

            if len(raw_bytes) > MAX_FILE_BYTES:
                ignored_counts["oversized"] += 1
                oversized_files.append(rel_posix)
                continue

            target.write_bytes(raw_bytes)

    source_files: list[SourceFile] = []
    for path in sorted(resolved_root.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(resolved_root).parts
        if rel_parts and rel_parts[0] == ".git":
            continue
        sf = _build_source_file("/".join(rel_parts), path, path.read_bytes(), ignored_counts)
        if sf is not None:
            source_files.append(sf)

    project_name = project_name_hint or wrapper_dir or zip_path.stem
    return IngestionResult(
        root_dir=resolved_root,
        project_name=project_name,
        files=source_files,
        ignored_counts=ignored_counts,
        excluded_secrets=excluded_secrets,
        oversized_files=oversized_files,
        has_git=extracted_git and (resolved_root / ".git").exists(),
        git_root=resolved_root if extracted_git and (resolved_root / ".git").exists() else None,
    )


def ingest_uploaded_folder(
    entries: list[tuple[str, bytes]],
    extract_root: Path,
    project_name_hint: str | None = None,
) -> IngestionResult:
    """Safely validate and ingest files uploaded from a browser folder picker / dropzone."""
    if not entries:
        raise IngestionError("No files were found in the uploaded folder.")
    if len(entries) > MAX_FILES:
        raise IngestionError(f"Uploaded folder has {len(entries)} entries, exceeding max limit ({MAX_FILES}).")

    extract_root.mkdir(parents=True, exist_ok=True)
    resolved_root = extract_root.resolve()

    ignored_counts: dict[str, int] = {
        "ignored_dirs": 0,
        "secrets": 0,
        "oversized": 0,
        "binary_or_unreadable": 0,
    }
    excluded_secrets: list[str] = []
    oversized_files: list[str] = []
    extracted_git = False

    raw_names = [rel.replace("\\", "/") for rel, _ in entries if rel.strip()]
    wrapper_dir = _detect_single_top_dir(raw_names)

    total_bytes = 0
    source_files: list[SourceFile] = []

    for raw_name, raw_bytes in entries:
        cleaned = raw_name.replace("\\", "/").strip()
        if not cleaned or cleaned.endswith("/"):
            continue
        norm_name = posixpath.normpath(cleaned)
        if norm_name.startswith("../") or norm_name == ".." or posixpath.isabs(norm_name):
            raise IngestionError(f"Blocked unsafe folder path: {raw_name}")

        parts = tuple(p for p in norm_name.split("/") if p and p != ".")
        if wrapper_dir and parts and parts[0] == wrapper_dir:
            parts = parts[1:]
        if not parts:
            continue

        total_bytes += len(raw_bytes)
        if total_bytes > MAX_UNCOMPRESSED_BYTES:
            raise IngestionError("Uploaded folder exceeded 50 MB safety cap.")

        if parts[0] == ".git":
            extracted_git = True
            target = (resolved_root / Path(*parts)).resolve()
            if not str(target).startswith(str(resolved_root)):
                raise IngestionError(f"Blocked unsafe .git path: {raw_name}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw_bytes)
            continue

        if _is_ignored_dir_parts(parts[:-1]):
            ignored_counts["ignored_dirs"] += 1
            continue

        rel_posix = "/".join(parts)
        filename_lower = parts[-1].lower()

        if _is_secret_path(parts, filename_lower):
            ignored_counts["secrets"] += 1
            excluded_secrets.append(rel_posix)
            continue

        if len(raw_bytes) > MAX_FILE_BYTES:
            ignored_counts["oversized"] += 1
            oversized_files.append(rel_posix)
            continue

        target = (resolved_root / Path(*parts)).resolve()
        if not str(target).startswith(str(resolved_root)):
            raise IngestionError(f"Blocked path traversal entry: {raw_name}")

        sf = _build_source_file(rel_posix, target, raw_bytes, ignored_counts)
        if sf is not None:
            source_files.append(sf)

    source_files.sort(key=lambda f: f.rel_path)
    project_name = project_name_hint or wrapper_dir or "uploaded-folder"
    return IngestionResult(
        root_dir=resolved_root,
        project_name=project_name,
        files=source_files,
        ignored_counts=ignored_counts,
        excluded_secrets=excluded_secrets,
        oversized_files=oversized_files,
        has_git=extracted_git and (resolved_root / ".git").exists(),
        git_root=resolved_root if extracted_git and (resolved_root / ".git").exists() else None,
    )


def ingest_directory(folder_path: Path, project_name_hint: str | None = None) -> IngestionResult:
    """Directly scan a normal local project directory in place without copying files."""
    if not folder_path.exists() or not folder_path.is_dir():
        raise IngestionError(f"Directory does not exist: {folder_path}")

    resolved_root = folder_path.resolve()
    ignored_counts: dict[str, int] = {
        "ignored_dirs": 0,
        "secrets": 0,
        "oversized": 0,
        "binary_or_unreadable": 0,
    }
    excluded_secrets: list[str] = []
    oversized_files: list[str] = []
    source_files: list[SourceFile] = []
    total_read = 0
    seen_files = 0

    for path in sorted(resolved_root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        resolved_file = path.resolve()
        if not str(resolved_file).startswith(str(resolved_root)):
            continue

        rel_parts = resolved_file.relative_to(resolved_root).parts
        if not rel_parts or rel_parts[0] == ".git":
            continue

        if _is_ignored_dir_parts(rel_parts[:-1]):
            ignored_counts["ignored_dirs"] += 1
            continue

        seen_files += 1
        if seen_files > MAX_FILES:
            raise IngestionError(f"Directory exceeds maximum analyzed file limit ({MAX_FILES}).")

        rel_posix = "/".join(rel_parts)
        filename_lower = rel_parts[-1].lower()

        if _is_secret_path(rel_parts, filename_lower):
            ignored_counts["secrets"] += 1
            excluded_secrets.append(rel_posix)
            continue

        size_bytes = resolved_file.stat().st_size
        if size_bytes > MAX_FILE_BYTES:
            ignored_counts["oversized"] += 1
            oversized_files.append(rel_posix)
            continue

        total_read += size_bytes
        if total_read > MAX_UNCOMPRESSED_BYTES:
            raise IngestionError("Directory exceeded 50 MB total analyzed source size cap.")

        sf = _build_source_file(rel_posix, resolved_file, resolved_file.read_bytes(), ignored_counts)
        if sf is not None:
            source_files.append(sf)

    has_git = (resolved_root / ".git").exists()
    project_name = project_name_hint or resolved_root.name
    return IngestionResult(
        root_dir=resolved_root,
        project_name=project_name,
        files=source_files,
        ignored_counts=ignored_counts,
        excluded_secrets=excluded_secrets,
        oversized_files=oversized_files,
        has_git=has_git,
        git_root=resolved_root if has_git else None,
    )
