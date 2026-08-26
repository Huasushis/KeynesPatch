"""Hermetic Codex app-server startup for reproducible OAuth experiments.

The only supported runtime uses a dedicated, persistent ``CODEX_HOME``
directly so Codex can retain its own refresh state.  No linked-auth path is
available here; the harness never opens, copies, hashes, or redirects OAuth
credential contents.
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

from runner.oauth_profile import (
    _LOCK_NAME as _OAUTH_PROFILE_LOCK_NAME,
)
from runner.oauth_profile import (
    LockedOAuthProfile,
    OAuthProfileError,
    OAuthProfileStatus,
    daily_codex_homes,
    locked_oauth_profile,
    validate_oauth_profile,
    verify_oauth_profile_codex_binding,
)

CONTROLLED_CLEAN_POLICY = "controlled-clean-v1"
FACTORY_CLEAN_POLICY = "factory-clean"
ISOLATION_POLICY_VERSION = CONTROLLED_CLEAN_POLICY
CONTROLLED_PERMISSION_PROFILE = "keynespatch"
CODE_MODE_HOST_BASENAME = "codex-code-mode-host"
CODEX_0_149_CODE_MODE_HOST_SHA256 = (
    "ba0f620a1d242a7555750e96c30c4c03b8b89ec0d4cff987e21bcd79fa18a363"
)

# GPT-5.6 Luna's ordinary Codex coding surface is the built-in code-mode host.
# It is pinned on for every arm; all extension and network surfaces below stay
# pinned off.  This is a tool transport choice, not an experimental treatment.
FROZEN_ENABLED_FEATURES: tuple[str, ...] = ("code_mode",)

_MANAGED_PROJECT_TRUST_POLICY = {
    "activation": "candidate-batch-only",
    "cleanup": "exact-open-file-identity-and-bytes-before-and-after-unlink",
    "cleanup_retry": "one-exact-retry-after-app-server-reap",
    "controller_failure": "permanently-poisoned",
    "file": "dedicated-codex-home-config-toml",
    "file_mode": "0600",
    "orphan_recovery": "nonblocking-profile-flock-and-caller-supplied-exact-target",
    "public_paths": False,
    "schema_version": 2,
    "trust_level": "trusted",
}
MANAGED_PROJECT_TRUST_POLICY_SHA256 = hashlib.sha256(
    json.dumps(
        _MANAGED_PROJECT_TRUST_POLICY,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
).hexdigest()

# This is deliberately a closed, versioned list rather than a query against the
# installed CLI.  A run must not silently acquire a new local extension surface
# merely because Codex added or enabled a feature between experiment batches.
FROZEN_DISABLED_FEATURES: tuple[str, ...] = (
    "apps",
    "auth_elicitation",
    "browser_use",
    "browser_use_external",
    "browser_use_full_cdp_access",
    "computer_use",
    "enable_mcp_apps",
    "goals",
    "hooks",
    "image_generation",
    "in_app_browser",
    "memories",
    "multi_agent",
    "multi_agent_v2",
    "plugin_sharing",
    "plugins",
    "recommended_plugins",
    "remote_plugin",
    "skill_mcp_dependency_install",
    "skill_search",
    "tool_call_mcp_elicitation",
    "tool_suggest",
    "use_agent_identity",
    "workspace_dependencies",
)

# Overrides complement the feature switches.  In particular they make hosted
# search, MCP configuration, login shells, and per-skill config explicit while
# preserving Codex's ordinary shell/editing tools for coding benchmarks.
FROZEN_CONFIG_OVERRIDES: tuple[str, ...] = (
    "agents.enabled=false",
    "analytics.enabled=false",
    "apps._default.enabled=false",
    "check_for_update_on_startup=false",
    "feedback.enabled=false",
    "mcp_servers={}",
    "skills.config=[]",
    "tools.web_search=false",
    'web_search="disabled"',
    "allow_login_shell=false",
    "shell_environment_policy.experimental_use_profile=false",
    "shell_environment_policy.ignore_default_excludes=false",
    "shell_environment_policy.inherit=none",
    'cli_auth_credentials_store="file"',
    'forced_login_method="chatgpt"',
)


def _app_server_args() -> tuple[str, ...]:
    args: list[str] = ["app-server", "--stdio", "--strict-config"]
    for feature in FROZEN_ENABLED_FEATURES:
        args.extend(("--enable", feature))
    for feature in FROZEN_DISABLED_FEATURES:
        args.extend(("--disable", feature))
    for override in FROZEN_CONFIG_OVERRIDES:
        args.extend(("--config", override))
    return tuple(args)


FROZEN_APP_SERVER_ARGS = _app_server_args()


def _canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256_json(value: object) -> str:
    return hashlib.sha256(_canonical_json(value).encode()).hexdigest()


FEATURE_POLICY_SHA256 = _sha256_json(
    {
        "app_server_args": FROZEN_APP_SERVER_ARGS,
        "code_mode_host": {
            "basename": CODE_MODE_HOST_BASENAME,
            "sha256": CODEX_0_149_CODE_MODE_HOST_SHA256,
        },
        "policy_version": ISOLATION_POLICY_VERSION,
    }
)


# Only these host values may cross the app-server boundary implicitly.  Any
# additional non-sensitive benchmark variable must be named explicitly by the
# orchestrator through ``extra_env``.
INHERITED_ENV_ALLOWLIST: tuple[str, ...] = ("LANG", "LC_ALL", "PATH", "TERM", "TZ")
TRANSPORT_PROXY_ENV_NAMES: tuple[str, ...] = ("http_proxy", "https_proxy")
_FORBIDDEN_EXTRA_ENV_NAMES = frozenset(
    {
        "AGENTS_HOME",
        "ALL_PROXY",
        "BASH_ENV",
        "CHATGPT_BASE_URL",
        "CLAUDE_CONFIG_DIR",
        "CODEX_CONFIG",
        "CODEX_HOME",
        "CODEX_PROFILE",
        "ENV",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GPG_AGENT_INFO",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NODE_OPTIONS",
        "NO_PROXY",
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "OPENAI_ORG_ID",
        "OPENAI_PROJECT_ID",
        "PYTHONPATH",
        "SSH_AUTH_SOCK",
        "ZDOTDIR",
    }
)
_SENSITIVE_ENV_SUFFIXES = (
    "_API_KEY",
    "_CREDENTIAL",
    "_CREDENTIALS",
    "_PASSWORD",
    "_SECRET",
    "_TOKEN",
)
_SENSITIVE_ENV_PREFIXES = (
    "AWS_",
    "AZURE_",
    "CHATGPT_",
    "CODEX_",
    "DYLD_",
    "GIT_CONFIG",
    "LD_",
    "OPENAI_",
)
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_FORCED_ENV_KEYS = (
    "CODEX_HOME",
    "HOME",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
)


def _forbidden_extra_env(name: str) -> bool:
    upper = name.upper()
    return (
        upper in _FORBIDDEN_EXTRA_ENV_NAMES
        or upper.startswith(_SENSITIVE_ENV_PREFIXES)
        or upper.endswith(_SENSITIVE_ENV_SUFFIXES)
        or any(marker in upper for marker in ("CREDENTIAL", "PASSWORD", "PROXY", "SECRET", "TOKEN"))
    )


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _resolve_codex(codex: str, *, path_env: str | None) -> Path:
    candidate: str | None
    if os.sep in codex or (os.altsep is not None and os.altsep in codex):
        candidate = str(Path(codex).expanduser().absolute())
    else:
        candidate = shutil.which(codex, path=path_env)
    if candidate is None:
        raise FileNotFoundError(f"Codex executable was not found: {codex}")
    resolved = Path(candidate).resolve(strict=True)
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise ValueError("codex must resolve to an executable regular file")
    return resolved


def _verify_code_mode_host(codex: Path) -> str:
    """Fail before authentication/model use when the pinned tool host is absent."""

    host = codex.with_name(CODE_MODE_HOST_BASENAME)
    try:
        info = host.stat(follow_symlinks=False)
    except OSError as exc:
        raise RuntimeError("pinned Codex code-mode host is unavailable") from exc
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o022
        or not os.access(host, os.X_OK)
    ):
        raise RuntimeError("pinned Codex code-mode host is unsafe")
    digest = _sha256_file(host)
    if digest != CODEX_0_149_CODE_MODE_HOST_SHA256:
        raise RuntimeError("pinned Codex code-mode host has an unexpected SHA-256")
    return digest


def _codex_version(codex: Path, *, env: Mapping[str, str], cwd: Path) -> str:
    try:
        completed = subprocess.run(
            (str(codex), "--version"),
            cwd=cwd,
            env=dict(env),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("failed to query the pinned Codex version") from exc
    if completed.returncode != 0:
        raise RuntimeError("pinned Codex executable rejected --version")
    version = " ".join(completed.stdout.decode(errors="replace").split())
    if not version or len(version) > 256:
        raise RuntimeError("pinned Codex returned an invalid version identifier")
    return version


def _toml_string(value: str) -> str:
    # JSON basic strings are also valid TOML basic strings for environment data.
    return json.dumps(value, ensure_ascii=False)


def _shell_environment_override(env: Mapping[str, str]) -> str:
    entries = ",".join(f"{_toml_string(name)}={_toml_string(env[name])}" for name in sorted(env))
    return f"shell_environment_policy.set={{{entries}}}"


def _model_shell_environment(app_server_env: Mapping[str, str]) -> dict[str, str]:
    """Remove transport/auth routing from the environment exposed to tools."""

    excluded = {"CODEX_HOME", *TRANSPORT_PROXY_ENV_NAMES}
    return {
        name: value
        for name, value in app_server_env.items()
        if name not in excluded and not _forbidden_extra_env(name)
    }


def _require_transport_proxies(source: Mapping[str, str]) -> None:
    """Fail closed unless both private transport proxy channels are present."""

    if any(
        not isinstance(source.get(name), str) or not source[name]
        for name in TRANSPORT_PROXY_ENV_NAMES
    ):
        raise ValueError(
            "dedicated OAuth runtime requires non-empty lowercase http_proxy and https_proxy"
        )


def _normalize_read_only_paths(paths: Iterable[str | Path]) -> tuple[Path, ...]:
    normalized: dict[str, Path] = {}
    for raw_path in paths:
        path = Path(raw_path)
        if not path.is_absolute():
            raise ValueError("read-only paths must be absolute")
        resolved = path.resolve(strict=True)
        normalized[str(resolved)] = resolved
    return tuple(normalized[key] for key in sorted(normalized))


def controlled_permission_profile_overrides(
    codex: str | Path,
    *,
    read_only_paths: Iterable[str | Path] = (),
    denied_paths: Iterable[str | Path] = (),
) -> tuple[str, ...]:
    """Return the no-parent named profile used by controlled-clean runs.

    The profile starts at ``:minimal`` instead of extending ``:read-only`` so
    paths outside the worktree do not inherit broad read access.  Repository
    secrets matching ``**/.env*`` remain denied even inside the writable root.
    """
    codex_path = Path(codex)
    if not codex_path.is_absolute():
        raise ValueError("controlled permission profile requires an absolute Codex path")
    normalized_read_only_paths = _normalize_read_only_paths(read_only_paths)
    normalized_denied_paths = _normalize_read_only_paths(denied_paths)
    filesystem = {
        ":minimal": "read",
        str(codex_path): "read",
        **{str(path): "read" for path in normalized_read_only_paths},
        **{str(path): "deny" for path in normalized_denied_paths},
        ":workspace_roots": {".": "write", "**/.env*": "deny"},
        "glob_scan_max_depth": 16,
    }
    filesystem_toml = ",".join(
        f"{_toml_string(name)}={_toml_value(value)}" for name, value in filesystem.items()
    )
    return (
        f'default_permissions="{CONTROLLED_PERMISSION_PROFILE}"',
        (f"permissions.{CONTROLLED_PERMISSION_PROFILE}.filesystem={{{filesystem_toml}}}"),
        f"permissions.{CONTROLLED_PERMISSION_PROFILE}.network.enabled=false",
    )


def _toml_value(value: str | int | Mapping[str, str]) -> str:
    if isinstance(value, str):
        return _toml_string(value)
    if isinstance(value, int):
        return str(value)
    entries = ",".join(
        f"{_toml_string(name)}={_toml_string(setting)}" for name, setting in value.items()
    )
    return f"{{{entries}}}"


class ManagedProjectTrustError(RuntimeError):
    """A content-free failure of the temporary project-trust lifecycle."""

    _CODES = frozenset(
        {
            "project_trust_cleanup_failed",
            "project_trust_install_failed",
            "project_trust_lifecycle_failed",
            "project_trust_recovery_busy",
            "project_trust_recovery_failed",
        }
    )

    def __init__(self, message: str, *, code: str = "project_trust_lifecycle_failed") -> None:
        self.code = code if code in self._CODES else "project_trust_lifecycle_failed"
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class ManagedProjectTrust:
    """Private proof of one exact temporary trust-only ``config.toml``."""

    config_path: Path = field(repr=False)
    project_roots: tuple[Path, ...] = field(repr=False)
    config_bytes: bytes = field(repr=False)
    file_descriptor: int = field(repr=False, compare=False)
    file_identity: tuple[int, int, int, int, int, int, int, int, int] = field(repr=False)
    directory_identity: tuple[int, int, int, int] = field(repr=False)

    @property
    def entry_count(self) -> int:
        return len(self.project_roots)

    def expected_config(self) -> dict[str, Any]:
        """Return the exact private semantic shape expected from ``config/read``."""

        return {"projects": {str(root): {"trust_level": "trusted"} for root in self.project_roots}}

    def assert_active(self) -> None:
        """Fail closed unless the live capability still names exact unchanged bytes."""

        _verify_managed_project_trust(self)


def _file_identity(
    info: os.stat_result,
) -> tuple[int, int, int, int, int, int, int, int, int]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_uid,
        info.st_gid,
        stat.S_IMODE(info.st_mode),
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _canonical_trust_roots(paths: Iterable[str | Path], *, profile_root: Path) -> tuple[Path, ...]:
    roots: dict[str, Path] = {}
    for raw_path in paths:
        try:
            supplied = Path(raw_path)
            raw = os.fspath(supplied)
            absolute = Path(os.path.abspath(raw))
            resolved = absolute.resolve(strict=True)
        except (OSError, RuntimeError, TypeError, ValueError):
            raise ManagedProjectTrustError("managed project trust root is invalid") from None
        if (
            not supplied.is_absolute()
            or supplied != absolute
            or resolved != absolute
            or not resolved.is_dir()
            or resolved == Path("/")
            or resolved == profile_root
            or resolved.is_relative_to(profile_root)
            or profile_root.is_relative_to(resolved)
        ):
            raise ManagedProjectTrustError("managed project trust root is invalid")
        roots[str(resolved)] = resolved
    if len(roots) != 1:
        raise ManagedProjectTrustError("managed project trust root count is invalid")
    return tuple(roots[key] for key in sorted(roots))


def _managed_trust_bytes(project_roots: tuple[Path, ...]) -> bytes:
    if len(project_roots) != 1:
        raise ManagedProjectTrustError("managed project trust root count is invalid")
    sections = [
        f'[projects.{_toml_string(str(root))}]\ntrust_level = "trusted"\n' for root in project_roots
    ]
    return "\n".join(sections).encode("utf-8")


def _open_profile_directory(profile_root: Path) -> tuple[int, tuple[int, int, int, int]]:
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        descriptor = os.open(profile_root, flags)
    except OSError as exc:
        raise ManagedProjectTrustError("managed project trust profile is unavailable") from exc
    info = os.fstat(descriptor)
    identity = (info.st_dev, info.st_ino, info.st_uid, stat.S_IMODE(info.st_mode))
    if (
        not stat.S_ISDIR(info.st_mode)
        or identity[3] != 0o700
        or (hasattr(os, "geteuid") and identity[2] != os.geteuid())
    ):
        os.close(descriptor)
        raise ManagedProjectTrustError("managed project trust profile is unsafe")
    return descriptor, identity


def _write_all(descriptor: int, value: bytes) -> None:
    view = memoryview(value)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError("short write")
        view = view[written:]


def _install_managed_project_trust(
    profile_root: Path,
    project_roots: tuple[Path, ...],
) -> ManagedProjectTrust:
    config_bytes = _managed_trust_bytes(project_roots)
    directory_fd, directory_identity = _open_profile_directory(profile_root)
    descriptor: int | None = None
    try:
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        try:
            descriptor = os.open("config.toml", flags, 0o600, dir_fd=directory_fd)
        except OSError as exc:
            raise ManagedProjectTrustError("managed project trust config already exists") from exc
        os.fchmod(descriptor, 0o600)
        _write_all(descriptor, config_bytes)
        os.fsync(descriptor)
        info = os.fstat(descriptor)
        identity = _file_identity(info)
        if (
            not stat.S_ISREG(info.st_mode)
            or identity[0] != directory_identity[0]
            or identity[4:7] != (0o600, 1, len(config_bytes))
            or (hasattr(os, "geteuid") and identity[2] != os.geteuid())
        ):
            raise ManagedProjectTrustError("managed project trust config is unsafe")
        path_info = os.stat("config.toml", dir_fd=directory_fd, follow_symlinks=False)
        if _file_identity(path_info) != identity:
            raise ManagedProjectTrustError("managed project trust config changed during install")
        if directory_identity != (
            (current := os.fstat(directory_fd)).st_dev,
            current.st_ino,
            current.st_uid,
            stat.S_IMODE(current.st_mode),
        ):
            raise ManagedProjectTrustError("managed project trust profile changed during install")
        os.fsync(directory_fd)
        trust = ManagedProjectTrust(
            config_path=profile_root / "config.toml",
            project_roots=project_roots,
            config_bytes=config_bytes,
            file_descriptor=descriptor,
            file_identity=identity,
            directory_identity=directory_identity,
        )
        descriptor = None
        return trust
    except ManagedProjectTrustError:
        raise
    except OSError as exc:
        raise ManagedProjectTrustError(
            "managed project trust config could not be installed"
        ) from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(directory_fd)


def _verify_managed_project_trust(trust: ManagedProjectTrust) -> None:
    directory_fd, directory_identity = _open_profile_directory(trust.config_path.parent)
    try:
        if directory_identity != trust.directory_identity:
            raise ManagedProjectTrustError("managed project trust profile changed before cleanup")
        before = os.fstat(trust.file_descriptor)
        if _file_identity(before) != trust.file_identity or not stat.S_ISREG(before.st_mode):
            raise ManagedProjectTrustError("managed project trust config changed before cleanup")
        try:
            contents = os.pread(trust.file_descriptor, len(trust.config_bytes) + 1, 0)
        except OSError as exc:
            raise ManagedProjectTrustError(
                "managed project trust config changed before cleanup"
            ) from exc
        if contents != trust.config_bytes:
            raise ManagedProjectTrustError("managed project trust config changed before cleanup")
        after = os.fstat(trust.file_descriptor)
        path_info = os.stat("config.toml", dir_fd=directory_fd, follow_symlinks=False)
        if (
            _file_identity(after) != trust.file_identity
            or _file_identity(path_info) != trust.file_identity
        ):
            raise ManagedProjectTrustError("managed project trust config changed before cleanup")
        current_directory = os.fstat(directory_fd)
        if directory_identity != (
            current_directory.st_dev,
            current_directory.st_ino,
            current_directory.st_uid,
            stat.S_IMODE(current_directory.st_mode),
        ):
            raise ManagedProjectTrustError("managed project trust profile changed before cleanup")
    except ManagedProjectTrustError:
        raise
    except OSError as exc:
        raise ManagedProjectTrustError(
            "managed project trust config changed before cleanup"
        ) from exc
    finally:
        os.close(directory_fd)


def _close_managed_project_trust_descriptor(trust: ManagedProjectTrust) -> None:
    """Close the private proof descriptor exactly once."""

    descriptor = trust.file_descriptor
    if descriptor < 0:
        return
    try:
        os.close(descriptor)
    except OSError:
        # The capability is retired either way.  A close error must not make a
        # later attempt target an integer that the process may already reuse.
        pass
    finally:
        # ``ManagedProjectTrust`` stays frozen to callers.  Invalidating the
        # private descriptor internally prevents a later double-close from
        # hitting an unrelated descriptor that reused the same integer.
        object.__setattr__(trust, "file_descriptor", -1)


def _unlinked_trust_identity_matches(
    trust: ManagedProjectTrust,
    info: os.stat_result,
) -> bool:
    expected = trust.file_identity
    return (
        stat.S_ISREG(info.st_mode)
        and (info.st_dev, info.st_ino, info.st_uid, info.st_gid) == expected[:4]
        and stat.S_IMODE(info.st_mode) == expected[4]
        and info.st_nlink == 0
        and info.st_size == expected[6]
        and info.st_mtime_ns == expected[7]
        and info.st_ctime_ns >= expected[8]
    )


def _descriptor_has_expected_bytes(trust: ManagedProjectTrust) -> bool:
    try:
        contents = os.pread(trust.file_descriptor, len(trust.config_bytes) + 1, 0)
    except OSError:
        return False
    return contents == trust.config_bytes


def _verify_unlinked_managed_project_trust(
    trust: ManagedProjectTrust,
    *,
    directory_fd: int,
) -> None:
    """Prove that unlink removed the held expected inode, not merely a name."""

    try:
        os.stat("config.toml", dir_fd=directory_fd, follow_symlinks=False)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise ManagedProjectTrustError(
            "managed project trust config cleanup could not be verified"
        ) from exc
    else:
        raise ManagedProjectTrustError("managed project trust config remained after cleanup")
    try:
        info = os.fstat(trust.file_descriptor)
    except OSError as exc:
        raise ManagedProjectTrustError(
            "managed project trust config cleanup could not be verified"
        ) from exc
    if not _unlinked_trust_identity_matches(trust, info) or not _descriptor_has_expected_bytes(
        trust
    ):
        raise ManagedProjectTrustError(
            "managed project trust config cleanup removed an unexpected object"
        )


def _remove_managed_project_trust(trust: ManagedProjectTrust) -> None:
    """Remove one exact active config, retaining the proof fd on failure."""

    directory_fd: int | None = None
    removed_and_verified = False
    try:
        _verify_managed_project_trust(trust)
        directory_fd, directory_identity = _open_profile_directory(trust.config_path.parent)
        if directory_identity != trust.directory_identity:
            raise ManagedProjectTrustError("managed project trust profile changed before cleanup")
        path_info = os.stat("config.toml", dir_fd=directory_fd, follow_symlinks=False)
        if _file_identity(path_info) != trust.file_identity:
            raise ManagedProjectTrustError("managed project trust config changed before cleanup")
        os.unlink("config.toml", dir_fd=directory_fd)
        os.fsync(directory_fd)
        _verify_unlinked_managed_project_trust(trust, directory_fd=directory_fd)
        removed_and_verified = True
    except ManagedProjectTrustError:
        raise
    except OSError as exc:
        raise ManagedProjectTrustError("managed project trust config cleanup failed") from exc
    finally:
        if directory_fd is not None:
            os.close(directory_fd)
        if removed_and_verified:
            _close_managed_project_trust_descriptor(trust)


def _retry_managed_project_trust_cleanup(trust: ManagedProjectTrust) -> None:
    """Make the sole exact cleanup retry after the AppServer was reaped."""

    try:
        current = os.fstat(trust.file_descriptor)
    except OSError as exc:
        raise ManagedProjectTrustError(
            "managed project trust cleanup proof is unavailable"
        ) from exc
    if _file_identity(current) == trust.file_identity:
        _remove_managed_project_trust(trust)
        return
    if not _unlinked_trust_identity_matches(trust, current) or not _descriptor_has_expected_bytes(
        trust
    ):
        raise ManagedProjectTrustError("managed project trust cleanup proof changed")
    directory_fd, directory_identity = _open_profile_directory(trust.config_path.parent)
    completed = False
    try:
        if directory_identity != trust.directory_identity:
            raise ManagedProjectTrustError("managed project trust profile changed after cleanup")
        # A prior unlink may have succeeded even if its fsync or final proof
        # failed.  Never touch a new name: only finalize when the name is absent
        # and the retained inode is the exact expected, now-unlinked object.
        os.fsync(directory_fd)
        _verify_unlinked_managed_project_trust(trust, directory_fd=directory_fd)
        completed = True
    finally:
        os.close(directory_fd)
        if completed:
            _close_managed_project_trust_descriptor(trust)


def _canonical_recovery_profile_root(profile_root: str | Path) -> Path:
    try:
        supplied = Path(profile_root)
        absolute = Path(os.path.abspath(os.fspath(supplied)))
        resolved = absolute.resolve(strict=True)
    except (OSError, RuntimeError, TypeError, ValueError):
        raise ManagedProjectTrustError(
            "managed project trust recovery profile is invalid",
            code="project_trust_recovery_failed",
        ) from None
    if not supplied.is_absolute() or supplied != absolute or resolved != absolute:
        raise ManagedProjectTrustError(
            "managed project trust recovery profile is invalid",
            code="project_trust_recovery_failed",
        )
    return resolved


def _open_managed_project_trust_recovery_lock(
    directory_fd: int,
    *,
    directory_identity: tuple[int, int, int, int],
) -> int:
    flags = os.O_RDWR
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        descriptor = os.open(_OAUTH_PROFILE_LOCK_NAME, flags, dir_fd=directory_fd)
    except OSError as exc:
        raise ManagedProjectTrustError(
            "managed project trust recovery lock is unavailable",
            code="project_trust_recovery_failed",
        ) from exc
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_dev != directory_identity[0]
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
            or (hasattr(os, "geteuid") and info.st_uid != os.geteuid())
        ):
            raise ManagedProjectTrustError(
                "managed project trust recovery lock is unsafe",
                code="project_trust_recovery_failed",
            )
        path_info = os.stat(
            _OAUTH_PROFILE_LOCK_NAME,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )
        if _file_identity(path_info) != _file_identity(info):
            raise ManagedProjectTrustError(
                "managed project trust recovery lock changed",
                code="project_trust_recovery_failed",
            )
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in {errno.EACCES, errno.EAGAIN}:
                raise ManagedProjectTrustError(
                    "managed project trust recovery lock is busy",
                    code="project_trust_recovery_busy",
                ) from exc
            raise ManagedProjectTrustError(
                "managed project trust recovery lock failed",
                code="project_trust_recovery_failed",
            ) from exc
        locked_info = os.fstat(descriptor)
        locked_path_info = os.stat(
            _OAUTH_PROFILE_LOCK_NAME,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )
        if _file_identity(locked_info) != _file_identity(info) or _file_identity(
            locked_path_info
        ) != _file_identity(info):
            raise ManagedProjectTrustError(
                "managed project trust recovery lock changed",
                code="project_trust_recovery_failed",
            )
        os.set_inheritable(descriptor, False)
        return descriptor
    except ManagedProjectTrustError:
        os.close(descriptor)
        raise
    except OSError as exc:
        os.close(descriptor)
        raise ManagedProjectTrustError(
            "managed project trust recovery lock changed",
            code="project_trust_recovery_failed",
        ) from exc
    except BaseException:
        os.close(descriptor)
        raise


def _open_exact_orphaned_project_trust(
    profile_root: Path,
    project_roots: tuple[Path, ...],
    *,
    directory_fd: int,
    directory_identity: tuple[int, int, int, int],
) -> ManagedProjectTrust:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        descriptor = os.open("config.toml", flags, dir_fd=directory_fd)
    except OSError as exc:
        raise ManagedProjectTrustError(
            "managed project trust recovery config is unavailable",
            code="project_trust_recovery_failed",
        ) from exc
    config_bytes = _managed_trust_bytes(project_roots)
    try:
        info = os.fstat(descriptor)
        identity = _file_identity(info)
        path_info = os.stat("config.toml", dir_fd=directory_fd, follow_symlinks=False)
        if (
            not stat.S_ISREG(info.st_mode)
            or identity[0] != directory_identity[0]
            or identity[4:7] != (0o600, 1, len(config_bytes))
            or (hasattr(os, "geteuid") and identity[2] != os.geteuid())
            or _file_identity(path_info) != identity
            or os.pread(descriptor, len(config_bytes) + 1, 0) != config_bytes
            or _file_identity(os.fstat(descriptor)) != identity
        ):
            raise ManagedProjectTrustError(
                "managed project trust recovery config does not match",
                code="project_trust_recovery_failed",
            )
        return ManagedProjectTrust(
            config_path=profile_root / "config.toml",
            project_roots=project_roots,
            config_bytes=config_bytes,
            file_descriptor=descriptor,
            file_identity=identity,
            directory_identity=directory_identity,
        )
    except ManagedProjectTrustError:
        os.close(descriptor)
        raise
    except OSError as exc:
        os.close(descriptor)
        raise ManagedProjectTrustError(
            "managed project trust recovery config changed",
            code="project_trust_recovery_failed",
        ) from exc
    except BaseException:
        os.close(descriptor)
        raise


def recover_orphaned_managed_project_trust(
    profile_root: str | Path,
    *,
    project_trust_target: str | Path,
    require_auth: bool = True,
    base_env: Mapping[str, str] | None = None,
) -> OAuthProfileStatus:
    """Remove an exact stranded trust config under a nonblocking raw flock.

    Ordinary profile acquisition intentionally rejects ``config.toml`` before
    taking the flock.  This narrow recovery entry point therefore validates
    only path metadata until it owns the existing profile lock.  It never
    derives the project target from the file: callers must supply the exact
    canonical target whose expected bytes are reconstructed independently.
    The ordinary profile validator runs only after exact removal.
    """

    root = _canonical_recovery_profile_root(profile_root)
    try:
        directory_fd, directory_identity = _open_profile_directory(root)
    except ManagedProjectTrustError as exc:
        raise ManagedProjectTrustError(
            "managed project trust recovery profile is unsafe",
            code="project_trust_recovery_failed",
        ) from exc
    lock_fd: int | None = None
    trust: ManagedProjectTrust | None = None
    try:
        lock_fd = _open_managed_project_trust_recovery_lock(
            directory_fd,
            directory_identity=directory_identity,
        )
        try:
            project_roots = _canonical_trust_roots((project_trust_target,), profile_root=root)
        except ManagedProjectTrustError as exc:
            raise ManagedProjectTrustError(
                "managed project trust recovery target is invalid",
                code="project_trust_recovery_failed",
            ) from exc
        trust = _open_exact_orphaned_project_trust(
            root,
            project_roots,
            directory_fd=directory_fd,
            directory_identity=directory_identity,
        )
        _remove_managed_project_trust(trust)
        trust = None
        try:
            return validate_oauth_profile(
                root,
                require_auth=require_auth,
                base_env=base_env,
            )
        except OAuthProfileError as exc:
            raise ManagedProjectTrustError(
                "managed project trust recovery profile validation failed",
                code="project_trust_recovery_failed",
            ) from exc
    except ManagedProjectTrustError as exc:
        if exc.code in {"project_trust_recovery_busy", "project_trust_recovery_failed"}:
            raise
        raise ManagedProjectTrustError(
            "managed project trust recovery failed",
            code="project_trust_recovery_failed",
        ) from exc
    finally:
        if trust is not None:
            _close_managed_project_trust_descriptor(trust)
        if lock_fd is not None:
            # As with the ordinary lease, close rather than explicit LOCK_UN.
            # A future implementation may deliberately share the open-file
            # description, and close preserves that fail-closed ownership rule.
            os.close(lock_fd)
        os.close(directory_fd)


class ManagedProjectTrustController:
    """Lease-bound controller for the narrow temporary trust configuration."""

    def __init__(
        self,
        lease: LockedOAuthProfile,
        *,
        project_trust_target: str | Path | None,
    ) -> None:
        lease.assert_active_lease()
        self._lease = lease
        self._profile_root = lease.root.resolve(strict=True)
        self._project_roots = (
            ()
            if project_trust_target is None
            else _canonical_trust_roots(
                (project_trust_target,),
                profile_root=self._profile_root,
            )
        )
        self._activation_lock = threading.Lock()
        self._closed = False
        self._poisoned = False
        self._cleanup_retry_used = False
        self._stranded_trust: ManagedProjectTrust | None = None

    @property
    def target_bound(self) -> bool:
        return len(self._project_roots) == 1

    @property
    def target(self) -> Path | None:
        return self._project_roots[0] if self.target_bound else None

    @property
    def poisoned(self) -> bool:
        """Whether a lifecycle failure permanently disabled this controller."""

        return self._poisoned

    @property
    def cleanup_pending(self) -> bool:
        """Whether an exact proof descriptor is retained for the reap retry."""

        return self._stranded_trust is not None

    @contextmanager
    def activate(self) -> Iterator[ManagedProjectTrust]:
        self._lease.assert_active_lease()
        if not self._activation_lock.acquire(blocking=False):
            raise ManagedProjectTrustError(
                "managed project trust controller is unavailable",
                code="project_trust_install_failed",
            )
        trust: ManagedProjectTrust | None = None
        try:
            if self._closed or self._poisoned or not self.target_bound:
                raise ManagedProjectTrustError(
                    "managed project trust controller is unavailable",
                    code="project_trust_install_failed",
                )
            try:
                trust = _install_managed_project_trust(self._profile_root, self._project_roots)
            except BaseException as exc:
                self._poisoned = True
                raise ManagedProjectTrustError(
                    "managed project trust config installation failed",
                    code="project_trust_install_failed",
                ) from exc
            try:
                yield trust
            finally:
                try:
                    _remove_managed_project_trust(trust)
                except BaseException as exc:
                    self._poisoned = True
                    self._stranded_trust = trust
                    raise ManagedProjectTrustError(
                        "managed project trust config cleanup failed",
                        code="project_trust_cleanup_failed",
                    ) from exc
        finally:
            self._activation_lock.release()

    def retry_cleanup_after_reap(self) -> None:
        """Use the retained proof for one retry after AppServer process-group reap.

        This method cannot itself observe another component's process handle;
        its name and one-shot state make the ordering contract explicit.  The
        caller must first complete the AppServer close/reap barrier.
        """

        self._lease.assert_active_lease()
        if not self._activation_lock.acquire(blocking=False):
            raise ManagedProjectTrustError(
                "managed project trust cleanup retry is unavailable",
                code="project_trust_cleanup_failed",
            )
        try:
            trust = self._stranded_trust
            if self._closed or not self._poisoned or self._cleanup_retry_used or trust is None:
                raise ManagedProjectTrustError(
                    "managed project trust cleanup retry is unavailable",
                    code="project_trust_cleanup_failed",
                )
            self._cleanup_retry_used = True
            try:
                _retry_managed_project_trust_cleanup(trust)
            except BaseException as exc:
                _close_managed_project_trust_descriptor(trust)
                self._stranded_trust = None
                raise ManagedProjectTrustError(
                    "managed project trust config cleanup retry failed",
                    code="project_trust_cleanup_failed",
                ) from exc
            self._stranded_trust = None
        finally:
            self._activation_lock.release()

    def close(self) -> None:
        if not self._activation_lock.acquire(blocking=False):
            raise ManagedProjectTrustError("managed project trust activation is still active")
        try:
            self._closed = True
            if self._stranded_trust is not None:
                _close_managed_project_trust_descriptor(self._stranded_trust)
                self._stranded_trust = None
        finally:
            self._activation_lock.release()


@dataclass(frozen=True)
class IsolatedCodexRuntime:
    """Prepared launch parameters and their credential-free audit record."""

    runtime_root: Path
    home: Path
    codex_home: Path = field(repr=False)
    argv: tuple[str, ...] = field(repr=False)
    env: Mapping[str, str] = field(repr=False, compare=False)
    pass_fds: tuple[int, ...] = field(repr=False, compare=False)
    managed_project_trust_controller: ManagedProjectTrustController | None = field(
        repr=False,
        compare=False,
    )
    manifest_json: str
    manifest_sha256: str
    feature_policy_sha256: str = FEATURE_POLICY_SHA256

    @property
    def manifest(self) -> dict[str, Any]:
        """Return a fresh manifest object so callers cannot invalidate its hash."""
        value = json.loads(self.manifest_json)
        assert isinstance(value, dict)
        return value


def build_isolated_codex_env(
    *,
    home: Path,
    codex_home: Path,
    xdg_root: Path,
    base_env: Mapping[str, str] | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> tuple[dict[str, str], tuple[str, ...], tuple[str, ...]]:
    """Build a strict-allowlist child environment.

    Environment names associated with loaders, language startup injection,
    provider credentials, Git config, or proxies cannot be reintroduced through
    ``extra_env``.
    """
    source = os.environ if base_env is None else base_env
    inherited_keys = tuple(sorted(name for name in INHERITED_ENV_ALLOWLIST if name in source))
    env = {name: source[name] for name in inherited_keys}
    transport_proxy_keys = tuple(name for name in TRANSPORT_PROXY_ENV_NAMES if name in source)
    env.update({name: source[name] for name in transport_proxy_keys})
    extras = {} if extra_env is None else dict(extra_env)
    for name, value in extras.items():
        if not _ENV_NAME.fullmatch(name):
            raise ValueError(f"invalid extra environment variable name: {name!r}")
        if name in _FORCED_ENV_KEYS or name in INHERITED_ENV_ALLOWLIST:
            raise ValueError(f"extra environment variable is reserved: {name}")
        if _forbidden_extra_env(name):
            raise ValueError(f"extra environment variable is forbidden: {name}")
        if not isinstance(value, str):
            raise TypeError(f"extra environment value must be a string: {name}")
        env[name] = value
    env.update(
        {
            "HOME": str(home),
            "CODEX_HOME": str(codex_home),
            "XDG_CACHE_HOME": str(xdg_root / "cache"),
            "XDG_CONFIG_HOME": str(xdg_root / "config"),
            "XDG_DATA_HOME": str(xdg_root / "data"),
            "XDG_STATE_HOME": str(xdg_root / "state"),
        }
    )
    return env, inherited_keys, tuple(sorted(extras))


def _prepare_dedicated_codex_isolation(
    runtime_root: str | Path,
    *,
    profile: OAuthProfileStatus,
    lock_fd: int,
    managed_project_trust_controller: ManagedProjectTrustController | None = None,
    codex: str = "codex",
    base_env: Mapping[str, str] | None = None,
    extra_env: Mapping[str, str] | None = None,
    read_only_paths: Iterable[str | Path] = (),
    expected_codex_sha256: str | None = None,
    expected_codex_version: str | None = None,
) -> IsolatedCodexRuntime:
    """Prepare a runtime that directly uses an already locked OAuth profile."""

    root = Path(runtime_root).absolute()
    if root.exists():
        raise FileExistsError(f"isolated runtime root already exists: {root}")
    normalized_read_only_paths = _normalize_read_only_paths(read_only_paths)
    source = os.environ if base_env is None else base_env
    _require_transport_proxies(source)
    root.mkdir(mode=0o700)
    home = root / "home"
    xdg_root = root / "xdg"
    for directory in (
        home,
        xdg_root,
        xdg_root / "cache",
        xdg_root / "config",
        xdg_root / "data",
        xdg_root / "state",
    ):
        directory.mkdir(mode=0o700)

    env, inherited_env_keys, extra_env_keys = build_isolated_codex_env(
        home=home,
        codex_home=profile.root,
        xdg_root=xdg_root,
        base_env=base_env,
        extra_env=extra_env,
    )
    codex_path = _resolve_codex(codex, path_env=source.get("PATH"))
    codex_sha256 = _sha256_file(codex_path)
    if expected_codex_sha256 is not None and codex_sha256 != expected_codex_sha256:
        raise RuntimeError("resolved Codex binary does not match the expected SHA-256")
    code_mode_host_sha256 = _verify_code_mode_host(codex_path)
    codex_version = _codex_version(codex_path, env=env, cwd=home)
    if expected_codex_version is not None and codex_version != expected_codex_version:
        raise RuntimeError("resolved Codex binary does not match the expected version")

    # Even ``codex --version`` may initialize packaged system-skill state in
    # CODEX_HOME.  Revalidate that state before publishing its inventory, but
    # do not let the version probe rotate or replace the sealed credential or
    # profile identity under the lease.
    refreshed_profile = validate_oauth_profile(
        profile.root,
        require_auth=True,
        base_env=source,
    )
    verify_oauth_profile_codex_binding(
        refreshed_profile,
        binary_basename=codex_path.name,
        sha256=codex_sha256,
        version=codex_version,
    )
    if (
        refreshed_profile.profile_uuid,
        refreshed_profile.credential_epoch,
        refreshed_profile.auth_device,
        refreshed_profile.auth_inode,
        refreshed_profile.codex_binary_basename,
        refreshed_profile.codex_sha256,
        refreshed_profile.codex_version,
    ) != (
        profile.profile_uuid,
        profile.credential_epoch,
        profile.auth_device,
        profile.auth_inode,
        profile.codex_binary_basename,
        profile.codex_sha256,
        profile.codex_version,
    ):
        raise OAuthProfileError("OAuth profile identity changed during Codex version query")
    profile = refreshed_profile
    if list(home.iterdir()):
        raise RuntimeError("Codex --version wrote state into the temporary runtime home")

    denied_daily_homes = tuple(path for path in daily_codex_homes(base_env) if path.exists())
    if any(
        codex_path == protected or codex_path.is_relative_to(protected)
        for protected in (profile.root, *denied_daily_homes)
    ):
        raise RuntimeError("pinned Codex executable must be outside every denied Codex home")

    model_shell_env = _model_shell_environment(env)
    shell_environment_override = _shell_environment_override(model_shell_env)
    permission_overrides = controlled_permission_profile_overrides(
        codex_path,
        read_only_paths=normalized_read_only_paths,
        denied_paths=(profile.root, *denied_daily_homes),
    )
    dynamic_args: list[str] = []
    for override in (*permission_overrides, shell_environment_override):
        dynamic_args.extend(("--config", override))
    argv = (str(codex_path), *FROZEN_APP_SERVER_ARGS, *dynamic_args)
    # This hash is intentionally independent of profile/runtime paths and
    # environment values.  Those values are needed by the child but never
    # belong in a public experiment artifact, even indirectly.
    redacted_runtime_policy = {
        "permission_shape": {
            "daily_codex_home_deny_count": len(denied_daily_homes),
            "read_only_count": len(normalized_read_only_paths),
            "profile": CONTROLLED_PERMISSION_PROFILE,
        },
        "shell_environment_keys": sorted(model_shell_env),
        "transport_proxy_keys": [name for name in TRANSPORT_PROXY_ENV_NAMES if name in env],
        "stable_app_server_args": FROZEN_APP_SERVER_ARGS,
    }
    manifest = {
        "schema_version": 2,
        "policy_version": ISOLATION_POLICY_VERSION,
        "factory_clean_policy": {"name": FACTORY_CLEAN_POLICY, "implemented": False},
        "feature_policy_sha256": FEATURE_POLICY_SHA256,
        "oauth_profile": profile.manifest,
        "permission_profile": {
            "extends": None,
            "filesystem": {
                ":minimal": "read",
                "<codex_binary>": "read",
                "<daily_codex_homes>": {
                    "access": "deny",
                    "count": len(denied_daily_homes),
                },
                "<oauth_profile>": "deny",
                ":workspace_roots": {".": "write", "**/.env*": "deny"},
                "glob_scan_max_depth": 16,
            },
            "name": CONTROLLED_PERMISSION_PROFILE,
            "network_enabled": False,
            "read_only_paths": {"count": len(normalized_read_only_paths)},
        },
        "argv": {
            "dynamic_values_recorded": False,
            "redacted_runtime_policy_sha256": _sha256_json(redacted_runtime_policy),
            "stable_policy_args": list(FROZEN_APP_SERVER_ARGS),
            "stable_policy_sha256": FEATURE_POLICY_SHA256,
        },
        "codex": {
            "binary_basename": codex_path.name,
            "expected_sha256": expected_codex_sha256,
            "expected_version": expected_codex_version,
            "sha256": codex_sha256,
            "sha256_pin_verified": expected_codex_sha256 is not None,
            "version": codex_version,
            "version_pin_verified": expected_codex_version is not None,
            "outside_denied_homes_verified": True,
            "code_mode_host": {
                "basename": CODE_MODE_HOST_BASENAME,
                "sha256": code_mode_host_sha256,
                "sha256_pin_verified": True,
            },
        },
        "managed_project_trust": {
            "activation_scope": "candidate-batch-only",
            "config_present_at_runtime_yield": False,
            "entry_count": (
                1
                if managed_project_trust_controller is not None
                and managed_project_trust_controller.target_bound
                else 0
            ),
            "paths_recorded": False,
            "policy_sha256": MANAGED_PROJECT_TRUST_POLICY_SHA256,
            "supported": managed_project_trust_controller is not None,
            "target_bound": (
                managed_project_trust_controller is not None
                and managed_project_trust_controller.target_bound
            ),
        },
        "environment": {
            "child_keys": sorted(env),
            "explicit_extra_keys": list(extra_env_keys),
            "forced_keys": list(_FORCED_ENV_KEYS),
            "host_allowlist": list(INHERITED_ENV_ALLOWLIST),
            "inherited_keys": list(inherited_env_keys),
            "transport_proxy_keys_present": [
                name for name in TRANSPORT_PROXY_ENV_NAMES if name in env
            ],
            "transport_proxy_values_recorded": False,
            "transport_proxy_exposed_to_model_shell": False,
            "values_recorded": False,
        },
        "filesystem": {
            "layout": {
                "codex_home": "external-dedicated-oauth-profile",
                "home": "home",
                "runtime_root": ".",
                "xdg": "xdg",
            },
            "oauth_auth": {
                "content_hashed": False,
                "content_read": False,
                "content_copied": False,
                "exposure": "direct-dedicated-codex-home",
                "path_recorded": False,
            },
        },
        "rpc_fail_close": {
            "required": True,
            "reason": (
                "configuration overrides do not alone prove repository-local instruction "
                "and extension surfaces are absent"
            ),
        },
    }
    manifest_json = _canonical_json(manifest)
    return IsolatedCodexRuntime(
        runtime_root=root,
        home=home,
        codex_home=profile.root,
        argv=argv,
        env=MappingProxyType(env),
        pass_fds=(lock_fd,),
        managed_project_trust_controller=managed_project_trust_controller,
        manifest_json=manifest_json,
        manifest_sha256=hashlib.sha256(manifest_json.encode()).hexdigest(),
    )


@contextmanager
def isolated_codex_runtime(
    *,
    oauth_profile: str | Path | LockedOAuthProfile,
    codex: str = "codex",
    base_env: Mapping[str, str] | None = None,
    extra_env: Mapping[str, str] | None = None,
    read_only_paths: Iterable[str | Path] = (),
    expected_codex_sha256: str | None = None,
    expected_codex_version: str | None = None,
    project_trust_target: str | Path | None = None,
    parent: str | Path | None = None,
) -> Iterator[IsolatedCodexRuntime]:
    """Yield a temporary runtime while exclusively leasing its OAuth profile."""

    parent_path = None if parent is None else str(Path(parent))
    if not isinstance(oauth_profile, LockedOAuthProfile):
        with locked_oauth_profile(
            oauth_profile,  # type: ignore[arg-type]
            require_auth=True,
            base_env=base_env,
        ) as acquired_lease:
            with isolated_codex_runtime(
                oauth_profile=acquired_lease,
                codex=codex,
                base_env=base_env,
                extra_env=extra_env,
                read_only_paths=read_only_paths,
                expected_codex_sha256=expected_codex_sha256,
                expected_codex_version=expected_codex_version,
                project_trust_target=project_trust_target,
                parent=parent,
            ) as runtime:
                yield runtime
        return

    lease = oauth_profile
    lease.begin_app_server_runtime()
    trust_controller: ManagedProjectTrustController | None = None
    try:
        trust_controller = ManagedProjectTrustController(
            lease,
            project_trust_target=project_trust_target,
        )
        lease.status = validate_oauth_profile(
            lease.root,
            require_auth=True,
            base_env=base_env,
        )
        with tempfile.TemporaryDirectory(prefix="keynespatch-codex-", dir=parent_path) as temporary:
            runtime = _prepare_dedicated_codex_isolation(
                Path(temporary) / "runtime",
                profile=lease.status,
                lock_fd=lease.lock_fd,
                managed_project_trust_controller=trust_controller,
                codex=codex,
                base_env=base_env,
                extra_env=extra_env,
                read_only_paths=read_only_paths,
                expected_codex_sha256=expected_codex_sha256,
                expected_codex_version=expected_codex_version,
            )
            yield runtime
    finally:
        try:
            if trust_controller is not None:
                trust_controller.close()
        finally:
            lease.end_app_server_runtime()
