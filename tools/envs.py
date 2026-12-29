"""Build and check the pinned framework environments.

Usage::

    python3 tools/envs.py build <fw>
    python3 tools/envs.py check <fw>

``<fw>`` is one of ``FRAMEWORKS``:

- ``openai_agents`` and ``langgraph`` are Python 3.12 virtual environments in
  ``.venvs/<fw>/``. ``build`` creates the venv with ``uv venv`` (a system
  Python 3.12, never a uv-managed one) and installs
  ``envs/<fw>/requirements.lock`` with ``uv pip sync --require-hashes
  --no-build`` (wheels only: nothing is built from an sdist). The locks were
  compiled with ``uv pip compile --exclude-newer CUTOFF --generate-hashes``;
  the command is in each lock's header.
- ``codex`` is the Codex CLI npm package in ``.tools/codex/``. ``build`` runs
  ``npm install --ignore-scripts`` at the version pinned in
  ``envs/codex/package.json``. That file records, for the launcher and each
  of its six platform binary packages, the registry integrity of the tarball
  and the sha256 of every file in it.

``check`` prints the installed framework versions and compares the whole
installed set with the pin:

- for a venv, every distribution's name and version against the lock (a
  different version, a missing package or an extra one is a mismatch). It
  compares versions only and hashes no file; the hashes are enforced at
  install time, by ``--require-hashes``.
- for Codex, a whole-tree allowlist (``codex_tree_problems``). Every entry
  under ``.tools/codex/`` is visited with ``lstat``, never following a link.
  A regular file must be one of the launcher's or this platform's binary
  package's pinned files, and its sha256 must match; or it must be one of the
  npm bookkeeping files in ``CODEX_BOOKKEEPING``. A directory must hold a
  pinned file. The one allowed symlink is ``node_modules/.bin/codex``, and its
  literal ``readlink`` target must be ``../@openai/codex/bin/codex.js``. Any
  other file, directory, symlink or special file is a mismatch that names its
  path, and so is a missing pinned file. The bookkeeping files are not
  hashed, because npm writes registry URLs and the install directory's name
  into them. Instead, both lockfiles' entries are checked against the
  recorded registry integrity, and ``package.json`` must name only the pinned
  dependency. Only when the whole tree passes does ``check`` run the hashed
  platform binary directly, ``<binary> --version`` with ``codex_env()``. No
  ``node`` and no module resolution are involved.

``codex_bin()`` returns that hashed platform binary. It runs the whole-tree
check first and raises ``EnvTampered`` (a subclass of ``EnvMissing``) on any
problem. The marker and the npm bookkeeping files are read only when ``lstat``
shows a regular file, and are opened with ``O_NOFOLLOW | O_NONBLOCK``, so a
FIFO or a link in their place is a mismatch, never a hang.

Threat model: this verifies the tree at rest. It does not defend against a
process that modifies ``.tools/codex`` concurrently with the check, or between
``codex_bin()`` and exec; such a process already has the user's privileges.

``codex_env()`` is the environment the npm launcher ``bin/codex.js`` gives
the binary. Its docstring cites the launcher's lines.

``build`` is the only step that uses the network. It runs ``check`` as its
last step and only then writes ``.bulletproof-complete`` (``MARKER``) into the
environment, holding the sha256 of the pin file (the lock, or
``envs/codex/package.json``). ``python_for`` and ``codex_bin`` accept an
environment only when that marker matches the current pin file, so a changed
pin forces a rebuild. A build that fails, whose result does not match the
pin, or that is interrupted (a timeout, Ctrl-C, an ``OSError``) removes what
it built, so a half-built environment is never found by ``python_for`` or
``codex_bin``.

Exit codes: 0 built or matching; 1 environment missing, mismatch or failed
build; 2 bad usage or a missing ``uv`` / ``npm``.

Windows is unsupported in R1: the locks do not include pywin32, which the
frameworks need there.

Stdlib only; runs on Python 3.9.
"""

import argparse
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile

_TOOLS = os.path.dirname(os.path.realpath(__file__))
_REPO = os.path.dirname(_TOOLS)

# Where the built environments live (.venvs/, .tools/). The pins are always
# read from this checkout's envs/.
ROOT = _REPO
PINS = os.path.join(_REPO, "envs")

PYTHON_ENVS = ("openai_agents", "langgraph")
CODEX = "codex"
FRAMEWORKS = PYTHON_ENVS + (CODEX,)
PYTHON_VERSION = "3.12"
CUTOFF = "2026-12-01T23:59:59Z"
CODEX_PACKAGE = "@openai/codex"
MARKER = ".bulletproof-complete"

BUILD_TIMEOUT_S = 1800
CHECK_TIMEOUT_S = 60

_PINNED = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;]+)")
_HASH = re.compile(r"--hash=sha256:[0-9a-f]{64}\b")

# Run under the environment's own interpreter, isolated (-I).
_LIST_INSTALLED = (
    "import json, platform\n"
    "from importlib import metadata\n"
    "print(json.dumps({'python': platform.python_version(), 'packages': "
    "{d.metadata['Name']: d.version for d in metadata.distributions()}}))\n"
)


class EnvMissing(Exception):
    """The framework's environment has not been built here."""

    def __init__(self, fw, build_cmd):
        super().__init__("environment %s is not built, or its build is incomplete or older than its "
                         "pin; build it with: %s" % (fw, build_cmd))
        self.fw = fw
        self.build_cmd = build_cmd


class EnvTampered(EnvMissing):
    """The environment is built but no longer matches its pin; ``problems`` lists what differs.

    A subclass of ``EnvMissing``, so a caller that treats a missing environment as not
    runnable treats a tampered one the same way.
    """

    def __init__(self, fw, build_cmd, problems):
        super().__init__(fw, build_cmd)
        self.problems = list(problems)
        self.args = ("environment %s does not match its pin (%s); rebuild it with: %s"
                     % (fw, "; ".join(self.problems[:3]) + ("; ..." if len(self.problems) > 3 else ""),
                        build_cmd),)


def build_command(fw):
    return "python3 tools/envs.py build %s" % fw


def _venv(fw):
    return os.path.join(os.path.abspath(ROOT), ".venvs", fw)


def _codex_dir():
    return os.path.join(os.path.abspath(ROOT), ".tools", "codex")


def _env_dir(fw):
    return _codex_dir() if fw == CODEX else _venv(fw)


def _pin_file(fw):
    return os.path.join(PINS, CODEX, "package.json") if fw == CODEX else _lock_path(fw)


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def lock_sha256(fw):
    """The sha256 of ``fw``'s pin file: what a complete build's ``MARKER`` holds."""
    return _sha256_file(_pin_file(fw))


class NotRegularFile(OSError):
    """A file that must be a regular file is a FIFO, a link, a directory or a device."""


def _read_regular(path):
    """Read ``path`` only if ``lstat`` shows a regular file; never follow a link or block."""
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise NotRegularFile("not a regular file: %s" % path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise NotRegularFile("not a regular file: %s" % path)
        handle = os.fdopen(fd, encoding="utf-8")
    except BaseException:
        os.close(fd)
        raise
    with handle:
        return handle.read()


def _complete(fw):
    path = os.path.join(_env_dir(fw), MARKER)
    try:
        return _read_regular(path).strip() == lock_sha256(fw)
    except NotRegularFile:
        raise EnvTampered(fw, build_command(fw), ["%s is not a regular file" % MARKER])
    except (OSError, ValueError):
        return False


def _write_marker(fw):
    path = os.path.join(_env_dir(fw), MARKER)
    with open(path + ".tmp", "w", encoding="utf-8") as handle:
        handle.write(lock_sha256(fw) + "\n")
    os.replace(path + ".tmp", path)


def _executable(path):
    return os.path.isfile(path) and os.access(path, os.X_OK)


def python_for(fw):
    """The absolute path of ``fw``'s environment interpreter, or raise ``EnvMissing``."""
    if fw not in PYTHON_ENVS:
        raise ValueError("%r is not a Python environment (one of %s)" % (fw, ", ".join(PYTHON_ENVS)))
    path = os.path.join(_venv(fw), "bin", "python")
    if not (_executable(path) and _complete(fw)):
        raise EnvMissing(fw, build_command(fw))
    return path


def _codex_binary(directory, pin, plat):
    package = "%s-%s" % (CODEX_PACKAGE, plat)
    return os.path.join(directory, "node_modules", package, codex_entry(pin, package))


def codex_bin():
    """The absolute path of the pinned platform binary, after checking the tree, or raise.

    The whole ``.tools/codex`` tree is checked against the pin (``codex_tree_problems``)
    on every call. Raises ``EnvMissing`` when the environment was never completely
    built, or was built for another pin, and ``EnvTampered`` when it no longer matches
    its pin. Run it with ``codex_env()``.

    Verifies the tree at rest. It does not defend against a process that modifies
    ``.tools/codex`` concurrently with the check or between ``codex_bin()`` and exec;
    such a process already has the user's privileges.
    """
    if not _complete(CODEX):
        raise EnvMissing(CODEX, build_command(CODEX))
    pin = codex_pin()
    directory = _codex_dir()
    problems = _codex_installed_problems(directory, pin)
    if problems:
        raise EnvTampered(CODEX, build_command(CODEX), problems)
    return _codex_binary(directory, pin, codex_platform())


_CODEX_MANAGERS = ("CODEX_MANAGED_BY_NPM", "CODEX_MANAGED_BY_BUN", "CODEX_MANAGED_BY_PNPM",
                   "CODEX_MANAGED_BY_VITE_PLUS")


def codex_env(base=None):
    """The environment the npm launcher ``bin/codex.js`` (@openai/codex 0.172.0) gives the binary.

    ``base`` defaults to ``os.environ``; the result is a new dict. It mirrors the launcher:

    - L15: ``codexPackageRoot = realpathSync(path.join(__dirname, ".."))``, the real path
      of the launcher package.
    - L226-229: ``env = {...process.env, CODEX_MANAGED_PACKAGE_ROOT: codexPackageRoot}``.
    - L230-233: delete ``CODEX_MANAGED_BY_NPM``, ``_BUN``, ``_PNPM`` and ``_VITE_PLUS``.
    - L217-225 and L234: set the detected package manager's variable to ``"1"``.
      ``detectPackageManager`` (L172-215) answers ``bun`` when ``npm_config_user_agent``
      matches ``/\\bbun\\//`` (L197-200), when ``npm_execpath`` contains ``bun`` (L202-205), or
      when the launcher's directory contains ``.bun/install/global`` (L207-212). Anything
      else, including its ``null`` (L214), gives ``CODEX_MANAGED_BY_NPM`` (L225).
      Its ``vite-plus`` and ``pnpm`` answers (L177-194) are not mirrored. Each one needs
      a ``packages/@openai/codex.json`` or ``node_modules/.modules.yaml`` whose package
      resolves to this launcher. The whole-tree check allows neither file inside
      ``.tools/codex``, so only a link planted outside the tree could produce one.

    The launcher adds nothing to PATH. It passes argv through unchanged:
    ``execve(binaryPath, [binaryPath, ...process.argv.slice(2)], env)`` (L242).
    """
    env = dict(os.environ if base is None else base)
    package_root = os.path.realpath(os.path.join(_codex_dir(), "node_modules", CODEX_PACKAGE))
    launcher_dir = os.path.join(package_root, "bin")
    bun = (re.search(r"\bbun/", env.get("npm_config_user_agent", "")) is not None
           or "bun" in env.get("npm_execpath", "")
           or ".bun/install/global" in launcher_dir or ".bun\\install\\global" in launcher_dir)
    env["CODEX_MANAGED_PACKAGE_ROOT"] = package_root
    for name in _CODEX_MANAGERS:
        env.pop(name, None)
    env["CODEX_MANAGED_BY_BUN" if bun else "CODEX_MANAGED_BY_NPM"] = "1"
    return env


def normalise(name):
    """PEP 503 name normalisation."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _logical_lines(text):
    lines = []
    current = ""
    for raw in text.splitlines():
        stripped = raw.split(" #", 1)[0].strip() if not raw.lstrip().startswith("#") else ""
        if not stripped:
            continue
        if stripped.endswith("\\"):
            current += stripped[:-1].strip() + " "
            continue
        lines.append((current + stripped).strip())
        current = ""
    if current.strip():
        lines.append(current.strip())
    return lines


def parse_lock(text):
    """``{normalised name: version}`` from a hash lock; refuse unpinned or unhashed lines."""
    pins = {}
    for line in _logical_lines(text):
        match = _PINNED.match(line)
        if not match:
            raise ValueError("not an exact pin: %s" % line)
        if not _HASH.search(line):
            raise ValueError("no sha256 hash: %s" % line)
        pins[normalise(match.group(1))] = match.group(2)
    return pins


def _read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def _lock_path(fw):
    return os.path.join(PINS, fw, "requirements.lock")


def lock_pins(fw):
    return parse_lock(_read(_lock_path(fw)))


def direct_pins(fw):
    """The exact pins in ``envs/<fw>/requirements.in``."""
    pins = {}
    for line in _logical_lines(_read(os.path.join(PINS, fw, "requirements.in"))):
        match = _PINNED.match(line)
        if not match:
            raise ValueError("not an exact pin: %s" % line)
        pins[normalise(match.group(1))] = match.group(2)
    return pins


def codex_pin():
    """The Codex pin: ``version``, ``cutoff`` and per-package ``integrity``, ``published``
    and ``files`` (``{path in the package: sha256}``)."""
    with open(os.path.join(PINS, CODEX, "package.json"), encoding="utf-8") as handle:
        manifest = json.load(handle)
    record = manifest["bulletproof"]
    return {
        "version": manifest["dependencies"][CODEX_PACKAGE],
        "cutoff": record["cutoff"],
        "integrity": dict(record["integrity"]),
        "published": dict(record["published"]),
        "files": {name: dict(files) for name, files in record["files"].items()},
    }


def compare(locked, installed):
    """One line per difference between the lock and the installed distributions."""
    want = {normalise(name): version for name, version in locked.items()}
    have = {normalise(name): version for name, version in installed.items()}
    problems = []
    for name in sorted(set(want) | set(have)):
        if name not in have:
            problems.append("missing: %s==%s" % (name, want[name]))
        elif name not in want:
            problems.append("not in the lock: %s==%s" % (name, have[name]))
        elif want[name] != have[name]:
            problems.append("version: %s is %s, the lock has %s" % (name, have[name], want[name]))
    return problems


def _expected_codex_version(name, version):
    # Platform binaries are aliases: @openai/codex-darwin-arm64 -> @openai/codex@<v>-darwin-arm64.
    if name == CODEX_PACKAGE:
        return version
    return version + name[len(CODEX_PACKAGE):]


def _pinned_dependencies(pin):
    """The ``dependencies`` npm may record for the pin: exact, or with its default caret."""
    return [{CODEX_PACKAGE: spec} for spec in (pin["version"], "^" + pin["version"])]


_DEPENDENCY_KINDS = ("devDependencies", "optionalDependencies", "peerDependencies",
                     "bundleDependencies", "bundledDependencies")


def codex_lock_problems(lock, pin, root_required=False):
    """One line per package in an npm ``package-lock.json`` that is not exactly the pin.

    The root entry ``""`` (required when ``root_required``) must name only the pinned
    dependency and carry no ``scripts``. Any value of the wrong JSON type is a problem.
    """
    if not isinstance(lock, dict) or not isinstance(lock.get("packages", {}), dict):
        return ["the package lock is not a JSON object with a packages object"]
    packages = lock.get("packages", {})
    problems = []
    if "node_modules/" + CODEX_PACKAGE not in packages:
        problems.append("%s is not in the package lock" % CODEX_PACKAGE)
    if root_required and "" not in packages:
        problems.append("the package lock has no root entry")
    for key in sorted(packages):
        entry = packages[key]
        if not isinstance(entry, dict):
            problems.append("lock entry %r is not a JSON object" % key)
            continue
        if key == "":
            if entry.get("dependencies") not in _pinned_dependencies(pin):
                problems.append("root entry dependencies are %r, expected only %s %s"
                                % (entry.get("dependencies"), CODEX_PACKAGE, pin["version"]))
            for field in ("scripts",) + _DEPENDENCY_KINDS:
                if field in entry:
                    problems.append("root entry has %s: %r" % (field, entry[field]))
            continue
        name = key[len("node_modules/"):] if key.startswith("node_modules/") else key
        if name not in pin["integrity"]:
            problems.append("not pinned: %s %s" % (name, entry.get("version")))
            continue
        expected = _expected_codex_version(name, pin["version"])
        if entry.get("version") != expected:
            problems.append("version: %s is %s, the pin is %s" % (name, entry.get("version"), expected))
        if entry.get("integrity") != pin["integrity"][name]:
            problems.append("integrity: %s is %s, the registry recorded %s"
                            % (name, entry.get("integrity"), pin["integrity"][name]))
    return problems


_MACHINES = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x64", "amd64": "x64"}


def codex_platform(system=None, machine=None):
    """The platform package the launcher runs here (``darwin-arm64``, ``linux-x64``...), or None."""
    system = sys.platform if system is None else system
    machine = (platform.machine() if machine is None else machine).lower()
    if system == "darwin":
        os_name = "darwin"
    elif system.startswith("linux"):
        os_name = "linux"
    else:
        return None
    arch = _MACHINES.get(machine)
    return None if arch is None else "%s-%s" % (os_name, arch)


def codex_entry(pin, package):
    """The path, inside a platform package, of the binary the launcher runs."""
    for path in sorted(pin["files"].get(package, {})):
        if re.match(r"^vendor/[^/]+/bin/codex(\.exe)?$", path):
            return path
    return None


CODEX_LINK = "node_modules/.bin/codex"
CODEX_LINK_TARGET = "../@openai/codex/bin/codex.js"
# npm's own files, allowed by exact path. They are not hashed: npm writes registry
# URLs and the install directory's name into them. _codex_installed_problems checks
# the two lockfiles' entries against the recorded integrity, and package.json's content.
CODEX_BOOKKEEPING = frozenset(("package.json", "package-lock.json", "node_modules/.package-lock.json",
                               MARKER))


def _codex_allowlist(pin, plat):
    """``({path: (package, path in package, sha256)}, {directory})``, relative to ``.tools/codex``."""
    files = {}
    for package in (CODEX_PACKAGE, "%s-%s" % (CODEX_PACKAGE, plat)):
        for rel, sha in pin["files"].get(package, {}).items():
            files["node_modules/%s/%s" % (package, rel)] = (package, rel, sha)
    directories = {"node_modules", "node_modules/.bin", "node_modules/@openai"}
    for path in files:
        parent = path.rsplit("/", 1)[0]
        while parent not in directories:
            directories.add(parent)
            parent = parent.rsplit("/", 1)[0]
    return files, directories


def codex_tree_problems(directory, pin, plat):
    """One line per entry under ``directory`` (``.tools/codex``) that the pin does not allow.

    Every entry is visited with ``lstat``; no link is followed. Allowed: the pinned files of
    the launcher and of ``plat``'s binary package, each with its recorded sha256; the
    ``CODEX_BOOKKEEPING`` files; a directory that holds a pinned file; and one symlink,
    ``CODEX_LINK``, whose literal target is ``CODEX_LINK_TARGET``. Anything else, and any
    pinned file that is missing, is a problem naming its path.
    """
    package = "%s-%s" % (CODEX_PACKAGE, plat)
    if not pin["files"].get(package) or not pin["files"].get(CODEX_PACKAGE):
        return ["no recorded file hashes for %s" % package]
    try:
        if not stat.S_ISDIR(os.lstat(directory).st_mode):
            return ["%s is not a directory" % directory]
    except OSError as error:
        return ["%s unreadable: %s" % (directory, type(error).__name__)]
    files, directories = _codex_allowlist(pin, plat)
    problems, seen, link_found = [], set(), False
    pending = [""]
    while pending:
        rel_dir = pending.pop()
        try:
            entries = sorted(os.scandir(os.path.join(directory, rel_dir)), key=lambda entry: entry.name)
        except OSError as error:
            problems.append("unreadable directory: %s (%s)" % (rel_dir, type(error).__name__))
            continue
        for entry in entries:
            rel = entry.name if not rel_dir else rel_dir + "/" + entry.name
            mode = entry.stat(follow_symlinks=False).st_mode
            if rel == CODEX_LINK:
                link_found = True
            if stat.S_ISLNK(mode):
                target = os.readlink(entry.path)
                if rel != CODEX_LINK:
                    problems.append("symlink not allowed: %s -> %s" % (rel, target))
                elif target != CODEX_LINK_TARGET:
                    problems.append("%s points to %s, not %s" % (CODEX_LINK, target, CODEX_LINK_TARGET))
            elif stat.S_ISDIR(mode):
                if rel in directories:
                    pending.append(rel)
                else:
                    problems.append("directory not in the pin: %s" % rel)
            elif stat.S_ISREG(mode):
                if rel in files:
                    seen.add(rel)
                    owner, inner, expected = files[rel]
                    actual = _sha256_file(entry.path)
                    if actual != expected:
                        problems.append("sha256: %s %s is %s, the pin is %s" % (owner, inner, actual, expected))
                elif rel == CODEX_LINK:
                    problems.append("%s is not a symlink to %s" % (CODEX_LINK, CODEX_LINK_TARGET))
                elif rel not in CODEX_BOOKKEEPING:
                    problems.append("file not in the pin: %s" % rel)
            else:
                problems.append("not a regular file, directory or symlink: %s" % rel)
    for rel in sorted(set(files) - seen):
        owner, inner, _ = files[rel]
        problems.append("missing file: %s %s" % (owner, inner))
    if not link_found:
        problems.append("missing: %s" % CODEX_LINK)
    return problems


def _err(message):
    print(message, file=sys.stderr)


def _tool(name):
    path = shutil.which(name)
    if path is None:
        _err("%s not found on PATH; it is needed to build the environments" % name)
    return path


def _run(argv, **kwargs):
    _err("+ " + " ".join(shlex.quote(part) for part in argv))
    return subprocess.run(argv, timeout=BUILD_TIMEOUT_S, **kwargs).returncode


def _failed(fw, directory, reason):
    shutil.rmtree(directory, ignore_errors=True)
    _err("build %s failed (%s); removed %s" % (fw, reason, directory))
    return 1


def _interrupted(fw, directory):
    # Called from `except BaseException`: a timeout, Ctrl-C or OSError leaves nothing behind.
    shutil.rmtree(directory, ignore_errors=True)
    _err("build %s interrupted; removed %s" % (fw, directory))


def build_python(fw):
    uv = _tool("uv")
    if uv is None:
        return 2
    venv = _venv(fw)
    python = os.path.join(venv, "bin", "python")
    steps = (
        [uv, "venv", "--clear", "--no-managed-python", "--python", PYTHON_VERSION, venv],
        [uv, "pip", "sync", "--python", python, "--require-hashes", "--no-build", _lock_path(fw)],
    )
    try:
        shutil.rmtree(venv, ignore_errors=True)
        os.makedirs(os.path.dirname(venv), exist_ok=True)
        for argv in steps:
            if _run(argv, cwd=ROOT) != 0:
                return _failed(fw, venv, "uv %s exited non-zero" % argv[1])
        if _check_python(fw, python) != 0:
            return _failed(fw, venv, "the installed packages do not match the lock")
        _write_marker(fw)
    except BaseException:
        _interrupted(fw, venv)
        raise
    print("%s: built %s" % (fw, venv))
    return 0


def _codex_installed_problems(directory, pin):
    # Every JSON file here is read with _read_regular: a FIFO, link or device is a problem, not a hang.
    problems = []
    try:
        lock = json.loads(_read_regular(os.path.join(directory, "package-lock.json")))
    except (OSError, ValueError) as error:
        return ["package-lock.json unreadable: %s" % type(error).__name__]
    problems.extend(codex_lock_problems(lock, pin, root_required=True))
    hidden = os.path.join(directory, "node_modules", ".package-lock.json")
    if os.path.lexists(hidden):
        try:
            problems.extend("node_modules/.package-lock.json: " + problem
                            for problem in codex_lock_problems(json.loads(_read_regular(hidden)), pin))
        except (OSError, ValueError) as error:
            problems.append("node_modules/.package-lock.json unreadable: %s" % type(error).__name__)
    try:
        manifest = json.loads(_read_regular(os.path.join(directory, "package.json")))
    except (OSError, ValueError) as error:
        manifest = "unreadable: %s" % type(error).__name__
    if manifest not in [{"dependencies": dependencies} for dependencies in _pinned_dependencies(pin)]:
        problems.append("package.json is %r, expected only the dependency %s %s"
                        % (manifest, CODEX_PACKAGE, pin["version"]))
    modules = os.path.join(directory, "node_modules")
    try:
        launcher = json.loads(_read_regular(os.path.join(modules, CODEX_PACKAGE, "package.json")))
        version = launcher.get("version") if isinstance(launcher, dict) else launcher
        if version != pin["version"]:
            problems.append("installed %s is %r, the pin is %s" % (CODEX_PACKAGE, version, pin["version"]))
    except (OSError, ValueError) as error:
        problems.append("%s not installed: %s" % (CODEX_PACKAGE, type(error).__name__))
    plat = codex_platform()
    if plat is None:
        problems.append("unsupported platform %s %s (R1 supports macOS and Linux)"
                        % (sys.platform, platform.machine()))
    else:
        problems.extend(codex_tree_problems(directory, pin, plat))
    return problems


def build_codex():
    npm = _tool("npm")
    if npm is None:
        return 2
    pin = codex_pin()
    directory = _codex_dir()
    argv = [npm, "install", "--prefix", directory, "--ignore-scripts", "--no-audit", "--no-fund",
            "%s@%s" % (CODEX_PACKAGE, pin["version"])]
    try:
        shutil.rmtree(directory, ignore_errors=True)
        os.makedirs(directory)
        if _run(argv, cwd=ROOT) != 0:
            return _failed(CODEX, directory, "npm install exited non-zero")
        if _check_codex() != 0:
            return _failed(CODEX, directory, "the installed files do not match the pin")
        _write_marker(CODEX)
    except BaseException:
        _interrupted(CODEX, directory)
        raise
    print("codex: built %s" % directory)
    return 0


def check_python(fw):
    try:
        python = python_for(fw)
    except EnvMissing as missing:
        _err(str(missing))
        return 1
    return _check_python(fw, python)


def _check_python(fw, python):
    try:
        listing = subprocess.run([python, "-I", "-c", _LIST_INSTALLED], stdout=subprocess.PIPE,
                                 universal_newlines=True, timeout=CHECK_TIMEOUT_S, check=True)
        report = json.loads(listing.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        _err("%s: could not list the installed packages: %s" % (fw, type(error).__name__))
        return 1
    installed = report["packages"]
    have = {normalise(name): version for name, version in installed.items()}
    print("%s: python %s (%s)" % (fw, report["python"], python))
    for name, version in sorted(direct_pins(fw).items()):
        print("  %s %s (pin %s)" % (name, have.get(name, "not installed"), version))
    problems = compare(lock_pins(fw), installed)
    if not report["python"].startswith(PYTHON_VERSION + "."):
        problems.insert(0, "python is %s, the lock is for %s" % (report["python"], PYTHON_VERSION))
    if problems:
        for problem in problems:
            print("  MISMATCH " + problem)
        return 1
    print("  %d packages match envs/%s/requirements.lock (names and versions; file hashes were "
          "enforced at install by --require-hashes)" % (len(installed), fw))
    return 0


def check_codex():
    try:
        if not _complete(CODEX):
            raise EnvMissing(CODEX, build_command(CODEX))
    except EnvMissing as missing:
        _err(str(missing))
        return 1
    return _check_codex()


def _check_codex():
    pin = codex_pin()
    directory = _codex_dir()
    problems = _codex_installed_problems(directory, pin)
    if problems:
        # Never run anything from a tree that does not match the pin.
        print("codex: not run, its files do not match the pin (%s)" % directory)
        for problem in problems:
            print("  MISMATCH " + problem)
        return 1
    plat = codex_platform()
    binary = _codex_binary(directory, pin, plat)
    # The hashed binary itself, as the launcher would exec it; no node, no module resolution.
    # A throwaway CODEX_HOME, so the check never reads or writes the operator's Codex config.
    with tempfile.TemporaryDirectory() as home:
        env = codex_env()
        env["CODEX_HOME"] = home
        try:
            result = subprocess.run([binary, "--version"], stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, universal_newlines=True,
                                    timeout=CHECK_TIMEOUT_S, env=env)
            reported = result.stdout.strip()
        except (OSError, subprocess.SubprocessError) as error:
            result, reported = None, "did not run: %s" % type(error).__name__
    print("codex: %s (%s)" % (reported, binary))
    if result is None or result.returncode != 0 or pin["version"] not in reported.split():
        print("  MISMATCH codex --version reported %r, the pin is %s" % (reported, pin["version"]))
        return 1
    package = "%s-%s" % (CODEX_PACKAGE, plat)
    launcher, binaries = pin["files"][CODEX_PACKAGE], pin["files"][package]
    managed = [name for name in _CODEX_MANAGERS if name in env]
    print("  ran the hashed binary %s directly with codex_env() (CODEX_MANAGED_PACKAGE_ROOT, %s=1); "
          "node did not run" % (codex_entry(pin, package), ", ".join(managed)))
    print("  package-lock.json and node_modules/.package-lock.json: every entry matches the registry "
          "integrity in envs/codex/package.json")
    print("  whole tree .tools/codex walked with lstat, no link followed: all %d pinned files match their "
          "sha256 (%s %d, %s %d); every other entry is one of %s or the symlink %s -> %s"
          % (len(launcher) + len(binaries), CODEX_PACKAGE, len(launcher), package, len(binaries),
             ", ".join(sorted(CODEX_BOOKKEEPING)), CODEX_LINK, CODEX_LINK_TARGET))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Build and check the pinned framework environments.")
    parser.add_argument("command", choices=("build", "check"))
    parser.add_argument("fw", choices=FRAMEWORKS)
    args = parser.parse_args(argv)
    if args.command == "build":
        return build_codex() if args.fw == CODEX else build_python(args.fw)
    return check_codex() if args.fw == CODEX else check_python(args.fw)


if __name__ == "__main__":
    sys.exit(main())
