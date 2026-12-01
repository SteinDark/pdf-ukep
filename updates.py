"""Authenticated, user-level updater for the portable Windows build."""
import base64
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import stat
import sys
import tempfile
import time
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from urllib.error import URLError

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

VERSION = "0.18"
REPO = "SteinDark/pdf-ukep"
LATEST = f"https://api.github.com/repos/{REPO}/releases/latest"
RELEASES = f"https://github.com/{REPO}/releases/download"
MANIFEST = "update-v1.json"
SETUP_MANIFEST = "setup-v1.json"
MAX_EXE = 64 * 1024 * 1024
MAX_RECORD = 4096
DOMAIN = b"pdf-ukep/windows-x64/update-v1\x00"
SETUP_DOMAIN = b"pdf-ukep/windows-x64/setup-v1\x00"
HOSTS = {"api.github.com", "github.com", "release-assets.githubusercontent.com",
         "objects.githubusercontent.com"}
FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def version_key(value):
    if not isinstance(value, str) or not re.fullmatch(r"(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})", value):
        raise ValueError("Invalid release version")
    return tuple(map(int, value.split(".")))


def asset_name(version):
    version_key(version)
    return f"PDF-UKep-{version}.exe"


def setup_name(version):
    version_key(version)
    return f"PDF-UKep-Setup-{version}.exe"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def make_envelope(key, version, exe, *, setup=False):
    version_key(version)
    if not 0 < len(exe) <= MAX_EXE:
        raise ValueError("Invalid executable size")
    payload = canonical({"version": version, "size": len(exe), "sha256": hashlib.sha256(exe).hexdigest()})
    return canonical({"payload": base64.b64encode(payload).decode("ascii"),
                      "signature": base64.b64encode(key.sign((SETUP_DOMAIN if setup else DOMAIN) + payload)).decode("ascii")})


@dataclass(frozen=True)
class Manifest:
    version: str
    size: int
    sha256: str

    def matches(self, content):
        return len(content) == self.size and hashlib.sha256(content).hexdigest() == self.sha256


def verify(blob, public, *, setup=False):
    try:
        if len(blob) > MAX_RECORD:
            raise ValueError()
        signed = json.loads(blob)
        if set(signed) != {"payload", "signature"} or canonical(signed) != blob:
            raise ValueError()
        payload = base64.b64decode(signed["payload"], validate=True)
        sig = base64.b64decode(signed["signature"], validate=True)
        Ed25519PublicKey.from_public_bytes(public).verify(sig, (SETUP_DOMAIN if setup else DOMAIN) + payload)
        fields = json.loads(payload)
        if (set(fields) != {"version", "size", "sha256"} or canonical(fields) != payload
                or type(fields["size"]) is not int or not 0 < fields["size"] <= MAX_EXE
                or not re.fullmatch(r"[0-9a-f]{64}", fields["sha256"])):
            raise ValueError()
        version_key(fields["version"])
        return Manifest(**fields)
    except (InvalidSignature, ValueError, TypeError, KeyError, UnicodeError, RecursionError):
        raise ValueError("Подлинность сведений об обновлении не подтверждена.") from None


def allowed(url):
    u = urlsplit(url)
    return (u.scheme == "https" and u.hostname in HOSTS and u.port in (None, 443)
            and u.username is None and u.password is None)


class GitHubRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not allowed(newurl):
            raise URLError("Unexpected update redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url, limit):
    if not allowed(url):
        raise URLError("Unexpected update origin")
    deadline = time.monotonic() + (90 if limit > 262144 else 8)
    req = Request(url, headers={"User-Agent": f"PDF-UKep/{VERSION}", "Accept": "*/*"})
    result = bytearray()
    with build_opener(GitHubRedirect()).open(req, timeout=4) as response:
        while True:
            chunk = response.read1(min(65536, limit - len(result) + 1))
            if time.monotonic() > deadline or len(result) + len(chunk) > limit:
                raise OSError("Ограничение размера или времени загрузки превышено.")
            if not chunk:
                return bytes(result)
            result.extend(chunk)


def read_limited(path, limit):
    with path.open("rb") as stream:
        return stream.read(limit + 1)


def remember(path, blob):
    temp = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            temp = Path(stream.name)
            stream.write(blob)
        os.replace(temp, path)
    except OSError:
        pass
    finally:
        if temp:
            try:
                temp.unlink(missing_ok=True)
            except OSError:
                pass


def check(current, cache, public, download=fetch):
    best = None
    try:
        best = verify(read_limited(cache, MAX_RECORD), public)
    except (OSError, ValueError):
        pass
    try:
        release = json.loads(download(LATEST, 262144))
        if release.get("draft") is False and release.get("prerelease") is False:
            tag = release["tag_name"]
            if not isinstance(tag, str) or not tag.startswith("v"):
                raise ValueError()
            version = tag[1:]
            if version_key(version) > max(version_key(current), version_key(best.version) if best else (0, 0)):
                blob = download(f"{RELEASES}/{tag}/{MANIFEST}", MAX_RECORD)
                found = verify(blob, public)
                if found.version == version:
                    best = found
                    remember(cache, blob)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        pass
    return best if best and version_key(best.version) > version_key(current) else None


UNINSTALL_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\SteinDark.PDF-UKep_is1"


def registered_installs(subkey=UNINSTALL_SUBKEY):
    if os.name != "nt":
        return ()
    import winreg
    found = []
    for hive, mode in ((winreg.HKEY_CURRENT_USER, "/CURRENTUSER"),
                       (winreg.HKEY_LOCAL_MACHINE, "/ALLUSERS")):
        try:
            with winreg.OpenKey(hive, subkey, 0,
                               winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                location, kind = winreg.QueryValueEx(key, "InstallLocation")
            if kind == winreg.REG_EXPAND_SZ:
                location = os.path.expandvars(location)
            if kind in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) and location and Path(location).is_absolute():
                found.append((Path(location), mode))
        except OSError:
            pass
    return tuple(found)


def install_mode(exe, localappdata=None):
    for directory, mode in registered_installs():
        if exe.resolve() == (directory / "PDF-UKep.exe").resolve():
            return mode
    # Bridge for 0.14 packages even if registry location cannot be read.
    base = localappdata or os.environ.get("LOCALAPPDATA")
    if base and exe.resolve() == (Path(base) / "Programs" / "PDF-UKep" / "PDF-UKep.exe").resolve():
        return "/CURRENTUSER"
    return None


def is_installed(exe, localappdata=None):
    return install_mode(exe, localappdata) is not None


def stage_installer(version, folder, public, download=fetch):
    filename = setup_name(version)
    release = f"{RELEASES}/v{version}"
    record = verify(download(f"{release}/{SETUP_MANIFEST}", MAX_RECORD), public, setup=True)
    if record.version != version:
        raise ValueError("Установщик не соответствует выбранной версии.")
    data = download(f"{release}/{filename}", record.size)
    if not record.matches(data):
        raise ValueError("Подлинность установщика не подтверждена.")
    target = folder / filename
    with target.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    return target


def start_installer(version, public, current, mode):
    # Use a fresh private temp directory. Keep it until Setup completes;
    # Inno needs its executable while the wizard is open.
    folder = Path(tempfile.mkdtemp(prefix="pdf-ukep-setup-"))
    try:
        target = stage_installer(version, folder, public)
        if getattr(sys, "frozen", False):
            import ctypes
            ctypes.windll.kernel32.SetDllDirectoryW(None)
        env = {k: v for k, v in os.environ.items() if not k.startswith("_PYI_")}
        return subprocess.Popen([str(target), mode, "/NORESTART", f"/DIR={current.parent}"],
                                cwd=folder, env=env)
    except Exception:
        (folder / setup_name(version)).unlink(missing_ok=True)
        folder.rmdir()
        raise


def stage(record, previous, download=fetch):
    target = previous.parent / asset_name(record.version)
    if target.exists() or target.is_symlink():
        if target.is_symlink() or not record.matches(read_limited(target, record.size)):
            raise FileExistsError("Рядом уже есть файл с таким именем, но он не совпадает с релизом.")
        return target
    data = download(f"{RELEASES}/v{record.version}/{target.name}", record.size)
    if not record.matches(data):
        raise ValueError("Загруженный файл не совпадает с подписанным релизом.")
    with tempfile.TemporaryDirectory(prefix=".pdf-ukep-", dir=previous.parent) as folder:
        temp = Path(folder) / target.name
        with temp.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if os.name == "nt":
            os.rename(temp, target)  # Windows rename fails rather than replacing an existing file.
        else:
            os.link(temp, target)
    return target


def _regular(path):
    return stat.S_ISREG(path.lstat().st_mode)


def cleanup_arguments(previous, public, download=fetch):
    """Offer cleanup only for a byte-identical, signed release that is running."""
    if previous.name not in ("PDF-UKep.exe", asset_name(VERSION)):
        return []
    try:
        blob = download(f"{RELEASES}/v{VERSION}/{MANIFEST}", MAX_RECORD)
        manifest = verify(blob, public)
        if (manifest.version == VERSION and _regular(previous)
                and manifest.matches(read_limited(previous, manifest.size))):
            return ["--finish-update", previous.name, base64.urlsafe_b64encode(blob).decode("ascii")]
    except (OSError, ValueError):
        pass
    return []


def remove_predecessor(current_exe, current_version, basename, encoded, public):
    """Remove only the exact previous release next to a named new executable."""
    try:
        if len(encoded) > 5500 or current_exe.name != asset_name(current_version):
            return False
        manifest = verify(base64.b64decode(encoded, altchars=b"-_", validate=True), public)
        if (version_key(manifest.version) >= version_key(current_version)
                or basename not in ("PDF-UKep.exe", asset_name(manifest.version))):
            return False
        old = current_exe.parent / basename
        if not _regular(old) or not manifest.matches(read_limited(old, manifest.size)):
            return False
        old.unlink()
        return True
    except (FileNotFoundError, ValueError):
        return False


def cleanup_after_restart(current_exe, basename, encoded, public):
    # The old one-file bootloader can briefly keep the executable open.
    for _ in range(30):
        try:
            return remove_predecessor(current_exe, VERSION, basename, encoded, public)
        except PermissionError:
            time.sleep(1)
        except OSError:
            return False
    return False


def refresh_desktop_shortcut(exe, desktop=None):
    """Create or retarget this installation's links on the current user's desktop."""
    if not re.fullmatch(r"PDF-UKep(?:-[0-9]+\.[0-9]+)?\.exe", exe.name, re.IGNORECASE):
        raise ValueError("Unexpected shortcut target")
    exe = exe.resolve(strict=True)
    if not exe.is_file():
        raise ValueError("Shortcut target is not a file")
    script = Path(__file__).with_name("shortcut.ps1").read_text(encoding="utf-8-sig")
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    ps = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    if getattr(sys, "frozen", False):
        import ctypes
        ctypes.windll.kernel32.SetDllDirectoryW(None)
    payload = json.dumps({"exe": str(exe), "desktop": str(desktop) if desktop else None}).encode()
    result = subprocess.run([str(ps), "-NoProfile", "-NonInteractive", "-STA",
                             "-EncodedCommand", encoded], input=payload, capture_output=True,
                            creationflags=FLAGS, timeout=15)
    if result.returncode:
        raise RuntimeError("Desktop shortcut could not be written")
    import ctypes
    fn = ctypes.windll.shell32.SHChangeNotify
    fn.argtypes = [ctypes.c_long, ctypes.c_uint, ctypes.c_wchar_p, ctypes.c_void_p]
    fn.restype = None
    # Update the Explorer view, including a redirected Desktop.
    desktop_path = result.stdout.decode("utf-8-sig").strip()
    if desktop_path:
        fn(0x00001000, 0x1005, desktop_path, None)  # SHCNE_UPDATEDIR, PATHW | FLUSHNOWAIT


def preflight(record, target):
    if target.is_symlink() or not record.matches(read_limited(target, record.size)):
        raise ValueError("Файл обновления изменился после загрузки.")
    # A fresh process must load its bundled modules and build its Tk window before handoff.
    env = {**os.environ, "PYINSTALLER_RESET_ENVIRONMENT": "1"}
    with tempfile.TemporaryDirectory(prefix="pdf-ukep-check-") as folder:
        receipt = Path(folder) / "ready.txt"
        trial = subprocess.run([str(target), "--update-self-check", str(receipt)],
                               cwd=target.parent, env=env, creationflags=FLAGS, timeout=30)
        if (trial.returncode or not receipt.is_file()
                or receipt.read_text(encoding="utf-8") != record.version):
            raise RuntimeError("Новая версия не прошла проверку запуска. Прежний файл сохранён.")
    if target.is_symlink() or not record.matches(read_limited(target, record.size)):
        raise ValueError("Файл обновления изменился после проверки.")
    return env


def launch_verified(record, target, args, env=None):
    if target.is_symlink() or not _regular(target) or not record.matches(read_limited(target, record.size)):
        raise ValueError("Файл обновления изменился после проверки.")
    env=env or {**os.environ, "PYINSTALLER_RESET_ENVIRONMENT": "1"}
    return subprocess.Popen([str(target), *args], cwd=target.parent, env=env, creationflags=FLAGS)


def start_verified(record, target, cleanup=()):
    env=preflight(record,target)
    return launch_verified(record,target,cleanup or ("--after-update",),env)


def is_elevated():
    import ctypes
    return os.name=="nt" and bool(ctypes.windll.shell32.IsUserAnAdmin())


def app_cache():
    return Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "PDF-UKep"


def managed_dir():
    return app_cache() / "app-update"


def active_managed(root, floor, public):
    try:
        active=root/"active.json"
        if not _regular(active):
            return None
        record=verify(read_limited(active,MAX_RECORD),public)
        if version_key(record.version)<=version_key(floor):
            return None
        target=root/asset_name(record.version)
        if _regular(target) and record.matches(read_limited(target,record.size)):
            return record,target
    except (OSError,ValueError):
        pass
    return None


def atomic_manifest(path, blob):
    with tempfile.TemporaryDirectory(prefix=".manifest-",dir=path.parent) as folder:
        staged=Path(folder)/"manifest"
        with staged.open("xb") as stream:
            stream.write(blob)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(staged,path)


def start_managed(record, blob, root, public):
    if is_elevated():
        raise PermissionError("Для обновления запустите программу без прав администратора.")
    if verify(blob,public)!=record or version_key(record.version)<=version_key(VERSION):
        raise ValueError("Доступное обновление не подтверждено.")
    root.mkdir(parents=True,exist_ok=True)
    target=stage(record,root/"PDF-UKep.exe")
    env=preflight(record,target)
    active=root/"active.json"
    previous=read_limited(active,MAX_RECORD) if active.is_file() else None
    atomic_manifest(active,blob)
    try:
        return launch_verified(record,target,("--managed-instance",),env)
    except Exception:
        if previous is None:
            active.unlink(missing_ok=True)
        else:
            atomic_manifest(active,previous)
        raise


def run_cached_if_available(launcher, public):
    if is_elevated() or not is_installed(launcher):
        return False
    chosen=active_managed(managed_dir(),VERSION,public)
    if chosen is None:
        return False
    try:
        launch_verified(*chosen,("--managed-instance",))
        return True
    except (OSError,ValueError):
        return False
