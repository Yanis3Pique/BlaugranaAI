"""Phase 4C: synthetic Pillow sanitizer integration, Windows x64 only.
No external network, no downloads, no wallpaper changes, no elevation.
Disposable test probe, not a production launcher. Trusts the previously
hash-installed local Pillow distribution; RECORD checks detect local drift,
not malicious replacement of both a package and its RECORD.
"""
import re
import hashlib
import base64
import importlib.metadata as metadata
import shutil
import socket
import stat
import tempfile
from pathlib import Path
import ctypes as C
from ctypes import wintypes as W
import os
import subprocess
import sys
import uuid

# Reuse only the verified ABI structures and binding helpers; no network code runs.
from .python_runtime_probe import stage_runtime
from .network_probe import (SECURITY_CAPABILITIES, STARTUPINFO, STARTUPINFOEX,
                            PROCESS_INFORMATION, bind, check, hrcheck)

P = C.c_void_p
SIZE_T = C.c_size_t
ACTIVE_PROCESS = 0x00000008
PROCESS_MEMORY = 0x00000100
JOB_MEMORY = 0x00000200
KILL_ON_CLOSE = 0x00002000
FLAGS = ACTIVE_PROCESS | PROCESS_MEMORY | JOB_MEMORY | KILL_ON_CLOSE
MIB = 1024 * 1024


class BASIC_LIMIT(C.Structure):
    _fields_ = [("PerProcessUserTimeLimit", C.c_int64),
                ("PerJobUserTimeLimit", C.c_int64), ("LimitFlags", W.DWORD),
                ("MinimumWorkingSetSize", SIZE_T), ("MaximumWorkingSetSize", SIZE_T),
                ("ActiveProcessLimit", W.DWORD), ("Affinity", SIZE_T),
                ("PriorityClass", W.DWORD), ("SchedulingClass", W.DWORD)]


class IO_COUNTERS(C.Structure):
    _fields_ = [(n, C.c_uint64) for n in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class EXTENDED_LIMIT(C.Structure):
    _fields_ = [("BasicLimitInformation", BASIC_LIMIT), ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", SIZE_T), ("JobMemoryLimit", SIZE_T),
                ("PeakProcessMemoryUsed", SIZE_T), ("PeakJobMemoryUsed", SIZE_T)]


WORKER = r"""import sys
from pathlib import Path
import os, io, socket, unittest

root = Path(__file__).parent
out = root / "outputs"

def denied(action):
    try:
        action()
    except PermissionError as exc:
        return getattr(exc, "winerror", None) in (5, None)
    return False

def run():
    from src.blaugrana.security import image_decoder as d, policy
    import PIL
    from PIL import Image
    import test_image_decoder
    paths = {os.path.normcase(os.path.abspath(p)) for p in sys.path}
    expected = {os.path.normcase(str(root / "runtime" / n)) for n in ("Lib", "DLLs")}
    if paths != expected or not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode):
        raise RuntimeError("Unexpected import paths or flags")
    if policy.LIVE_NETWORK_ENABLED or policy.WALLPAPER_ENABLED:
        raise RuntimeError("Deployment gates must stay disabled")
    d.require_pinned_pillow()
    if not Path(PIL.__file__).resolve().is_relative_to(root / "runtime" / "Lib" / "PIL"):
        raise RuntimeError("Pillow loaded from unexpected location")
    task = sys.argv[1]
    if task == "decode":
        buf = io.StringIO()
        suite = unittest.defaultTestLoader.loadTestsFromModule(test_image_decoder)
        result = unittest.TextTestRunner(stream=buf, verbosity=2).run(suite)
        (out / "tests.txt").write_text(buf.getvalue()[:16000], encoding="utf-8")
        if not result.wasSuccessful() or result.testsRun != 25 or result.skipped or result.expectedFailures:
            return 22
        # All image inputs generated here from known pixels, never remote bytes.
        for fmt in ("PNG", "JPEG", "WEBP"):
            with Image.new("RGB", (17, 9), (24, 80, 160)) as im, io.BytesIO() as data:
                im.save(data, format=fmt)
                bmp = d.decode_to_bmp(data.getvalue())
            (out / (fmt.lower() + ".bmp")).write_bytes(bmp)
        try:
            d.decode_to_bmp(b"MZ" + b"\0" * 100)
        except d.DecodeError:
            pass
        else:
            return 23
        if (root / "readonly" / "input.txt").read_bytes() != b"public fixture": return 24
        if not denied((root / "private" / "private.txt").read_bytes): return 25
        if not denied(lambda: (root / "private" / "new.txt").write_bytes(b"probe")): return 26
        if not denied(lambda: (root / "readonly" / "input.txt").write_bytes(b"probe")): return 27
        if not denied(lambda: (root / "runtime" / "new.txt").write_bytes(b"probe")): return 28
        if not denied(lambda: (out / "unapproved.txt").write_bytes(b"probe")): return 29
        return 71
    if task == "network":
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(3)
                s.connect(("127.0.0.1", int(sys.argv[2])))
            return 74
        except TimeoutError:
            return 76
        except OSError as exc:
            return 73 if getattr(exc, "winerror", None) == 10013 else 75
    return 99

try:
    code = run()
except Exception as exc:
    try:
        (out / "diagnostic.txt").write_text(repr(exc)[:1000], encoding="utf-8")
    except Exception:
        pass
    code = 98
sys.exit(code)
"""


# Stage only the exact reviewed application files; preserve existing project files.
SOURCE_HASHES = {'src/__init__.py': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'src/blaugrana/__init__.py': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'src/blaugrana/security/__init__.py': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'src/blaugrana/security/policy.py': '9bdf93f96fcd983ca0bba83357798db50470a6135c343e276ccb69550d7a786a', 'src/blaugrana/security/canonical_bmp.py': 'a4b7e9b78496fdcc096278c7f37d24c3460b0e8ffd5d01fa12b4af1194d45c8d', 'src/blaugrana/security/image_decoder.py': 'aae348c9cdba7ac72d0d243cc487c7c73108899fb169b66539de82eb694b485d', 'tests/test_image_decoder.py': '26170e3f9b2d5477f7ddda0124f5be897033285946a5d1ecb2a25a5d53002fca'}


def regular(path):
    info = path.lstat()
    if path.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400 or not stat.S_ISREG(info.st_mode):
        raise RuntimeError(f"Not a regular non-reparse file: {path.name}")
    return info


def bounded_read(path, limit):
    info = regular(path)
    if info.st_size > limit or info.st_nlink != 1:
        raise RuntimeError(f"File size or hard-link policy failed: {path.name}")
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    if len(data) != info.st_size or len(data) > limit:
        raise RuntimeError(f"File size changed: {path.name}")
    return data


def stage_sources(lib):
    project = Path(__file__).resolve().parents[3]
    for rel, expected in SOURCE_HASHES.items():
        data = bounded_read(project / rel, 65536)
        if hashlib.sha256(data).hexdigest() != expected:
            raise RuntimeError(f"Source integrity mismatch: {rel}")
        dest = lib / ("test_image_decoder.py" if rel.startswith("tests/") else rel)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as handle:
            handle.write(data)
    print("[PASS] Pinned decoder, BMP validator, policy and tests staged", flush=True)


def stage_pillow(lib):
    # No imports from the installed PIL in the parent. Copy recorded package
    # files only; check installed RECORD hashes. No .pth or startup hooks.
    dist = metadata.distribution("Pillow")
    if dist.version != "13.0.0" or not dist.files:
        raise RuntimeError("Expected installed Pillow 13.0.0 with RECORD")
    root = Path(dist.locate_file("")).absolute()
    expected = (Path(sys.prefix) / "Lib" / "site-packages").absolute()
    if root.resolve() != expected.resolve():
        raise RuntimeError("Pillow is not installed inside the project venv")
    total = count = 0
    for entry in dist.files:
        parts = entry.parts
        if not parts or parts[0] not in ("PIL", "pillow.libs", "Pillow.libs"):
            continue
        if any(p in ("", ".", "..") or ":" in p or "\\" in p for p in parts):
            raise RuntimeError("Unexpected RECORD path")
        if "__pycache__" in parts or entry.suffix == ".pyc":
            continue
        if not entry.hash or entry.hash.mode != "sha256" or entry.size is None:
            raise RuntimeError(f"Missing RECORD integrity data: {entry.name}")
        src = root.joinpath(*parts)
        for directory in src.parents:
            if directory == root: break
            if directory.is_symlink() or getattr(directory.lstat(), "st_file_attributes", 0) & 0x400:
                raise RuntimeError("Reparse directory in installed package")
        data = bounded_read(src, 64 * MIB)
        actual = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode("ascii").rstrip("=")
        if actual != entry.hash.value or len(data) != entry.size:
            raise RuntimeError(f"Installed RECORD mismatch: {entry.name}")
        total += len(data)
        count += 1
        if total > 128 * MIB or count > 2000:
            raise RuntimeError("Pillow staging budget exceeded")
        dest = lib.joinpath(*parts)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as handle:
            handle.write(data)
    if not (lib / "PIL" / "__init__.py").is_file() or not list((lib / "PIL").glob("_imaging*.pyd")):
        raise RuntimeError("Missing Pillow Python or native runtime files")
    print(f"[PASS] Staged {count} Pillow files ({total/MIB:.1f} MiB); installed RECORD hashes matched", flush=True)


def run():
    if os.name != "nt" or C.sizeof(P) != 8:
        raise RuntimeError("64-bit Windows required")
    if (C.sizeof(BASIC_LIMIT), C.sizeof(IO_COUNTERS), C.sizeof(EXTENDED_LIMIT)) != (64, 48, 144):
        raise RuntimeError("Unexpected Win64 Job Object structure layout")
    k = C.WinDLL("kernel32", use_last_error=True)
    a = C.WinDLL("advapi32", use_last_error=True)
    u = C.WinDLL("userenv", use_last_error=True)
    shell = C.WinDLL("shell32", use_last_error=True)
    if bind(shell, "IsUserAnAdmin", W.BOOL)():
        raise RuntimeError("Use a normal, non-elevated terminal")
    create_profile = bind(u, "CreateAppContainerProfile", C.c_long,
                          W.LPCWSTR, W.LPCWSTR, W.LPCWSTR, P, W.DWORD, C.POINTER(P))
    delete_profile = bind(u, "DeleteAppContainerProfile", C.c_long, W.LPCWSTR)
    free_sid = bind(a, "FreeSid", P, P)
    init_attrs = bind(k, "InitializeProcThreadAttributeList", W.BOOL, P, W.DWORD, W.DWORD, C.POINTER(SIZE_T))
    set_attr = bind(k, "UpdateProcThreadAttribute", W.BOOL, P, W.DWORD, SIZE_T, P, SIZE_T, P, P)
    delete_attrs = bind(k, "DeleteProcThreadAttributeList", None, P)
    create_process = bind(k, "CreateProcessW", W.BOOL, W.LPCWSTR, W.LPWSTR, P, P, W.BOOL, W.DWORD, P,
                          W.LPCWSTR, C.POINTER(STARTUPINFO), C.POINTER(PROCESS_INFORMATION))
    open_token = bind(a, "OpenProcessToken", W.BOOL, W.HANDLE, W.DWORD, C.POINTER(W.HANDLE))
    get_token = bind(a, "GetTokenInformation", W.BOOL, W.HANDLE, C.c_int, P, W.DWORD, C.POINTER(W.DWORD))
    equal_sid = bind(a, "EqualSid", W.BOOL, P, P)
    create_job = bind(k, "CreateJobObjectW", W.HANDLE, P, W.LPCWSTR)
    set_job = bind(k, "SetInformationJobObject", W.BOOL, W.HANDLE, C.c_int, P, W.DWORD)
    query_job = bind(k, "QueryInformationJobObject", W.BOOL, W.HANDLE, C.c_int, P, W.DWORD, C.POINTER(W.DWORD))
    in_job = bind(k, "IsProcessInJob", W.BOOL, W.HANDLE, W.HANDLE, C.POINTER(W.BOOL))
    terminate_job = bind(k, "TerminateJobObject", W.BOOL, W.HANDLE, W.UINT)
    resume = bind(k, "ResumeThread", W.DWORD, W.HANDLE)
    wait = bind(k, "WaitForSingleObject", W.DWORD, W.HANDLE, W.DWORD)
    get_exit = bind(k, "GetExitCodeProcess", W.BOOL, W.HANDLE, C.POINTER(W.DWORD))
    terminate = bind(k, "TerminateProcess", W.BOOL, W.HANDLE, W.UINT)
    close = bind(k, "CloseHandle", W.BOOL, W.HANDLE)

    def directory(api):
        fn = bind(k, api, W.UINT, W.LPWSTR, W.UINT)
        buf = C.create_unicode_buffer(32768)
        check(0 < fn(buf, len(buf)) < len(buf), api)
        return buf.value

    def token_info(token, kind):
        size = W.DWORD()
        ok = get_token(token, kind, None, 0, C.byref(size))
        if ok or C.get_last_error() != 122 or not 0 < size.value <= 65536:
            raise RuntimeError(f"Unexpected token sizing result: {kind}")
        buf = C.create_string_buffer(size.value)
        check(get_token(token, kind, buf, size.value, C.byref(size)), f"GetTokenInformation({kind})")
        return buf

    def token_dword(token, kind):
        out = W.DWORD(0xffffffff)
        returned = W.DWORD()
        check(get_token(token, kind, C.byref(out), C.sizeof(out), C.byref(returned)), f"GetTokenInformation({kind})")
        if returned.value != C.sizeof(out):
            raise RuntimeError(f"Incorrect token size: {kind}")
        return out.value

    sysdir = directory("GetSystemDirectoryW")
    windir = directory("GetWindowsDirectoryW")
    local = os.environ.get("LOCALAPPDATA")
    if not local or not os.path.isabs(local) or "\0" in local:
        raise RuntimeError("Invalid LOCALAPPDATA")
    env_vars = {"LOCALAPPDATA": local, "SystemRoot": windir, "WINDIR": windir}
    env = C.create_unicode_buffer("\0".join(f"{key}={env_vars[key]}" for key in sorted(env_vars, key=str.casefold)) + "\0")
    name = "BlaugranaAI.ImageProbe." + uuid.uuid4().hex
    sid = P()
    profile = False

    current_process = bind(k, "GetCurrentProcess", W.HANDLE)
    sid_to_string = bind(a, "ConvertSidToStringSidW", W.BOOL, P, C.POINTER(P))
    local_free = bind(k, "LocalFree", P, P)
    convert_sd = bind(a, "ConvertStringSecurityDescriptorToSecurityDescriptorW", W.BOOL,
                      W.LPCWSTR, W.DWORD, C.POINTER(P), C.POINTER(W.DWORD))
    set_security = bind(a, "SetFileSecurityW", W.BOOL, W.LPCWSTR, W.DWORD, P)

    def sid_string(pointer):
        ptr = P()
        check(sid_to_string(pointer, C.byref(ptr)), "ConvertSidToStringSidW")
        try:
            value = C.wstring_at(ptr)
            if not re.fullmatch(r"S-1-(?:[0-9]+-)*[0-9]+", value):
                raise RuntimeError("Unexpected SID format")
            return value
        finally:
            if local_free(ptr):
                raise RuntimeError("LocalFree failed")

    def acl(path, rights=None):
        # Apply only to our fresh fixture. Children inherit directory rights.
        inherit = "OICI" if path.is_dir() else ""
        sddl = "D:P" + "".join(f"(A;{inherit};FA;;;{who})" for who in ("SY", "BA", user_sid))
        if rights:
            sddl += f"(A;{inherit};{rights};;;{app_sid})"
        sd = P()
        check(convert_sd(sddl, 1, C.byref(sd), None), "ConvertStringSecurityDescriptor")
        try:
            check(set_security(str(path), 0x80000004, sd), "SetFileSecurityW (fixture only)")
        finally:
            if local_free(sd):
                raise RuntimeError("LocalFree failed")

    fixture = None
    parent_token = W.HANDLE()
    listener = None
    exe = worker = None

    def trial(label, task, process_mib=512, extra=()):
        max_processes = 1
        print(f"[INFO] {label}", flush=True)
        job = None
        attrs = None
        ready = False
        pi = PROCESS_INFORMATION()
        token = W.HANDLE()
        cleanup = []
        try:
            # Unnamed, non-inheritable job handle; no breakaway flags.
            job = create_job(None, None)
            check(job, "CreateJobObjectW")
            limits = EXTENDED_LIMIT()
            limits.BasicLimitInformation.LimitFlags = FLAGS
            limits.BasicLimitInformation.ActiveProcessLimit = max_processes
            limits.ProcessMemoryLimit = process_mib * MIB
            limits.JobMemoryLimit = 768 * MIB
            check(set_job(job, 9, C.byref(limits), C.sizeof(limits)), "SetInformationJobObject")
            actual = EXTENDED_LIMIT()
            check(query_job(job, 9, C.byref(actual), C.sizeof(actual), None), "QueryInformationJobObject")
            if (actual.BasicLimitInformation.LimitFlags != FLAGS or
                actual.BasicLimitInformation.ActiveProcessLimit != max_processes or
                actual.ProcessMemoryLimit != process_mib * MIB or actual.JobMemoryLimit != 768 * MIB):
                raise RuntimeError("Job limit readback mismatch")
            print(f"[PASS] Job limit readback: processes={max_processes}, process commit={process_mib} MiB, job commit=768 MiB, kill-on-close")
            size = SIZE_T()
            ok = init_attrs(None, 2, 0, C.byref(size))
            if ok or C.get_last_error() != 122 or not 0 < size.value <= 65536:
                raise RuntimeError("Unexpected attribute sizing result")
            attrs = C.create_string_buffer(size.value)
            check(init_attrs(attrs, 2, 0, C.byref(size)), "InitializeProcThreadAttributeList")
            ready = True
            caps = SECURITY_CAPABILITIES(sid, None, 0, 0)
            jobs = (W.HANDLE * 1)(job)
            check(set_attr(attrs, 0, 0x00020009, C.byref(caps), C.sizeof(caps), None, None), "SECURITY_CAPABILITIES")
            check(set_attr(attrs, 0, 0x0002000D, C.byref(jobs), C.sizeof(jobs), None, None), "JOB_LIST")
            si = STARTUPINFOEX()
            si.StartupInfo.cb = C.sizeof(si)
            si.lpAttributeList = C.cast(attrs, P)
            args = [str(exe), "-I", "-S", "-B", str(worker), task, *map(str, extra)]
            command = C.create_unicode_buffer(subprocess.list2cmdline(args))
            flags = 0x00080000 | 0x00000004 | 0x08000000 | 0x00000400
            check(create_process(str(exe), command, None, None, False, flags, C.cast(env, P), sysdir,
                                 C.byref(si.StartupInfo), C.byref(pi)), "CreateProcessW (AppContainer + job)")
            membership = W.BOOL()
            check(in_job(pi.hProcess, job, C.byref(membership)), "IsProcessInJob")
            if not membership.value:
                raise RuntimeError("Child missing job membership")
            check(open_token(pi.hProcess, 0x0008, C.byref(token)), "OpenProcessToken")
            sid_buf = token_info(token, 31)
            actual_sid = P.from_buffer_copy(sid_buf)
            if (token_dword(token, 29) != 1 or not actual_sid.value or
                not equal_sid(actual_sid, sid) or W.DWORD.from_buffer_copy(token_info(token, 30)).value != 0 or
                token_dword(token, 20) != 0):
                raise RuntimeError("AppContainer token verification failed")
            print("[PASS] Suspended child verified: job membership, AppContainer SID, zero capabilities, no elevation")
            if resume(pi.hThread) != 1:
                raise RuntimeError("Unexpected ResumeThread result")
            if wait(pi.hProcess, 30000) != 0:
                raise RuntimeError("Child did not exit within 30 seconds")
            code = W.DWORD()
            check(get_exit(pi.hProcess, C.byref(code)), "GetExitCodeProcess")
            return code.value
        finally:
            if job:
                if not close(job):
                    cleanup.append("CloseHandle(job) failed")
            if pi.hProcess and wait(pi.hProcess, 0) != 0:
                if not terminate(pi.hProcess, 92) and wait(pi.hProcess, 0) != 0:
                    cleanup.append("TerminateProcess failed")
                if wait(pi.hProcess, 5000) != 0:
                    cleanup.append("Child termination not confirmed")
            for handle in (token, pi.hThread, pi.hProcess):
                if handle and not close(handle):
                    cleanup.append("CloseHandle failed")
            if ready:
                delete_attrs(attrs)
            if cleanup:
                raise RuntimeError("Cleanup failed: " + "; ".join(cleanup))

    try:
        hrcheck(create_profile(name, "BlaugranaAI Image probe", "Disposable Phase 4C", None, 0,
                               C.byref(sid)), "CreateAppContainerProfile")
        profile = True
        if not sid.value:
            raise RuntimeError("Missing AppContainer SID")
        print("[PASS] Temporary AppContainer profile created")
        check(open_token(current_process(), 0x0008, C.byref(parent_token)), "OpenProcessToken(parent)")
        user_info = token_info(parent_token, 1)
        user_sid = sid_string(P.from_buffer_copy(user_info))
        app_sid = sid_string(sid)
        fixture = Path(tempfile.mkdtemp(prefix="BlaugranaAI-image-", dir=local))
        print(f"[INFO] Temporary fixture directory: {fixture}", flush=True)
        # Set inheritable ACLs before creating any files. No real installation ACLs are changed.
        acl(fixture, "0x1200a9")
        for name_dir, rights in (("readonly", "0x1200a9"), ("outputs", "0x1200a9"), ("private", None)):
            path = fixture / name_dir
            path.mkdir()
            acl(path, rights)
        (fixture / "readonly" / "input.txt").write_bytes(b"public fixture")
        (fixture / "private" / "private.txt").write_bytes(b"private fixture")
        stage_runtime(fixture / "runtime")
        stage_sources(fixture / "runtime" / "Lib")
        stage_pillow(fixture / "runtime" / "Lib")
        for filename in ("tests.txt", "diagnostic.txt", "png.bmp", "jpeg.bmp", "webp.bmp"):
            p = fixture / "outputs" / filename
            p.touch(exist_ok=False)
            acl(p, "0x12019f")  # read/write data, no delete or ACL modification
        exe = fixture / "runtime" / "python.exe"
        worker = fixture / "worker.py"
        worker.write_text(WORKER, encoding="utf-8")
        def expect(label, task, wanted, process_mib=512, extra=()):
            result = trial(label, task, process_mib, extra)
            if result not in wanted:
                diag = fixture / "outputs" / "diagnostic.txt"
                detail = repr(bounded_read(diag, 8192).decode("utf-8", errors="replace")[:1000])
                raise RuntimeError(f"{label}: expected {wanted}, got {result:#x}; {detail}")
            return result
        # Parent validates the exact bytes after the worker terminates. No Pillow
        # imports or image decoding in the parent. The output directory is read-only
        # to the worker; only pre-created files have write permissions.
        from .canonical_bmp import validate_bmp, encode_rgb24, MAX_BMP_BYTES
        expect("Synthetic decoder suite and output transfer", "decode", (71,))
        report = bounded_read(fixture / "outputs" / "tests.txt", 65536).decode("utf-8", errors="strict")
        print(report, end="")  # Synthetic worker diagnostics only.
        for fmt in ("png", "jpeg", "webp"):
            blob = bounded_read(fixture / "outputs" / (fmt + ".bmp"), MAX_BMP_BYTES)
            info = validate_bmp(blob)
            if (info.width, info.height) != (17, 9):
                raise RuntimeError("Unexpected output dimensions")
            if fmt == "png" and blob != encode_rgb24(17, 9, bytes((24,80,160)) * (17*9)):
                raise RuntimeError("Lossless pixel reconstruction mismatch")
            print(f"[PASS] Parent independently validated {fmt.upper()} BMP snapshot")
        if ((fixture / "readonly" / "input.txt").read_bytes() != b"public fixture" or
            (fixture / "private" / "private.txt").read_bytes() != b"private fixture" or
            (fixture / "private" / "new.txt").exists() or (fixture / "runtime" / "new.txt").exists() or
            (fixture / "outputs" / "unapproved.txt").exists()):
            raise RuntimeError("Parent fixture validation failed")
        print("[PASS] 25 synthetic decoder tests; fixed ACL checks and protected fixture integrity")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(4)
            port = listener.getsockname()[1]
            def control():
                listener.settimeout(2)
                with socket.create_connection(("127.0.0.1", port), timeout=2):
                    conn, _ = listener.accept()
                    conn.close()
            def empty():
                listener.settimeout(0.5)
                try:
                    conn, _ = listener.accept()
                except TimeoutError:
                    return
                conn.close()
                raise RuntimeError("Unexpected connection reached listener")
            control()
            empty()
            result = expect("Python IPv4 loopback test", "network", (73, 76), extra=(port,))
            empty()
            control()
            empty()
            print(f"[PASS] Pillow worker loopback non-connectivity; marker {result} (73=denial, 76=timeout)")
    finally:
        errors = []
        if parent_token and not close(parent_token):
            errors.append("CloseHandle(parent token) failed")
        if fixture is not None:
            try:
                shutil.rmtree(fixture)
                print("[PASS] Disposable runtime and fixtures deleted")
            except OSError as exc:
                errors.append(f"Fixture cleanup failed: {exc}")
        if sid.value and free_sid(sid):
            errors.append("FreeSid failed")
        if profile:
            hr = delete_profile(name)
            if hr < 0:
                errors.append(f"DeleteAppContainerProfile HRESULT {hr & 0xffffffff:#x}")
            else:
                print("[PASS] Temporary AppContainer profile deleted")
        if errors:
            raise RuntimeError("Cleanup failed: " + "; ".join(errors))
    print("PHASE 4C LIMITED PASS — pinned Pillow, synthetic decoder suite, bounded BMP snapshots, fixed ACL and IPv4 loopback tests; real-image ingestion and production deployment NOT enabled.")


if __name__ == "__main__":
    try:
        run()
    except (OSError, RuntimeError) as exc:
        print(f"PHASE 4C FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
