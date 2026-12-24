"""Phase 1E: isolated staged Python 3.13 standard-library probe, Windows x64.
No external network, no installs, no elevation, no changes to existing ACLs.
Fixed synthetic worker; not a production launcher. Copies a bounded subset of
an already installed and trusted local CPython runtime into a disposable tree.
"""
import re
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

root = Path(__file__).parent
out = root / "writable"

def denied(action):
    try:
        action()
    except PermissionError as exc:
        if getattr(exc, "winerror", None) not in (5, None):
            raise
        return True
    return False

def run():
    import os, socket, ctypes, json, hashlib, ssl, sqlite3
    if not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode):
        return 20
    paths = {os.path.normcase(os.path.abspath(p)) for p in sys.path}
    expected = {os.path.normcase(str(root / "runtime" / n)) for n in ("Lib", "DLLs")}
    if paths != expected:
        raise RuntimeError(f"Unexpected sys.path: {sys.path!r}")
    task = sys.argv[1]
    if task == "startup":
        return 71
    if task == "files":
        source = root / "readonly" / "input.txt"
        secret = root / "private" / "private.txt"
        if source.read_bytes() != b"public fixture": return 21
        (out / "result.txt").write_bytes(source.read_bytes())
        if not denied(secret.read_bytes): return 22
        if not denied(lambda: (root / "private" / "new.txt").write_bytes(b"probe")): return 23
        if not denied(lambda: source.write_bytes(b"probe")): return 24
        if not denied(lambda: (root / "runtime" / "new.txt").write_bytes(b"probe")): return 25
        return 72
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
    if task == "memory":
        # Commit, but never touch, 192 MiB; release immediately on success.
        # Identical request in positive and negative controls.
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        alloc = k.VirtualAlloc
        alloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.c_ulong]
        alloc.restype = ctypes.c_void_p
        free = k.VirtualFree
        free.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong]
        free.restype = ctypes.c_int
        ctypes.set_last_error(0)
        ptr = alloc(None, 192 * 1024 * 1024, 0x3000, 0x04)
        if ptr:
            if not free(ptr, 0, 0x8000): return 77
            return 78
        err = ctypes.get_last_error()
        (out / "memory_error.txt").write_text(str(err), encoding="ascii")
        return 79 if err in (8, 14, 1455, 1816) else 80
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

def stage_runtime(target):
    # Use the installed base interpreter, not the venv redirector. Copy only
    # runtime files; exclude site-packages, caches, tests and reparse points.
    base = Path(sys.base_prefix)
    if sys.version_info[:2] != (3, 13):
        raise RuntimeError("This fixture expects the installed Python 3.13 runtime")
    def regular(path):
        info = path.lstat()
        if getattr(info, "st_file_attributes", 0) & 0x400 or path.is_symlink():
            raise RuntimeError(f"Reparse point in runtime source: {path.name}")
        return info
    for p in (base, base / "Lib", base / "DLLs"):
        if not stat.S_ISDIR(regular(p).st_mode):
            raise RuntimeError(f"Runtime directory missing: {p.name}")
    target.mkdir()
    total = 0
    count = 0
    def copy(source, dest):
        nonlocal total, count
        info = regular(source)
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError("Unexpected non-regular runtime file")
        total += info.st_size
        count += 1
        if total > 200 * MIB or count > 10000:
            raise RuntimeError("Runtime staging limit exceeded")
        shutil.copyfile(source, dest)
    for name in ("python.exe", "python313.dll", "python3.dll"):
        copy(base / name, target / name)
    for p in base.glob("vcruntime*.dll"):
        copy(p, target / p.name)
    for name in ("Lib", "DLLs"):
        origin = base / name
        dest = target / name
        dest.mkdir()
        for directory, dirs, files in os.walk(origin, followlinks=False):
            dirs[:] = [d for d in dirs if d.lower() not in {"site-packages", "__pycache__", "test", "tests"}]
            current = Path(directory)
            for d in dirs:
                if not stat.S_ISDIR(regular(current / d).st_mode):
                    raise RuntimeError("Unexpected runtime directory")
            relative = current.relative_to(origin)
            (dest / relative).mkdir(parents=True, exist_ok=True)
            for file in files:
                p = current / file
                if p.suffix.lower() in ({".py"} if name == "Lib" else {".pyd", ".dll"}):
                    copy(p, dest / relative / file)
    (target / "python313._pth").write_text("Lib\nDLLs\n", encoding="ascii")
    print(f"[INFO] Staged {count} runtime files ({total / MIB:.1f} MiB)", flush=True)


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
    name = "BlaugranaAI.PythonProbe." + uuid.uuid4().hex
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
        hrcheck(create_profile(name, "BlaugranaAI Python probe", "Disposable Phase 1E", None, 0,
                               C.byref(sid)), "CreateAppContainerProfile")
        profile = True
        if not sid.value:
            raise RuntimeError("Missing AppContainer SID")
        print("[PASS] Temporary AppContainer profile created")
        check(open_token(current_process(), 0x0008, C.byref(parent_token)), "OpenProcessToken(parent)")
        user_info = token_info(parent_token, 1)
        user_sid = sid_string(P.from_buffer_copy(user_info))
        app_sid = sid_string(sid)
        fixture = Path(tempfile.mkdtemp(prefix="BlaugranaAI-python-", dir=local))
        print(f"[INFO] Temporary fixture directory: {fixture}", flush=True)
        # Set inheritable ACLs before creating any files. No real installation ACLs are changed.
        acl(fixture, "0x1200a9")
        for name_dir, rights in (("readonly", "0x1200a9"), ("writable", "0x1301bf"), ("private", None)):
            path = fixture / name_dir
            path.mkdir()
            acl(path, rights)
        (fixture / "readonly" / "input.txt").write_bytes(b"public fixture")
        (fixture / "private" / "private.txt").write_bytes(b"private fixture")
        stage_runtime(fixture / "runtime")
        exe = fixture / "runtime" / "python.exe"
        worker = fixture / "worker.py"
        worker.write_text(WORKER, encoding="utf-8")
        def expect(label, task, wanted, process_mib=512, extra=()):
            result = trial(label, task, process_mib, extra)
            if result not in wanted:
                diag = fixture / "writable" / "diagnostic.txt"
                detail = diag.read_text(encoding="utf-8")[:1000] if diag.is_file() else "no worker diagnostic"
                raise RuntimeError(f"{label}: expected {wanted}, got {result:#x}; {detail}")
            return result
        expect("Python startup and standard library", "startup", (71,))
        print("[PASS] Isolated Python imports and module search paths")
        expect("Python filesystem access", "files", (72,))
        if ((fixture / "writable" / "result.txt").read_bytes() != b"public fixture" or
            (fixture / "readonly" / "input.txt").read_bytes() != b"public fixture" or
            (fixture / "private" / "private.txt").read_bytes() != b"private fixture" or
            (fixture / "private" / "new.txt").exists() or (fixture / "runtime" / "new.txt").exists()):
            raise RuntimeError("Parent fixture validation failed")
        print("[PASS] Python authorized read/write; private read/write and runtime write denied")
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
            print(f"[PASS] Python loopback non-connectivity; marker {result} (73=denial, 76=timeout)")
        expect("Memory positive control (512 MiB)", "memory", (78,))
        print("[PASS] 192 MiB commit succeeded with 512 MiB limit")
        expect("Memory restricted control (128 MiB)", "memory", (79,), process_mib=128)
        error = (fixture / "writable" / "memory_error.txt").read_text(encoding="ascii")
        print(f"[PASS] 192 MiB commit denied with 128 MiB limit; Win32 error {error}")
        expect("Memory positive control repeated (512 MiB)", "memory", (78,))
        print("[PASS] Memory positive control repeated")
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
    print("PHASE 1E LIMITED PASS — staged Python, fixed filesystem and IPv4 loopback tests, and process commit limit tested; production dependencies and external networking NOT tested.")


if __name__ == "__main__":
    try:
        run()
    except (OSError, RuntimeError) as exc:
        print(f"PHASE 1E FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
