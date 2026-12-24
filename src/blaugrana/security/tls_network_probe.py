"""Phase 2C: fixed-host TCP/TLS integration probe, Windows x64 only.
Explicit opt-in required. No HTTP request, page or image download, firewall change,
installation, elevation or production deployment. Not an egress firewall test.
"""
import re
import hashlib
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
from .python_runtime_probe import stage_runtime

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
import ipaddress, os, socket, ssl
from src.blaugrana.security import http_transport as h, policy
from src.blaugrana.security.url_policy import validate_resolved_ip

root = Path(__file__).parent
out = root / "writable"

def valid_ip(value):
    if not isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address):
        raise ValueError("IPv4 required")
    return validate_resolved_ip(value)

def run():
    expected = {os.path.normcase(str(root / "runtime" / n)) for n in ("Lib", "DLLs")}
    paths = {os.path.normcase(os.path.abspath(p)) for p in sys.path}
    if paths != expected or not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode):
        raise RuntimeError("Unexpected runtime import paths or flags")
    if policy.LIVE_NETWORK_ENABLED or policy.WALLPAPER_ENABLED:
        raise RuntimeError("Production deployment gates must stay disabled")
    if policy.GALLERY_HOST != "www.fcbarcelona.com":
        raise RuntimeError("Unexpected test hostname")
    task = sys.argv[1]
    if task == "resolve":
        ip = valid_ip(h._resolve_ipv4())
    elif task in ("positive", "negative"):
        ip = valid_ip(sys.argv[2])
    else:
        raise RuntimeError("Unknown task")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP) as raw:
        raw.settimeout(5)
        if task == "negative":
            try:
                raw.connect((ip, 443))
            except TimeoutError:
                return 76
            except OSError as exc:
                if getattr(exc, "winerror", None) == 10013 or exc.errno == 10013:
                    return 73
                raise
            return 74  # unexpected TCP connection; never send application data
        raw.connect((ip, 443))
        if raw.getpeername() != (ip, 443):
            raise RuntimeError("TCP peer mismatch")
        raw.settimeout(5)
        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_alpn_protocols(["http/1.1"])
        if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
            raise RuntimeError("Certificate and hostname verification required")
        with context.wrap_socket(raw, server_hostname=policy.GALLERY_HOST,
                                 suppress_ragged_eofs=False) as tls:
            if tls.getpeername() != (ip, 443):
                raise RuntimeError("TLS peer mismatch")
            version = tls.version()
            if version not in ("TLSv1.2", "TLSv1.3") or not tls.getpeercert():
                raise RuntimeError("Unexpected TLS state")
            if tls.selected_alpn_protocol() not in (None, "http/1.1"):
                raise RuntimeError("Unexpected ALPN")
            # Close after handshake. Never send an HTTP request or read a response body.
            (out / "result.txt").write_text(ip + "|" + version, encoding="ascii")
    return 71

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


# Exact Phase 0 / 2A files reviewed in this revision. A modified file fails closed.
SOURCE_HASHES = {'src/__init__.py': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'src/blaugrana/__init__.py': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'src/blaugrana/security/__init__.py': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'src/blaugrana/security/policy.py': '9bdf93f96fcd983ca0bba83357798db50470a6135c343e276ccb69550d7a786a', 'src/blaugrana/security/url_policy.py': '9e5374b023cb889510884e6eeba5eaf744f4334ea59d43640740661adfb59f6b', 'src/blaugrana/security/http_transport.py': 'f9ec699639356b3ea4306b0fea49b79918c808135f3204d3d6d08535a754f271', 'tests/test_http_transport.py': '5dadf88f5a92f4680d34d69c394b30ff1d16ed89bffa513fc8a0a9014f7bd6ce'}


def stage_transport(lib):
    project = Path(__file__).resolve().parents[3]
    for rel, expected in SOURCE_HASHES.items():
        source = project / rel
        # Fixed source names only, bounded reads, reject symlinks/reparse points.
        info = source.lstat()
        if source.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400 or not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
            raise RuntimeError(f"Invalid source file: {rel}")
        with source.open("rb") as handle:
            data = handle.read(65537)
        if len(data) > 65536 or hashlib.sha256(data).hexdigest() != expected:
            raise RuntimeError(f"Source integrity mismatch: {rel}")
        dest = lib / ("test_http_transport.py" if rel.startswith("tests/") else rel)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as handle:
            handle.write(data)
    print("[PASS] Pinned Phase 2A source and tests staged", flush=True)


class SID_AND_ATTRIBUTES(C.Structure):
    _fields_ = [("Sid", P), ("Attributes", W.DWORD)]


class TOKEN_GROUPS_ONE(C.Structure):
    _fields_ = [("GroupCount", W.DWORD), ("Groups", SID_AND_ATTRIBUTES * 1)]


def trial_profile(online, task, endpoint=None):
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
    name = "BlaugranaAI.TransportProbe." + uuid.uuid4().hex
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
    capability_sid = P()
    convert_sid = bind(a, "ConvertStringSidToSidW", W.BOOL, W.LPCWSTR, C.POINTER(P))
    exe = worker = None

    def trial(label, task):
        process_mib = 512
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
            cap_array = (SID_AND_ATTRIBUTES * 1)(SID_AND_ATTRIBUTES(capability_sid, 4))
            caps = SECURITY_CAPABILITIES(sid, C.cast(cap_array, P) if online else None, int(online), 0)
            jobs = (W.HANDLE * 1)(job)
            check(set_attr(attrs, 0, 0x00020009, C.byref(caps), C.sizeof(caps), None, None), "SECURITY_CAPABILITIES")
            check(set_attr(attrs, 0, 0x0002000D, C.byref(jobs), C.sizeof(jobs), None, None), "JOB_LIST")
            si = STARTUPINFOEX()
            si.StartupInfo.cb = C.sizeof(si)
            si.lpAttributeList = C.cast(attrs, P)
            args = [str(exe), "-I", "-S", "-B", str(worker), task]
            if endpoint is not None:
                args.append(endpoint)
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
                not equal_sid(actual_sid, sid) or
                token_dword(token, 20) != 0):
                raise RuntimeError("AppContainer token verification failed")
            cap_buf = token_info(token, 30)
            if len(cap_buf) < C.sizeof(W.DWORD):
                raise RuntimeError("Capability buffer too small")
            count = W.DWORD.from_buffer_copy(cap_buf).value
            if count != int(online):
                raise RuntimeError("Unexpected capability count")
            if online:
                if len(cap_buf) < C.sizeof(TOKEN_GROUPS_ONE):
                    raise RuntimeError("Capability entry missing")
                entry = TOKEN_GROUPS_ONE.from_buffer_copy(cap_buf).Groups[0]
                if not entry.Sid or not equal_sid(entry.Sid, capability_sid) or not entry.Attributes & 4 or entry.Attributes & 0x10:
                    raise RuntimeError("Expected enabled internetClient capability only")
            print("[PASS] Verified suspended child: AppContainer SID, job, no elevation, " + ("internetClient only" if online else "zero capabilities"))
            if resume(pi.hThread) != 1:
                raise RuntimeError("Unexpected ResumeThread result")
            state = wait(pi.hProcess, 30000)
            if state == 0x102:
                check(terminate_job(job, 91), "TerminateJobObject (hard deadline)")
                if wait(pi.hProcess, 5000) != 0:
                    raise RuntimeError("Job termination not confirmed")
                raise RuntimeError("Worker exceeded hard deadline; inconclusive")
            if state != 0:
                raise RuntimeError(f"Worker did not complete normally: {state:#x}")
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
        check(convert_sid("S-1-15-3-1", C.byref(capability_sid)), "ConvertStringSidToSidW(internetClient)")
        if not capability_sid.value:
            raise RuntimeError("Missing capability SID")
        profile_caps = (SID_AND_ATTRIBUTES * 1)(SID_AND_ATTRIBUTES(capability_sid, 4))
        hrcheck(create_profile(name, "BlaugranaAI TLS probe", "Disposable Phase 2C", C.cast(profile_caps, P) if online else None, int(online),
                               C.byref(sid)), "CreateAppContainerProfile")
        profile = True
        if not sid.value:
            raise RuntimeError("Missing AppContainer SID")
        print("[PASS] Temporary AppContainer profile created")
        check(open_token(current_process(), 0x0008, C.byref(parent_token)), "OpenProcessToken(parent)")
        user_info = token_info(parent_token, 1)
        user_sid = sid_string(P.from_buffer_copy(user_info))
        app_sid = sid_string(sid)
        fixture = Path(tempfile.mkdtemp(prefix="BlaugranaAI-http-", dir=local))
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
        stage_transport(fixture / "runtime" / "Lib")
        exe = fixture / "runtime" / "python.exe"
        worker = fixture / "worker.py"
        worker.write_text(WORKER, encoding="utf-8")
        def bounded_text(path, max_bytes):
            try:
                info = path.lstat()
            except FileNotFoundError:
                return "(no diagnostic)"
            if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400 or info.st_size > max_bytes:
                raise RuntimeError("Unexpected worker output file")
            with path.open("rb") as handle:
                data = handle.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise RuntimeError("Oversized worker output")
            return data.decode("ascii", errors="backslashreplace")
        code = trial("Live TLS positive control" if online else "Zero-capability TCP test", task)
        if online:
            if code != 71:
                detail = bounded_text(fixture / "writable" / "diagnostic.txt", 4096)
                raise RuntimeError(f"TLS positive control failed: {code}; {detail!r}")
            result = bounded_text(fixture / "writable" / "result.txt", 64)
            from .url_policy import validate_resolved_ip
            import ipaddress
            parts = result.split("|")
            if len(parts) != 2 or parts[1] not in ("TLSv1.2", "TLSv1.3"):
                raise RuntimeError("Unexpected TLS result")
            ip = validate_resolved_ip(parts[0])
            if not isinstance(ipaddress.ip_address(ip), ipaddress.IPv4Address) or ip != parts[0] or (endpoint is not None and ip != endpoint):
                raise RuntimeError("Unexpected result IP")
            print(f"[PASS] Verified TLS handshake: {ip}:443, {parts[1]}; no HTTP request")
            return ip
        if code == 74:
            raise RuntimeError("Zero-capability worker established a TCP connection; isolation failed")
        if code not in (73, 76):
            detail = bounded_text(fixture / "writable" / "diagnostic.txt", 4096)
            raise RuntimeError(f"Negative control inconclusive: {code}; {detail!r}")
        print("[PASS] Explicit TCP access denial" if code == 73 else "[INFO] Zero-capability TCP timed out; bounded non-connectivity only")
        return code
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
        if capability_sid.value and local_free(capability_sid):
            errors.append("LocalFree(capability SID) failed")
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


def run():
    if os.name != "nt" or C.sizeof(P) != 8:
        raise RuntimeError("64-bit Windows required")
    if sys.argv[1:] != ["--live-tls-probe"]:
        raise RuntimeError("Explicit --live-tls-probe required: DNS and TCP/TLS to www.fcbarcelona.com only, no HTTP")
    ip = trial_profile(True, "resolve")
    result = trial_profile(False, "negative", ip)
    trial_profile(True, "positive", ip)
    print("[PASS] Both TLS positive controls succeeded at the same pinned IPv4 endpoint")
    print("PHASE 2C LIMITED PASS — real TLS and zero-capability TCP non-connectivity at one endpoint tested; "
          + ("explicit denial observed. " if result == 73 else "bounded timeout observed. ")
          + "No HTTP request; OS egress allowlist NOT implemented; production gates remain disabled.")


if __name__ == "__main__":
    try:
        run()
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"PHASE 2C FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
