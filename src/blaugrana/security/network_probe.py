"""BlaugranaAI Phase 1C: IPv4 loopback isolation probe.

Only connects to a temporary listener on 127.0.0.1. No external traffic,
third-party packages, ACL changes, firewall changes or execution-policy bypass.
Runs a fixed startup check and bounded PowerShell socket test with AppContainer.
Revision 3 repeats the bounded test and distinguishes observed non-connectivity
from explicit access denial. Windows may silently drop loopback traffic.
Not a production sandbox launcher or proof of complete network isolation.
"""
import ctypes as C
import os
import sys
import uuid
import base64
import socket
import subprocess
from ctypes import wintypes as W

P = C.c_void_p
SIZE_T = C.c_size_t


class SECURITY_CAPABILITIES(C.Structure):
    _fields_ = [("AppContainerSid", P), ("Capabilities", P),
                ("CapabilityCount", W.DWORD), ("Reserved", W.DWORD)]


class STARTUPINFO(C.Structure):
    _fields_ = [("cb", W.DWORD), ("lpReserved", W.LPWSTR),
                ("lpDesktop", W.LPWSTR), ("lpTitle", W.LPWSTR),
                ("dwX", W.DWORD), ("dwY", W.DWORD),
                ("dwXSize", W.DWORD), ("dwYSize", W.DWORD),
                ("dwXCountChars", W.DWORD), ("dwYCountChars", W.DWORD),
                ("dwFillAttribute", W.DWORD), ("dwFlags", W.DWORD),
                ("wShowWindow", W.WORD), ("cbReserved2", W.WORD),
                ("lpReserved2", P), ("hStdInput", W.HANDLE),
                ("hStdOutput", W.HANDLE), ("hStdError", W.HANDLE)]


class STARTUPINFOEX(C.Structure):
    _fields_ = [("StartupInfo", STARTUPINFO), ("lpAttributeList", P)]


class PROCESS_INFORMATION(C.Structure):
    _fields_ = [("hProcess", W.HANDLE), ("hThread", W.HANDLE),
                ("dwProcessId", W.DWORD), ("dwThreadId", W.DWORD)]


def bind(dll, name, result, *args):
    fn = getattr(dll, name)
    fn.restype = result
    fn.argtypes = args
    return fn


def check(ok, operation):
    if not ok:
        code = C.get_last_error()
        raise OSError(f"{operation}: Win32 error {code}: {C.FormatError(code).strip()}")


def hrcheck(hr, operation):
    if hr < 0:
        raise OSError(f"{operation}: HRESULT 0x{hr & 0xffffffff:08X}")


def run():
    if os.name != "nt" or C.sizeof(P) != 8:
        raise RuntimeError("This probe requires 64-bit Windows Python.")
    k = C.WinDLL("kernel32", use_last_error=True)
    a = C.WinDLL("advapi32", use_last_error=True)
    u = C.WinDLL("userenv", use_last_error=True)
    shell = C.WinDLL("shell32", use_last_error=True)
    if bind(shell, "IsUserAnAdmin", W.BOOL)():
        raise RuntimeError("Run this probe in a normal, non-elevated terminal.")

    create_profile = bind(u, "CreateAppContainerProfile", C.c_long,
        W.LPCWSTR, W.LPCWSTR, W.LPCWSTR, P, W.DWORD, C.POINTER(P))
    delete_profile = bind(u, "DeleteAppContainerProfile", C.c_long, W.LPCWSTR)
    free_sid = bind(a, "FreeSid", P, P)
    init_attrs = bind(k, "InitializeProcThreadAttributeList", W.BOOL,
        P, W.DWORD, W.DWORD, C.POINTER(SIZE_T))
    set_attr = bind(k, "UpdateProcThreadAttribute", W.BOOL,
        P, W.DWORD, SIZE_T, P, SIZE_T, P, P)
    delete_attrs = bind(k, "DeleteProcThreadAttributeList", None, P)
    create_process = bind(k, "CreateProcessW", W.BOOL, W.LPCWSTR, W.LPWSTR,
        P, P, W.BOOL, W.DWORD, P, W.LPCWSTR,
        C.POINTER(STARTUPINFO), C.POINTER(PROCESS_INFORMATION))
    open_token = bind(a, "OpenProcessToken", W.BOOL, W.HANDLE, W.DWORD, C.POINTER(W.HANDLE))
    get_token = bind(a, "GetTokenInformation", W.BOOL, W.HANDLE, C.c_int,
        P, W.DWORD, C.POINTER(W.DWORD))
    equal_sid = bind(a, "EqualSid", W.BOOL, P, P)
    resume = bind(k, "ResumeThread", W.DWORD, W.HANDLE)
    wait = bind(k, "WaitForSingleObject", W.DWORD, W.HANDLE, W.DWORD)
    get_exit = bind(k, "GetExitCodeProcess", W.BOOL, W.HANDLE, C.POINTER(W.DWORD))
    terminate = bind(k, "TerminateProcess", W.BOOL, W.HANDLE, W.UINT)
    close = bind(k, "CloseHandle", W.BOOL, W.HANDLE)
    system_dir = bind(k, "GetSystemDirectoryW", W.UINT, W.LPWSTR, W.UINT)
    windows_dir = bind(k, "GetWindowsDirectoryW", W.UINT, W.LPWSTR, W.UINT)

    def directory(fn):
        buf = C.create_unicode_buffer(32768)
        n = fn(buf, len(buf))
        check(0 < n < len(buf), "Windows directory lookup")
        return buf.value

    def token_info(token, kind):
        size = W.DWORD()
        ok = get_token(token, kind, None, 0, C.byref(size))
        error = C.get_last_error()
        if ok or error != 122 or not 0 < size.value <= 65536:
            raise RuntimeError(f"Unexpected token buffer result for class {kind}: "
                               f"success={bool(ok)}, Win32 error={error}, size={size.value}")
        buf = C.create_string_buffer(size.value)
        check(get_token(token, kind, buf, size.value, C.byref(size)),
              f"GetTokenInformation({kind})")
        return buf

    def dword_value(buf):
        return W.DWORD.from_buffer_copy(buf).value

    name = "BlaugranaAI.Probe." + uuid.uuid4().hex
    sid = P()
    pi = PROCESS_INFORMATION()
    token = W.HANDLE()
    attrs = None
    attrs_ready = False
    profile_created = False
    cleanup_errors = []
    listener = None
    try:
        hrcheck(create_profile(name, "BlaugranaAI temporary probe", "Phase 1C", None, 0,
                               C.byref(sid)), "CreateAppContainerProfile")
        profile_created = True
        if not sid.value:
            raise RuntimeError("Missing AppContainer SID")
        print("[PASS] Temporary AppContainer profile created")
        size = SIZE_T()
        ok = init_attrs(None, 1, 0, C.byref(size))
        if ok or C.get_last_error() != 122 or not 0 < size.value <= 65536:
            raise RuntimeError("Unexpected process attribute buffer size result")
        attrs = C.create_string_buffer(size.value)
        check(init_attrs(attrs, 1, 0, C.byref(size)), "InitializeProcThreadAttributeList")
        attrs_ready = True
        caps = SECURITY_CAPABILITIES(sid, None, 0, 0)
        check(set_attr(attrs, 0, 0x00020009, C.byref(caps), C.sizeof(caps), None, None),
              "UpdateProcThreadAttribute(SECURITY_CAPABILITIES)")
        si = STARTUPINFOEX()
        si.StartupInfo.cb = C.sizeof(si)
        si.lpAttributeList = C.cast(attrs, P)
        sysdir = directory(system_dir)
        windir = directory(windows_dir)
        exe = os.path.join(sysdir, "WindowsPowerShell", "v1.0", "powershell.exe")
        if not os.path.isfile(exe):
            raise RuntimeError("Built-in Windows PowerShell executable not found")
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        listener.settimeout(3)
        port = listener.getsockname()[1]
        if not 1 <= port <= 65535:
            raise RuntimeError("Invalid local port")
        # Fixed, locally generated code. Only interpolated value is an OS-assigned integer.
        # Exit 73 means a SocketException with native error 10013 (WSAEACCES).
        # Exit 74 means any other socket error; 75 means an unrelated failure.
        # Exit 76 means the asynchronous connection did not finish in 3 seconds.
        # A failed startup or generic timeout can never be counted as explicit access denied.
        # A socket deadline is only evidence of bounded non-connectivity if
        # independent listener checks and positive controls also pass.
        script = """
$ErrorActionPreference = 'Stop'
$PSModuleAutoLoadingPreference = 'None'
$client = $null
$result = 75
try {
    $client = [System.Net.Sockets.TcpClient]::new([System.Net.Sockets.AddressFamily]::InterNetwork)
    $pending = $client.BeginConnect([System.Net.IPAddress]::Parse('127.0.0.1'), PORT_NUMBER, $null, $null)
    if ($pending.AsyncWaitHandle.WaitOne(3000)) {
        $client.EndConnect($pending)
        $result = 0
    } else {
        $result = 76
    }
} catch {
    $e = $_.Exception
    while ($null -ne $e) {
        if ($e -is [System.Net.Sockets.SocketException]) {
            if ($e.NativeErrorCode -eq 10013) { $result = 73 }
            else { $result = 74 }
            break
        }
        $e = $e.InnerException
    }
} finally {
    if ($null -ne $client) { $client.Dispose() }
}
exit $result
""".replace("PORT_NUMBER", str(port))
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        args = [exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]
        # Supply only the variables required for this fixed Windows probe.
        # AppContainer launch uses LOCALAPPDATA to locate the profile;
        # Windows redirects the child's LOCALAPPDATA to its container location.
        local_appdata = os.environ.get("LOCALAPPDATA")
        if not local_appdata or not os.path.isabs(local_appdata) or "\0" in local_appdata:
            raise RuntimeError("Missing or invalid LOCALAPPDATA; refusing launch")
        env_vars = {"LOCALAPPDATA": local_appdata, "SystemRoot": windir, "WINDIR": windir}
        env_block = "\0".join(f"{key}={env_vars[key]}" for key in sorted(env_vars, key=str.casefold)) + "\0"
        # create_unicode_buffer adds the final NUL, yielding a double-NUL terminator.
        env = C.create_unicode_buffer(env_block)
        def positive_control(label):
            result = subprocess.run(args, executable=exe, cwd=sysdir, env=env_vars,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, close_fds=True,
                                    creationflags=0x08000000, timeout=30, check=False)
            if result.returncode != 0:
                raise RuntimeError(f"{label}: ordinary PowerShell exited {result.returncode}")
            with listener.accept()[0] as connection:
                if connection.getpeername()[0] != "127.0.0.1":
                    raise RuntimeError("Unexpected listener peer")
            print(f"[PASS] {label}")

        positive_control("Ordinary process connected to temporary listener (before)")
        def run_child(child_args, label):
            nonlocal pi, token
            if pi.hProcess or token:
                raise RuntimeError("Previous child has not been cleaned up")
            print(f"[INFO] {label}", flush=True)
            cmd = C.create_unicode_buffer(subprocess.list2cmdline(child_args))
            flags = 0x00080000 | 0x00000004 | 0x08000000 | 0x00000400
            check(create_process(exe, cmd, None, None, False, flags, C.cast(env, P), sysdir,
                C.byref(si.StartupInfo), C.byref(pi)), "CreateProcessW (suspended)")
            print("[PASS] Child created suspended; no inherited handles")
            check(open_token(pi.hProcess, 0x0008, C.byref(token)), "OpenProcessToken")
            if dword_value(token_info(token, 29)) != 1:
                raise RuntimeError("Child token is not AppContainer; refusing execution")
            print("[PASS] TokenIsAppContainer = 1")
            sid_buf = token_info(token, 31)
            actual_sid = P.from_buffer_copy(sid_buf)
            if not actual_sid.value or not equal_sid(actual_sid, sid):
                raise RuntimeError("AppContainer SID mismatch; refusing execution")
            print("[PASS] Child AppContainer SID matches temporary profile")
            count = dword_value(token_info(token, 30))
            if count != 0:
                raise RuntimeError(f"Unexpected capability count {count}; refusing execution")
            print("[PASS] Token capability count = 0")
            # TokenElevation returns a fixed-size TOKEN_ELEVATION (one DWORD).
            # Query it directly; do not assume the NULL-buffer sizing probe works.
            elevation = W.DWORD(0xffffffff)
            returned = W.DWORD(0)
            check(get_token(token, 20, C.byref(elevation), C.sizeof(elevation),
                            C.byref(returned)), "GetTokenInformation(TokenElevation)")
            if returned.value != C.sizeof(elevation):
                raise RuntimeError(f"Unexpected TokenElevation size {returned.value}; refusing execution")
            if elevation.value != 0:
                raise RuntimeError(f"Nonzero TokenElevation {elevation.value}; refusing execution")
            print("[PASS] Token elevation = 0")
            if resume(pi.hThread) != 1:
                raise RuntimeError("ResumeThread failed or unexpected suspend count")
            print(f"[INFO] {label}: child resumed; deadline 30 seconds", flush=True)
            result = wait(pi.hProcess, 30000)
            if result == 0x102:
                raise RuntimeError(f"{label}: child timed out (WAIT_TIMEOUT); no denial proven")
            if result != 0:
                raise RuntimeError(f"{label}: unexpected wait result 0x{result:08X}; Win32 error {C.get_last_error()}")
            code = W.DWORD()
            check(get_exit(pi.hProcess, C.byref(code)), "GetExitCodeProcess")
            return code.value

        def release_exited_child():
            nonlocal pi, token
            if wait(pi.hProcess, 0) != 0:
                raise RuntimeError("Child is not confirmed exited")
            if token:
                check(close(token), "CloseHandle(token)")
                token = W.HANDLE()
            if pi.hThread:
                check(close(pi.hThread), "CloseHandle(thread)")
                pi.hThread = None
            if pi.hProcess:
                check(close(pi.hProcess), "CloseHandle(process)")
                pi.hProcess = None
            pi = PROCESS_INFORMATION()

        smoke_encoded = base64.b64encode("exit 71".encode("utf-16-le")).decode("ascii")
        smoke_args = [exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", smoke_encoded]
        smoke_code = run_child(smoke_args, "Stage 1: PowerShell startup")
        if smoke_code != 71:
            raise RuntimeError(f"PowerShell startup marker expected 71, got {smoke_code}; inconclusive")
        release_exited_child()
        print("[PASS] Sandboxed PowerShell startup marker 71")
        outcomes = []

        def assert_no_pending_connection(label):
            listener.settimeout(1.0)
            try:
                connection, _ = listener.accept()
            except socket.timeout:
                print(f"[PASS] {label}: no connection reached listener")
            else:
                connection.close()
                raise RuntimeError(f"{label}: unexpected TCP connection")
            finally:
                listener.settimeout(3)

        assert_no_pending_connection("Before sandbox attempts")
        for trial in range(1, 4):
            label = f"Trial {trial}/3"
            socket_code = run_child(args, f"{label}: bounded TCP socket test")
            release_exited_child()
            if socket_code == 73:
                outcomes.append("explicit denial")
                print(f"[PASS] {label}: WSAEACCES (10013)")
            elif socket_code == 76:
                outcomes.append("socket deadline")
                print(f"[INFO] {label}: socket deadline (3000 ms); no explicit denial")
            else:
                meanings = {0: "connection succeeded — isolation failed",
                            74: "other socket error — inconclusive",
                            75: "non-socket failure — inconclusive"}
                raise RuntimeError(f"{label}: unexpected marker {socket_code}: "
                                   + meanings.get(socket_code, "unknown failure — inconclusive"))
            assert_no_pending_connection(label)
            positive_control(f"{label}: ordinary process connected (after)")
            assert_no_pending_connection(f"{label}: after positive control")
        print(f"[INFO] Results: {outcomes.count('explicit denial')}/3 explicit denials; "
              f"{outcomes.count('socket deadline')}/3 bounded socket timeouts")
    finally:
        # Do not continue with a child if any check fails.
        if pi.hProcess:
            state = wait(pi.hProcess, 0)
            if state != 0:
                if not terminate(pi.hProcess, 1) and wait(pi.hProcess, 0) != 0:
                    cleanup_errors.append("Could not terminate child")
                if wait(pi.hProcess, 5000) != 0:
                    cleanup_errors.append("Could not confirm child termination")
                else:
                    print("[PASS] Child termination confirmed")
        for handle in (token, pi.hThread, pi.hProcess):
            if handle and not close(handle):
                cleanup_errors.append("CloseHandle failed")
        if listener is not None:
            listener.close()
            print("[PASS] Temporary listener closed")
        if attrs_ready:
            delete_attrs(attrs)
        if sid.value:
            if free_sid(sid):
                cleanup_errors.append("FreeSid failed")
        if profile_created:
            hr = delete_profile(name)
            if hr < 0:
                cleanup_errors.append(f"Profile deletion failed: {name}, HRESULT 0x{hr & 0xffffffff:08X}")
            else:
                print("[PASS] Temporary profile deleted")
        if cleanup_errors:
            raise RuntimeError("Cleanup failed: " + "; ".join(cleanup_errors))
    print("PHASE 1C LIMITED PASS — 3/3 sandbox attempts did not connect to IPv4 loopback; "
          "explicit denial is not required for this bounded observation. "
          "External network isolation NOT tested.")


if __name__ == "__main__":
    try:
        run()
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"PHASE 1C FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
