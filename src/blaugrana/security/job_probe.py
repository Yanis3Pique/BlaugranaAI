"""Phase 1D: disposable AppContainer + Job Object probe, Windows x64 only.
No network, installations, elevation, or user data operations.
Fixed local PowerShell commands only. Not a production worker launcher.
"""
import base64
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
    exe = os.path.join(sysdir, "WindowsPowerShell", "v1.0", "powershell.exe")
    cmdexe = os.path.join(sysdir, "cmd.exe")
    if not os.path.isfile(exe) or not os.path.isfile(cmdexe):
        raise RuntimeError("Required Windows executables missing")
    local = os.environ.get("LOCALAPPDATA")
    if not local or not os.path.isabs(local) or "\0" in local:
        raise RuntimeError("Invalid LOCALAPPDATA")
    env_vars = {"LOCALAPPDATA": local, "SystemRoot": windir, "WINDIR": windir}
    env = C.create_unicode_buffer("\0".join(f"{key}={env_vars[key]}" for key in sorted(env_vars, key=str.casefold)) + "\0")
    name = "BlaugranaAI.JobProbe." + uuid.uuid4().hex
    sid = P()
    profile = False

    def trial(label, script, max_processes, mode="exit"):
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
            limits.ProcessMemoryLimit = 512 * MIB
            limits.JobMemoryLimit = 768 * MIB
            check(set_job(job, 9, C.byref(limits), C.sizeof(limits)), "SetInformationJobObject")
            actual = EXTENDED_LIMIT()
            check(query_job(job, 9, C.byref(actual), C.sizeof(actual), None), "QueryInformationJobObject")
            if (actual.BasicLimitInformation.LimitFlags != FLAGS or
                actual.BasicLimitInformation.ActiveProcessLimit != max_processes or
                actual.ProcessMemoryLimit != 512 * MIB or actual.JobMemoryLimit != 768 * MIB):
                raise RuntimeError("Job limit readback mismatch")
            print(f"[PASS] Job limit readback: processes={max_processes}, process commit=512 MiB, job commit=768 MiB, kill-on-close")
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
            encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
            args = [exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]
            command = C.create_unicode_buffer(subprocess.list2cmdline(args))
            flags = 0x00080000 | 0x00000004 | 0x08000000 | 0x00000400
            check(create_process(exe, command, None, None, False, flags, C.cast(env, P), sysdir,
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
            # For kill-on-close, keep the child suspended so it cannot exit naturally.
            if mode != "close" and resume(pi.hThread) != 1:
                raise RuntimeError("Unexpected ResumeThread result")
            if mode == "exit":
                if wait(pi.hProcess, 30000) != 0:
                    raise RuntimeError("Child did not exit within 30 seconds")
                code = W.DWORD()
                check(get_exit(pi.hProcess, C.byref(code)), "GetExitCodeProcess")
                return code.value
            # Running sleep workload for deadline; suspended child for kill-on-close.
            state = wait(pi.hProcess, 0 if mode == "close" else 2000)
            if state != 0x102:
                raise RuntimeError(f"Deadline test expected live child, wait result {state:#x}")
            if mode == "deadline":
                check(terminate_job(job, 91), "TerminateJobObject")
            elif mode == "close":
                check(close(job), "CloseHandle(job)")
                job = None
            else:
                raise RuntimeError("Unknown test mode")
            if wait(pi.hProcess, 5000) != 0:
                raise RuntimeError("Child termination not confirmed")
            code = W.DWORD()
            check(get_exit(pi.hProcess, C.byref(code)), "GetExitCodeProcess")
            if mode == "deadline" and code.value != 91:
                raise RuntimeError(f"Expected termination marker 91, got {code.value}")
            print(f"[PASS] {label}: child terminated, exit={code.value}")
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

    # A two-process positive control uses the same restricted identity and script.
    # The only changed policy in the negative trial is the active-process cap.
    child_path = cmdexe.replace("'", "''")
    spawn = r"""
$ErrorActionPreference = 'Stop'
$PSModuleAutoLoadingPreference = 'None'
$p = $null
$result = 75
try {
    $i = [System.Diagnostics.ProcessStartInfo]::new()
    $i.FileName = 'CHILD_EXE'
    $i.Arguments = '/d /c exit 42'
    $i.UseShellExecute = $false
    $i.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($i)
    if ($null -ne $p -and $p.WaitForExit(5000) -and $p.ExitCode -eq 42) { $result = 72 }
} catch {
    $e = $_.Exception
    while ($null -ne $e) {
        if ($e -is [System.ComponentModel.Win32Exception]) {
            if ($e.NativeErrorCode -eq 5 -or $e.NativeErrorCode -eq 1816) { $result = 73 }
            else { $result = 74 }
            break
        }
        $e = $e.InnerException
    }
} finally { if ($null -ne $p) { $p.Dispose() } }
exit $result
""".replace("CHILD_EXE", child_path)
    try:
        hrcheck(create_profile(name, "BlaugranaAI Job probe", "Disposable Phase 1D", None, 0, C.byref(sid)), "CreateAppContainerProfile")
        profile = True
        if not sid.value:
            raise RuntimeError("Missing AppContainer SID")
        print("[PASS] Temporary AppContainer profile created")
        if trial("Startup control", "exit 71", 1) != 71:
            raise RuntimeError("Startup marker mismatch")
        print("[PASS] Startup control")
        control = trial("Process-limit positive control", spawn, 2)
        if control != 72:
            raise RuntimeError(f"Two-process control failed, marker {control}; spawn restriction inconclusive")
        print("[PASS] Two-process control: harmless child ran")
        result = trial("Single-process limit", spawn, 1)
        if result != 73:
            raise RuntimeError(f"Expected spawn denial marker 73, got {result}; no pass")
        print("[PASS] Single-process limit: direct child spawn denied")
        sleep = "[System.Threading.Thread]::Sleep(60000); exit 88"
        trial("Deadline termination", sleep, 1, "deadline")
        trial("Kill-on-close", sleep, 1, "close")
    finally:
        errors = []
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
    print("PHASE 1D LIMITED PASS — job membership, limit readback, direct child spawn denial, deadline and kill-on-close tested; memory exhaustion and production runtime NOT tested.")


if __name__ == "__main__":
    try:
        run()
    except (OSError, RuntimeError) as exc:
        print(f"PHASE 1D FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
