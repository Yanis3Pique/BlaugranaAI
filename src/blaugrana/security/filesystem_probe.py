"""BlaugranaAI Phase 1B: disposable Windows filesystem isolation probe.

Only fixed file-copy commands against freshly generated synthetic fixtures.
ACL changes apply exclusively to the new temporary fixture tree.
No network, third-party dependencies, elevation or real project file access.
Not a production sandbox launcher or a comprehensive isolation audit.
"""
import ctypes as C
import os
import sys
import uuid
import re
import shutil
import tempfile
from pathlib import Path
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

    current_process = bind(k, "GetCurrentProcess", W.HANDLE)
    sid_to_string = bind(a, "ConvertSidToStringSidW", W.BOOL, P, C.POINTER(P))
    local_free = bind(k, "LocalFree", P, P)
    convert_sd = bind(a, "ConvertStringSecurityDescriptorToSecurityDescriptorW", W.BOOL,
        W.LPCWSTR, W.DWORD, C.POINTER(P), C.POINTER(W.DWORD))
    set_security = bind(a, "SetFileSecurityW", W.BOOL, W.LPCWSTR, W.DWORD, P)

    def sid_string(sid_pointer):
        ptr = P()
        check(sid_to_string(sid_pointer, C.byref(ptr)), "ConvertSidToStringSidW")
        try:
            value = C.wstring_at(ptr)
            if not re.fullmatch(r"S-1-(?:[0-9]+-)*[0-9]+", value):
                raise RuntimeError("Unexpected SID format")
            return value
        finally:
            if local_free(ptr):
                raise RuntimeError("LocalFree(SID string) failed")

    def apply_acl(path, user_sid, app_sid, rights=None):
        # Protected DACL: no inherited grants. Parent user, SYSTEM, admins.
        # AppContainer gets only the explicitly selected rights, if any.
        inherit = "OICI" if path.is_dir() else ""
        sddl = "D:P" + "".join(f"(A;{inherit};FA;;;{who})"
                                  for who in ("SY", "BA", user_sid))
        if rights is not None:
            sddl += f"(A;{inherit};{rights};;;{app_sid})"
        sd = P()
        check(convert_sd(sddl, 1, C.byref(sd), None), "ConvertStringSecurityDescriptor")
        try:
            check(set_security(str(path), 0x80000004, sd), "SetFileSecurityW (fixture only)")
        finally:
            if local_free(sd):
                raise RuntimeError("LocalFree(security descriptor) failed")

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
    attrs = None
    attrs_ready = False
    profile_created = False
    cleanup_errors = []
    fixture = None
    parent_token = W.HANDLE()
    try:
        hrcheck(create_profile(name, "BlaugranaAI temporary probe", "Phase 1B", None, 0,
                               C.byref(sid)), "CreateAppContainerProfile")
        profile_created = True
        if not sid.value:
            raise RuntimeError("Missing AppContainer SID")
        print("[PASS] Temporary AppContainer profile created")
        check(open_token(current_process(), 0x0008, C.byref(parent_token)), "OpenProcessToken(parent)")
        user_info = token_info(parent_token, 1)  # TOKEN_USER begins with SID pointer.
        user_sid = sid_string(P.from_buffer_copy(user_info))
        app_sid = sid_string(sid)
        local_appdata = os.environ.get("LOCALAPPDATA")
        if not local_appdata or not os.path.isabs(local_appdata) or "\0" in local_appdata:
            raise RuntimeError("Missing or invalid LOCALAPPDATA")
        fixture = Path(tempfile.mkdtemp(prefix="BlaugranaAI-fs-", dir=local_appdata))
        print(f"[INFO] Temporary fixture directory: {fixture}")
        read_only = fixture / "readonly"
        writable = fixture / "writable"
        private = fixture / "private"
        app = fixture / "fake_application"
        for directory_path in (read_only, writable, private, app):
            directory_path.mkdir()
        source = read_only / "input.txt"
        secret = private / "private.txt"
        protected = app / "fake_code.txt"
        denied_new = private / "new.txt"
        readback = writable / "readback.txt"
        new_output = writable / "second.txt"
        secret_copy = writable / "private_copy.txt"
        public_bytes = b"BlaugranaAI synthetic public input\r\n"
        private_bytes = b"BlaugranaAI synthetic private fixture\r\n"
        code_bytes = b"BlaugranaAI synthetic code fixture\r\n"
        for path, content in ((source, public_bytes), (secret, private_bytes), (protected, code_bytes)):
            path.write_bytes(content)
        # File generic read/execute = 0x1200a9. Modify = 0x1301bf.
        # Only the disposable writable directory receives modify access.
        for path, rights in ((fixture, "0x1200a9"), (read_only, "0x1200a9"),
                             (writable, "0x1301bf"), (private, None), (app, "0x1200a9"),
                             (source, "0x1200a9"), (secret, None), (protected, "0x1200a9")):
            apply_acl(path, user_sid, app_sid, rights)
        # Confirm fixture source contents and ordinary parent write access before tests.
        for path, content in ((source, public_bytes), (secret, private_bytes), (protected, code_bytes)):
            if path.read_bytes() != content:
                raise RuntimeError("Fixture readback failed")
            with path.open("r+b") as f:
                if f.write(content) != len(content):
                    raise RuntimeError("Fixture control write failed")
        for path in (readback, new_output, secret_copy, denied_new):
            with path.open("xb") as f:
                f.write(b"control")
            path.unlink()
        print("[PASS] Disposable ACL fixtures and parent controls prepared")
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
        def copy_in_container(source, destination):
            pi = PROCESS_INFORMATION()
            token = W.HANDLE()
            try:
                si = STARTUPINFOEX()
                si.StartupInfo.cb = C.sizeof(si)
                si.lpAttributeList = C.cast(attrs, P)
                sysdir = directory(system_dir)
                windir = directory(windows_dir)
                exe = os.path.join(sysdir, "cmd.exe")
                # No shell input from the web or CLI. Paths are generated fixtures.
                # Reject all cmd expansion/control characters in the full paths.
                for path in (source, destination):
                    if any(ch in str(path) for ch in '\x00\r\n"%!^&|<>'):
                        raise RuntimeError("Unsupported shell character in fixture path")
                command = f'copy /b /y "{source}" "{destination}" && exit /b 0 || exit /b 37'
                cmd = C.create_unicode_buffer(f'"{exe}" /d /q /v:off /c {command}')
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
                flags = 0x00080000 | 0x00000004 | 0x08000000 | 0x00000400
                check(create_process(exe, cmd, None, None, False, flags, C.cast(env, P), sysdir,
                    C.byref(si.StartupInfo), C.byref(pi)), "CreateProcessW (suspended)")
                check(open_token(pi.hProcess, 0x0008, C.byref(token)), "OpenProcessToken")
                if dword_value(token_info(token, 29)) != 1:
                    raise RuntimeError("Child token is not AppContainer; refusing execution")
                sid_buf = token_info(token, 31)
                actual_sid = P.from_buffer_copy(sid_buf)
                if not actual_sid.value or not equal_sid(actual_sid, sid):
                    raise RuntimeError("AppContainer SID mismatch; refusing execution")
                count = dword_value(token_info(token, 30))
                if count != 0:
                    raise RuntimeError(f"Unexpected capability count {count}; refusing execution")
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
                if resume(pi.hThread) != 1:
                    raise RuntimeError("ResumeThread failed or unexpected suspend count")
                result = wait(pi.hProcess, 10000)
                if result != 0:
                    raise RuntimeError(f"Child did not exit normally; wait result 0x{result:08X}")
                code = W.DWORD()
                check(get_exit(pi.hProcess, C.byref(code)), "GetExitCodeProcess")
                return code.value
            finally:
                errors = []
                if pi.hProcess and wait(pi.hProcess, 0) != 0:
                    if not terminate(pi.hProcess, 1) and wait(pi.hProcess, 0) != 0:
                        errors.append("Could not terminate child")
                    if wait(pi.hProcess, 5000) != 0:
                        errors.append("Could not confirm child termination")
                for handle in (token, pi.hThread, pi.hProcess):
                    if handle and not close(handle):
                        errors.append("CloseHandle failed")
                if errors:
                    raise RuntimeError("Child cleanup failed: " + "; ".join(errors))

        def expect_copy(src, dst, allowed, label, expected_bytes=None):
            code = copy_in_container(src, dst)
            wanted = 0 if allowed else 37
            if code != wanted:
                raise RuntimeError(f"{label}: expected exit {wanted}, got {code}")
            if allowed and dst.read_bytes() != expected_bytes:
                raise RuntimeError(f"{label}: destination bytes mismatch")
            print(f"[PASS] {label}")

        expect_copy(source, readback, True, "Authorized read and write", public_bytes)
        expect_copy(readback, new_output, True, "Read worker output and create another file", public_bytes)
        expect_copy(secret, secret_copy, False, "Unauthorized read blocked")
        if secret_copy.exists():
            raise RuntimeError("Unauthorized copy created an unexpected output file")
        expect_copy(source, denied_new, False, "Unauthorized directory write blocked")
        if denied_new.exists():
            raise RuntimeError("Unauthorized destination was created")
        overwrite_bytes = b"different overwrite test content\r\n"
        new_output.write_bytes(overwrite_bytes)
        expect_copy(new_output, readback, True, "Authorized overwrite", overwrite_bytes)
        expect_copy(new_output, source, False, "Read-only input overwrite blocked")
        if source.read_bytes() != public_bytes:
            raise RuntimeError("Read-only fixture was modified")
        expect_copy(new_output, protected, False, "Protected fake application overwrite blocked")
        if protected.read_bytes() != code_bytes or secret.read_bytes() != private_bytes:
            raise RuntimeError("Protected fixtures were modified")
        print("[PASS] Parent verified output bytes and protected fixture integrity")
    finally:
        if parent_token and not close(parent_token):
            cleanup_errors.append("CloseHandle(parent token) failed")
        if fixture is not None:
            try:
                shutil.rmtree(fixture)
                print("[PASS] Disposable fixture directory deleted")
            except OSError as exc:
                cleanup_errors.append(f"Fixture cleanup failed: {fixture}: {exc}")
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
    print("PHASE 1B PASS — fixed file-copy tests only; network and full isolation NOT tested.")


if __name__ == "__main__":
    try:
        run()
    except (OSError, RuntimeError) as exc:
        print(f"PHASE 1B FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
