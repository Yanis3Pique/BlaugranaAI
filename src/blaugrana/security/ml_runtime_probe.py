"""Phase 6B: synthetic DINOv2 runtime probe, Windows x64 only.

Reuses the verified Phase 4C no-capability AppContainer / Job Object launch.
No live network, real-image input, training, scheduling or wallpaper changes.
"""
import ctypes as C
from ctypes import wintypes as W
import hashlib
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import uuid

from .sanitizer_probe import (P, SIZE_T, FLAGS, MIB, BASIC_LIMIT, IO_COUNTERS,
    EXTENDED_LIMIT, SECURITY_CAPABILITIES, STARTUPINFO, STARTUPINFOEX,
    PROCESS_INFORMATION, bind, check, hrcheck, stage_runtime, bounded_read)
from .ml_pinned_stage import (ordinary, read_manifest, stage_wheels, stage_model,
    validate_embeddings, MODEL_SHA)

WORKER_SHA = "792b27525ecccbea0b83d40db51f1c07e2b31ce9a3448a26d87dadb5a7adc266"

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
    name = "BlaugranaAI.MLProbe." + uuid.uuid4().hex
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

    def trial(label, task, process_mib=3072, extra=()):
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
            limits.JobMemoryLimit = 4096 * MIB
            check(set_job(job, 9, C.byref(limits), C.sizeof(limits)), "SetInformationJobObject")
            actual = EXTENDED_LIMIT()
            check(query_job(job, 9, C.byref(actual), C.sizeof(actual), None), "QueryInformationJobObject")
            if (actual.BasicLimitInformation.LimitFlags != FLAGS or
                actual.BasicLimitInformation.ActiveProcessLimit != max_processes or
                actual.ProcessMemoryLimit != process_mib * MIB or actual.JobMemoryLimit != 4096 * MIB):
                raise RuntimeError("Job limit readback mismatch")
            print(f"[PASS] Job limit readback: processes={max_processes}, process commit={process_mib} MiB, job commit=4096 MiB, kill-on-close")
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
            result = wait(pi.hProcess, 150000)
            if result == 0x102:
                check(terminate_job(job, 91), "TerminateJobObject (deadline)")
                if wait(pi.hProcess, 5000) != 0:
                    raise RuntimeError("Timed-out job termination unconfirmed")
                raise RuntimeError("Child exceeded 150-second deadline")
            if result != 0:
                raise RuntimeError(f"Unexpected wait result: {result:#x}")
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
        hrcheck(create_profile(name, "BlaugranaAI ML probe", "Disposable Phase 6B", None, 0,
                               C.byref(sid)), "CreateAppContainerProfile")
        profile = True
        if not sid.value:
            raise RuntimeError("Missing AppContainer SID")
        print("[PASS] Temporary AppContainer profile created")
        check(open_token(current_process(), 0x0008, C.byref(parent_token)), "OpenProcessToken(parent)")
        user_info = token_info(parent_token, 1)
        user_sid = sid_string(P.from_buffer_copy(user_info))
        app_sid = sid_string(sid)
        fixture = Path(tempfile.mkdtemp(prefix="BlaugranaAI-ml-", dir=local))
        print(f"[INFO] Temporary fixture directory: {fixture}", flush=True)
        # Set inheritable ACLs before creating any files. No real installation ACLs are changed.
        acl(fixture, "0x1200a9")
        for name_dir, rights in (("readonly", "0x1200a9"), ("outputs", "0x1200a9"), ("private", None)):
            path = fixture / name_dir
            path.mkdir()
            acl(path, rights)
        (fixture / "readonly" / "input.txt").write_bytes(b"public fixture")
        (fixture / "private" / "private.txt").write_bytes(b"private fixture")
        project = Path(__file__).resolve().parents[3]
        phase = project / "phase6a"
        ordinary(phase, True)
        manifest = read_manifest(phase / "ml-wheel-manifest.json")
        stage_runtime(fixture / "runtime")
        stage_wheels(phase / "wheelhouse", manifest, fixture / "runtime" / "packages")
        # No import site or .pth execution; package directory follows standard library.
        (fixture / "runtime" / "python313._pth").write_text("Lib\nDLLs\npackages\n", encoding="ascii")
        readonly = fixture / "readonly"
        (readonly / "model").mkdir()
        (readonly / "hf-cache").mkdir()
        ordinary(project / "models", True)
        staged_model = readonly / "model" / "model.safetensors"
        stage_model(project / "models" / "dinov2-small" / "model.safetensors", staged_model)
        env_vars.update({
            "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1", "HF_HUB_DISABLE_TELEMETRY": "1",
            "HF_HUB_DISABLE_XET": "1", "HF_HUB_DISABLE_IMPLICIT_TOKEN": "1",
            "HF_HOME": str(readonly / "hf-cache"),
            "TOKENIZERS_PARALLELISM": "false", "CUDA_VISIBLE_DEVICES": "",
            "OMP_NUM_THREADS": "2", "MKL_NUM_THREADS": "2",
            "TEMP": str(readonly), "TMP": str(readonly), "PYTORCH_NVML_BASED_CUDA_CHECK": "0",
        })
        env = C.create_unicode_buffer("\0".join(f"{key}={env_vars[key]}" for key in sorted(env_vars, key=str.casefold)) + "\0")
        for filename in ("diagnostic.txt", "embeddings.bin"):
            p = fixture / "outputs" / filename
            p.touch(exist_ok=False)
            acl(p, "0x12019f")  # read/write data, no delete or ACL modification
        exe = fixture / "runtime" / "python.exe"
        worker = fixture / "worker.py"
        data = bounded_read(Path(__file__).with_name("ml_probe_worker.py"), 65536)
        if hashlib.sha256(data).hexdigest() != WORKER_SHA:
            raise RuntimeError("ML worker source hash mismatch")
        worker.write_bytes(data)
        def expect(label, task, wanted, process_mib=3072, extra=()):
            result = trial(label, task, process_mib, extra)
            if result not in wanted:
                diag = fixture / "outputs" / "diagnostic.txt"
                detail = repr(bounded_read(diag, 8192).decode("utf-8", errors="replace")[:1000])
                raise RuntimeError(f"{label}: expected {wanted}, got {result:#x}; {detail}")
            return result
        expect("Synthetic offline DINOv2 inference", "infer", (71,))
        repeat, difference = validate_embeddings(bounded_read(fixture / "outputs" / "embeddings.bin", 4608))
        print(f"[PASS] Parent verified three 384-dimensional finite, unit-norm vectors; repeat L2={repeat:.8f}, distinct L2={difference:.5f}")
        with staged_model.open("rb") as handle:
            if hashlib.file_digest(handle, "sha256").hexdigest() != MODEL_SHA:
                raise RuntimeError("Staged model changed")
        if ((fixture / "readonly" / "input.txt").read_bytes() != b"public fixture" or
            (fixture / "private" / "private.txt").read_bytes() != b"private fixture" or
            (fixture / "private" / "new.txt").exists() or (fixture / "runtime" / "new.txt").exists() or
            (fixture / "outputs" / "unapproved.txt").exists()):
            raise RuntimeError("Parent fixture validation failed")
        print("[PASS] Fixed ACL checks and protected fixture/model integrity")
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
            print(f"[PASS] ML worker loopback non-connectivity; marker {result} (73=denial, 76=timeout)")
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
    print("PHASE 6B LIMITED PASS — pinned CPU DINOv2 synthetic embeddings, verified sandbox launch, fixed ACL and IPv4 loopback tests. Dataset inference and production deployment NOT enabled.")


if __name__ == "__main__":
    try:
        run()
    except Exception as exc:
        print(f"PHASE 6B FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
