"""Phase 6D: frozen experimental classifier and unseen-gallery preview, Windows x64 only.

Reuses the verified Phase 4C no-capability AppContainer / Job Object launch.
No live network, wallpaper changes or executable model serialization.
"""
import argparse
import ctypes as C
from ctypes import wintypes as W
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import uuid

from .sanitizer_probe import (P, SIZE_T, FLAGS, MIB, BASIC_LIMIT, IO_COUNTERS,
    EXTENDED_LIMIT, SECURITY_CAPABILITIES, STARTUPINFO, STARTUPINFOEX,
    PROCESS_INFORMATION, bind, check, hrcheck, stage_runtime, bounded_read)
from .ml_pinned_stage import (ordinary, read_manifest, stage_wheels, stage_model, MODEL_SHA, DIM)
from ..ml_dataset import training_metadata
from ..ml_classifier import (load_run, verify_training_dataset, verify_parameters,
    export_classifier, find_classifier, stage_unseen, preview_report, write_new_json, feature_rows,
    validate_published_preview)
from .canonical_bmp import MAX_BMP_BYTES
from . import policy

FIT_WORKER_SHA = "b392e317e5e7092a47e6fc221b2c5c8cc828461656fd7ffaf85d6ed1bdc26e56"
PREVIEW_WORKER_SHA = "99c242cdd087f7a52365a451a412af60e019eb08fa154a8412f1c45dc42f05fc"
BMP_VALIDATOR_SHA = "a4b7e9b78496fdcc096278c7f37d24c3460b0e8ffd5d01fa12b4af1194d45c8d"

def run(mode,run_id,max_galleries=10,local_batches=None,*,gallery_images=None):
    if policy.LIVE_NETWORK_ENABLED or policy.WALLPAPER_ENABLED:
        raise RuntimeError("Deployment gates must stay disabled")
    if os.name != "nt" or C.sizeof(P) != 8:
        raise RuntimeError("64-bit Windows required")
    if (C.sizeof(BASIC_LIMIT), C.sizeof(IO_COUNTERS), C.sizeof(EXTENDED_LIMIT)) != (64, 48, 144):
        raise RuntimeError("Unexpected Win64 Job Object structure layout")
    if mode not in ("fit","preview","gallery-preview"):
        raise ValueError("Invalid mode")
    if (mode=="gallery-preview") != (gallery_images is not None):
        raise ValueError("Gallery images require the full-gallery inference mode")
    project = Path(__file__).resolve().parents[3]
    data_dir = project / "data"
    dataset_parent = data_dir / "dataset" / "batches"
    run_data = load_run(data_dir / "ml_runs",run_id)
    dataset_report = verify_training_dataset(dataset_parent,run_data,exact=(mode=="fit"))
    print(f"[PASS] Verified Phase 6C run {run_id}; {len(run_data.rows)} training vectors",flush=True)
    if mode in ("preview","gallery-preview"):
        classifier_id, document = find_classifier(data_dir / "ml_classifiers",run_data)
        print(f"[PASS] Frozen review-only classifier {classifier_id}",flush=True)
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
    name = "BlaugranaAI.MLFinal." + uuid.uuid4().hex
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
    exe = worker = None

    def trial(label, task, deadline_ms, extra=()):
        process_mib = 3072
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
            result = wait(pi.hProcess, deadline_ms)
            if result == 0x102:
                check(terminate_job(job, 91), "TerminateJobObject (deadline)")
                if wait(pi.hProcess, 5000) != 0:
                    raise RuntimeError("Timed-out job termination unconfirmed")
                raise RuntimeError(f"Child exceeded {deadline_ms//1000}-second deadline")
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
        hrcheck(create_profile(name, "BlaugranaAI ML final", "Disposable Phase 6D", None, 0,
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
        phase = project / "phase6a"
        ordinary(phase, True)
        manifest = read_manifest(phase / "ml-wheel-manifest.json")
        readonly = fixture / "readonly"
        (readonly / "hf-cache").mkdir()
        if mode=="fit":
            count=len(run_data.rows)
            meta=training_metadata(run_data.rows)
            (readonly / "features.f32").write_bytes(run_data.features)
            (readonly / "groups.bin").write_bytes(meta)
            output_name="parameters.bin"
            worker_name="ml_final_fit_worker.py"
            worker_digest=FIT_WORKER_SHA
        else:
            if mode=="gallery-preview":
                from ..gallery_pipeline import stage_gallery_inputs
                rows=stage_gallery_inputs(gallery_images,readonly/"images")
            else:
                rows=stage_unseen(data_dir/"review",dataset_parent,dataset_report,run_data,
                                  readonly/"images",max_galleries,local_batches=local_batches)
            count=len(rows)
            if not count:
                print("No eligible photos remain in the selected review batches. Prepare fresh, nonduplicate photos and do not label them first.")
                return
            output_name="features.f32"
            worker_name="ml_preview_worker.py"
            worker_digest=PREVIEW_WORKER_SHA
        stage_runtime(fixture / "runtime")
        stage_wheels(phase / "wheelhouse",manifest,fixture / "runtime" / "packages")
        (fixture / "runtime" / "python313._pth").write_text("Lib\nDLLs\npackages\n",encoding="ascii")
        if mode in ("preview","gallery-preview"):
            bmp_source=bounded_read(Path(__file__).with_name("canonical_bmp.py"),65536)
            if hashlib.sha256(bmp_source).hexdigest()!=BMP_VALIDATOR_SHA:
                raise RuntimeError("Canonical BMP validator source hash mismatch")
            with (fixture/"runtime"/"Lib"/"canonical_bmp.py").open("xb") as file:
                file.write(bmp_source)
            (readonly/"model").mkdir()
            ordinary(project/"models",True)
            staged_model=readonly/"model"/"model.safetensors"
            stage_model(project/"models"/"dinov2-small"/"model.safetensors",staged_model)
        env_vars.update({
            "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1", "HF_HUB_DISABLE_TELEMETRY": "1",
            "HF_HUB_DISABLE_XET": "1", "HF_HUB_DISABLE_IMPLICIT_TOKEN": "1",
            "HF_HOME": str(readonly / "hf-cache"),
            "TOKENIZERS_PARALLELISM": "false", "CUDA_VISIBLE_DEVICES": "",
            "OMP_NUM_THREADS": "2", "MKL_NUM_THREADS": "2", "OPENBLAS_NUM_THREADS": "2",
            "JOBLIB_MULTIPROCESSING": "0",
            "TEMP": str(readonly), "TMP": str(readonly), "PYTORCH_NVML_BASED_CUDA_CHECK": "0",
        })
        env = C.create_unicode_buffer("\0".join(f"{key}={env_vars[key]}" for key in sorted(env_vars, key=str.casefold)) + "\0")
        for filename in ("diagnostic.txt",output_name):
            p = fixture / "outputs" / filename
            p.touch(exist_ok=False)
            acl(p,"0x12019f")
        exe = fixture / "runtime" / "python.exe"
        worker = fixture / "worker.py"
        data = bounded_read(Path(__file__).with_name(worker_name), 65536)
        if hashlib.sha256(data).hexdigest() != worker_digest:
            raise RuntimeError("ML worker source hash mismatch")
        worker.write_bytes(data)
        def expect(label, task, deadline_ms):
            try:
                result = trial(label, task, deadline_ms, (count,))
                if result != 71:
                    raise RuntimeError(f"Worker exit {result:#x}")
            except Exception as exc:
                detail = repr(bounded_read(fixture / "outputs" / "diagnostic.txt", 8192).decode("utf-8", errors="replace")[:1000])
                raise RuntimeError(f"{label}: {exc}; {detail}") from exc

        if mode=="fit":
            expect(f"Final review-only SVM fit ({count} images; 120-second deadline)","fit",120000)
            blob=bounded_read(fixture/"outputs"/output_name,(DIM+1+count)*8)
            coef,intercept,fit_scores=verify_parameters(blob,run_data.features,count)
            if (bounded_read(readonly/"features.f32",count*DIM*4)!=run_data.features
                or bounded_read(readonly/"groups.bin",len(meta))!=meta):
                raise RuntimeError("Protected training input changed")
            print("[PASS] Parent reproduced all fitted decision margins from 384 numeric weights and intercept",flush=True)
        else:
            expect(f"Offline feature extraction ({count} images; 300-second deadline)","features",300000)
            feature_blob=bounded_read(fixture/"outputs"/output_name,count*DIM*4)
            # Validate the feature rows before accepting any scores.
            for _ in feature_rows(feature_blob,count):
                pass
            with staged_model.open("rb") as handle:
                if hashlib.file_digest(handle,"sha256").hexdigest()!=MODEL_SHA:
                    raise RuntimeError("Staged model changed")
            for row in rows:
                blob=bounded_read(readonly/"images"/f"{row['index']:04d}.bmp",MAX_BMP_BYTES)
                if hashlib.sha256(blob).hexdigest()!=row["bmp_sha256"]:
                    raise RuntimeError("Staged image integrity mismatch")
            if {p.name for p in (readonly/"images").iterdir()}!={f"{i:04d}.bmp" for i in range(count)}:
                raise RuntimeError("Unexpected staged image entries")
            result=preview_report(classifier_id,document,rows,feature_blob)
            print("[PASS] Parent computed margins with frozen numeric classifier; model and images intact",flush=True)
        if ((readonly/"input.txt").read_bytes()!=b"public fixture"
            or (fixture/"private"/"private.txt").read_bytes()!=b"private fixture"
            or {p.name for p in (fixture/"outputs").iterdir()}!={"diagnostic.txt",output_name}):
            raise RuntimeError("Protected fixture or output inventory changed")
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
    # Full-gallery inference returns checked numeric scores to its controller only.
    if mode=="gallery-preview":
        return result
    # Persist only after confirmed worker/profile cleanup.
    if mode=="fit":
        artifact_id,path=export_classifier(data_dir/"ml_classifiers",run_data,coef,intercept)
        print(f"Classifier: {artifact_id}")
        print(f"Saved numeric-only classifier: {path}")
        print("Review margin 0.25; provisional candidate margin 0.50. Margins are not probabilities.")
        print("PHASE 6D FIT PASS — review-only frozen classifier. In-sample score parity is NOT independent accuracy.")
    else:
        artifact_id,path=write_new_json(data_dir/"ml_previews","preview",result)
        print(f"Preview report: {path}")
        print(f"Candidates: {sum(x['tier']=='candidate' for x in result['ranked'])}; "
              f"borderline: {sum(x['tier']=='borderline' for x in result['ranked'])}; "
              f"reject: {sum(x['tier']=='reject' for x in result['ranked'])}")
        for row in result["ranked"]:
            print(f"{row['group']} photo {row['photo']:02d} | {row['width']}x{row['height']} | margin {row['margin']:+.4f} | {row['tier']}")
        print("PHASE 6D PREVIEW PASS — review-only results; no labels guessed, network requests or wallpaper changes.")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="mode",required=True)
    p=sub.add_parser("fit"); p.add_argument("--run",required=True)
    p=sub.add_parser("preview"); p.add_argument("--run",required=True)
    p.add_argument("--galleries",type=int,choices=range(1,11),default=10)
    p.add_argument("--local-batch",nargs="+",metavar="ID",help="Score only these explicit local-test-* batches (1–10), instead of automatic gallery selection")
    p=sub.add_parser("validate-preview"); p.add_argument("--run",required=True)
    p.add_argument("--preview",required=True)
    args=parser.parse_args()
    if args.mode=="validate-preview":
        if policy.LIVE_NETWORK_ENABLED or policy.WALLPAPER_ENABLED:
            raise RuntimeError("Deployment gates must stay disabled")
        validate_published_preview(Path(__file__).resolve().parents[3],args.run,args.preview)
    else:
        run(args.mode,args.run,getattr(args,"galleries",10),getattr(args,"local_batch",None))


if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        print(f"PHASE 6D FAIL: {exc}",file=sys.stderr)
        sys.exit(1)
