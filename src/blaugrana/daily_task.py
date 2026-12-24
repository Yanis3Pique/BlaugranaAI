"""Task Scheduler entry point: retain one bounded local execution log."""
from contextlib import redirect_stdout, redirect_stderr
from datetime import datetime
import os
from pathlib import Path
import sys
import tempfile

from . import daily_apply
from .dataset import directory, read_regular
from .gallery_input import require

MAX_LOG = 1024*1024
LOG_NAME = "latest-task.log"


class BoundedLog:
    def __init__(self):
        self.data = bytearray()
        self.truncated = False

    def write(self,text):
        raw = text.encode("utf-8",errors="backslashreplace")
        left = MAX_LOG-128-len(self.data)
        if len(raw)>left:
            self.data.extend(raw[:max(0,left)])
            self.truncated = True
        else:
            self.data.extend(raw)
        return len(text)

    def flush(self):
        pass

    def result(self,code):
        if self.truncated:
            self.data.extend(b"\n[LOG TRUNCATED]\n")
        self.data.extend(f"\nExit code: {code}\n".encode("ascii"))
        return bytes(self.data)


def save_log(parent,blob):
    parent = directory(parent)
    path = parent/LOG_NAME
    require(type(blob) is bytes and 0<len(blob)<=MAX_LOG,"Invalid task log size")
    if os.path.lexists(path):
        read_regular(path,MAX_LOG)
    fd,tmp = tempfile.mkstemp(prefix=".task-log-",suffix=".tmp",dir=parent)
    try:
        with os.fdopen(fd,"wb") as file:
            file.write(blob); file.flush(); os.fsync(file.fileno())
        os.replace(tmp,path)
    except BaseException:
        if os.path.lexists(tmp): os.unlink(tmp)
        raise
    require(read_regular(path,MAX_LOG)==blob,"Task log readback mismatch")


def main():
    project=directory(Path(__file__).absolute().parents[2])
    daily_apply.native_api(project)
    parent=directory(project/"data"/"daily_preview",create=True)
    if os.path.lexists(parent/LOG_NAME):
        read_regular(parent/LOG_NAME,MAX_LOG)
    log=BoundedLog()
    code=1
    try:
        with redirect_stdout(log),redirect_stderr(log):
            print("BlaugranaAI scheduled run:",datetime.now().astimezone().isoformat())
            try:
                code=daily_apply.cli(sys.argv[1:])
            except SystemExit as exc:
                code=exc.code if type(exc.code) is int else 1
            print("Finished:",datetime.now().astimezone().isoformat())
    finally:
        save_log(parent,log.result(code))
    return code


if __name__=="__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"Scheduled run stopped: {ascii(str(exc))}",file=sys.stderr)
        sys.exit(1)
