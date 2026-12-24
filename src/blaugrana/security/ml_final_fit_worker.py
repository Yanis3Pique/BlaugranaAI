"""Fit fixed balanced linear SVM in the no-capability AppContainer."""
import os
import struct
import sys
from pathlib import Path

root=Path(__file__).parent
readonly=root/"readonly"
out=root/"outputs"
packages=root/"runtime"/"packages"
DIM=384
MAX_IMAGES=256


def note(message):
    (out/"diagnostic.txt").write_text(message[:1000],encoding="ascii",errors="backslashreplace")


def check_package(package,version):
    if (getattr(package,"__version__",None)!=version
        or not Path(package.__file__).resolve().is_relative_to(packages.resolve())):
        raise RuntimeError("Unexpected package version or origin: "+package.__name__)


def fit(count):
    note("Importing pinned classifier runtime")
    import numpy as np
    import scipy
    import sklearn
    import warnings
    from sklearn.exceptions import ConvergenceWarning
    from sklearn.svm import LinearSVC
    warnings.filterwarnings("error",category=ConvergenceWarning)
    for package,version in ((np,"2.5.5"),(scipy,"1.18.1"),(sklearn,"1.10.0")):
        check_package(package,version)
    with (readonly/"features.f32").open("rb") as file:
        data=file.read(count*DIM*4+1)
    if len(data)!=count*DIM*4:
        raise RuntimeError("Feature input size mismatch")
    X=np.frombuffer(data,dtype="<f4").reshape(count,DIM).astype(np.float64)
    if not np.isfinite(X).all() or not np.allclose(np.linalg.norm(X,axis=1),1.0,atol=1e-4,rtol=0):
        raise RuntimeError("Invalid features")
    with (readonly/"groups.bin").open("rb") as file:
        data=file.read(count*3+1)
    if len(data)!=count*3:
        raise RuntimeError("Training metadata size mismatch")
    raw=struct.unpack(f"<{count}B{count}H",data)
    y=np.array(raw[:count],dtype=np.int64)
    groups=np.array(raw[count:],dtype=np.int64)
    if set(y.tolist())!={0,1} or any(len(set(groups[y==label].tolist()))<2 for label in (0,1)):
        raise RuntimeError("Insufficient independent groups")
    note(f"Fitting frozen balanced LinearSVC on {count} vectors")
    model=LinearSVC(C=1.0,class_weight="balanced",dual="auto",max_iter=10000,random_state=0)
    model.fit(X,y)
    if list(model.classes_)!=[0,1] or model.coef_.shape!=(1,DIM) or model.intercept_.shape!=(1,):
        raise RuntimeError("Unexpected trained coefficients or class order")
    scores=model.decision_function(X)
    values=model.coef_.flatten().tolist()+model.intercept_.tolist()+scores.tolist()
    if not np.isfinite(values).all() or len(values)!=DIM+1+count:
        raise RuntimeError("Invalid fit output")
    (out/"parameters.bin").write_bytes(struct.pack(f"<{len(values)}d",*values))
    note("Fit complete; numeric parameters only")
    return 71


def run():
    expected=[os.path.normcase(str(root/"runtime"/n)) for n in ("Lib","DLLs","packages")]
    if ([os.path.normcase(os.path.abspath(p)) for p in sys.path]!=expected
        or not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode)
        or "site" in sys.modules):
        raise RuntimeError("Unexpected import paths or flags")
    if len(sys.argv)!=3 or sys.argv[1]!="fit":
        return 99
    count=int(sys.argv[2])
    if not 2<=count<=MAX_IMAGES:
        return 99
    return fit(count)


if __name__=="__main__":
    try:
        code=run()
    except Exception as exc:
        try:
            prior=(out/"diagnostic.txt").read_text(encoding="ascii")[:300]
            note(prior+": "+repr(exc)[:650])
        except Exception:
            pass
        code=98
    sys.exit(code)
