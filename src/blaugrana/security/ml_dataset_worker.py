"""Fixed feature extraction and grouped CV worker; run only in staged AppContainer."""
import os
import struct
import sys
from pathlib import Path

root = Path(__file__).parent
out = root / "outputs"
readonly = root / "readonly"
packages = root / "runtime" / "packages"
MAX_IMAGES = 256
DIM = 384


def note(message):
    (out / "diagnostic.txt").write_text(message[:1000], encoding="ascii", errors="backslashreplace")


def check_package(package, version):
    allowed = (version, version + "+cpu") if package.__name__=="torch" else (version,)
    if getattr(package,"__version__",None) not in allowed:
        raise RuntimeError("Unexpected version: "+package.__name__)
    if not Path(package.__file__).resolve().is_relative_to(packages.resolve()):
        raise RuntimeError("Unexpected package origin: "+package.__name__)


def features(count):
    note("Importing CPU ML runtime")
    import torch
    import numpy as np
    import PIL
    import transformers
    import safetensors
    from PIL import Image
    from transformers import Dinov2Config, Dinov2Model
    from canonical_bmp import validate_bmp, MAX_BMP_BYTES, HEADER_SIZE

    for package, version in ((torch,"2.16.0"),(np,"2.5.5"),(PIL,"13.0.0"),
                             (transformers,"5.27.1"),(safetensors,"0.8.0")):
        check_package(package,version)
    torch.set_num_threads(2)
    torch.set_num_interop_threads(1)
    note("Loading pinned DINOv2-S/14 safetensors on CPU")
    config = Dinov2Config(hidden_size=384, num_hidden_layers=12,
                          num_attention_heads=6, image_size=518, patch_size=14,
                          num_channels=3, mlp_ratio=4, hidden_act="gelu",
                          layer_norm_eps=1e-6, layerscale_value=1.0,
                          qkv_bias=True, use_swiglu_ffn=False,
                          hidden_dropout_prob=0.0, attention_probs_dropout_prob=0.0,
                          drop_path_rate=0.0)
    model, info = Dinov2Model.from_pretrained(
        str(readonly/"model"), config=config, local_files_only=True,
        use_safetensors=True, dtype=torch.float32, attn_implementation="eager",
        output_loading_info=True,
    )
    if any(info.get(k) for k in ("missing_keys","unexpected_keys","mismatched_keys","error_msgs")):
        raise RuntimeError("Model tensor loading did not fully match: "+repr(info)[:600])
    model = model.to(device="cpu",dtype=torch.float32).eval()
    if any(p.device.type!="cpu" or p.dtype!=torch.float32 for p in model.parameters()):
        raise RuntimeError("Unexpected parameter device or dtype")

    def preprocess(index):
        with (readonly/"images"/f"{index:04d}.bmp").open("rb") as f:
            blob = f.read(MAX_BMP_BYTES+1)
        info = validate_bmp(blob)
        # Parse only the already validated fixed-layout pixel rows, NOT a general decoder.
        raw = np.frombuffer(blob,dtype=np.uint8,offset=HEADER_SIZE).reshape(info.height,info.stride)
        rgb = raw[:,:info.width*3].reshape(info.height,info.width,3)[::-1,:,::-1].copy()
        # Preserve the whole frame and aspect ratio at 224x224; pad with ImageNet mean color.
        if info.width>=info.height:
            size = (224,max(1,(224*info.height+info.width//2)//info.width))
        else:
            size = (max(1,(224*info.width+info.height//2)//info.height),224)
        with Image.fromarray(rgb,mode="RGB") as image, Image.new("RGB",(224,224),(124,116,104)) as canvas:
            resized = image.resize(size,Image.Resampling.BICUBIC)
            canvas.paste(resized,((224-size[0])//2,(224-size[1])//2))
            pixels = np.array(canvas,dtype=np.float32)/255.0
        mean = np.array([0.485,0.456,0.406],dtype=np.float32)
        std = np.array([0.229,0.224,0.225],dtype=np.float32)
        return torch.from_numpy(((pixels-mean)/std).transpose(2,0,1).copy())

    values = []
    with torch.inference_mode():
        for start in range(0,count,4):
            stop = min(count,start+4)
            note(f"Feature extraction: images {start+1}–{stop} of {count}")
            batch = torch.stack([preprocess(i) for i in range(start,stop)])
            value = model(pixel_values=batch).last_hidden_state[:,0,:]
            if value.shape!=(stop-start,DIM) or not torch.isfinite(value).all():
                raise RuntimeError("Unexpected feature shape or value")
            norms = value.norm(dim=1,keepdim=True)
            if not torch.isfinite(norms).all() or (norms<=0).any():
                raise RuntimeError("Invalid feature vector norm")
            values.extend((value/norms).flatten().tolist())
    (out/"features.f32").write_bytes(struct.pack(f"<{count*DIM}f",*values))
    note(f"Feature extraction complete: {count} vectors")
    return 71


def evaluate(count):
    note("Importing classifier runtime")
    import numpy as np
    import scipy
    import sklearn
    import warnings
    from sklearn.exceptions import ConvergenceWarning
    warnings.filterwarnings("error", category=ConvergenceWarning)
    from sklearn.linear_model import LogisticRegression
    from sklearn.svm import LinearSVC
    from sklearn.neighbors import KNeighborsClassifier
    from sklearn.model_selection import LeaveOneGroupOut

    for package,version in ((np,"2.5.5"),(scipy,"1.18.1"),(sklearn,"1.10.0")):
        check_package(package,version)
    with (readonly/"features.f32").open("rb") as f:
        data = f.read(count*DIM*4+1)
    if len(data)!=count*DIM*4:
        raise RuntimeError("Invalid training feature length")
    X = np.frombuffer(data,dtype="<f4").reshape(count,DIM).astype(np.float64)
    if not np.isfinite(X).all() or not np.allclose(np.linalg.norm(X,axis=1),1.0,atol=1e-4,rtol=0):
        raise RuntimeError("Invalid training features")
    with (readonly/"groups.bin").open("rb") as f:
        meta = f.read(count*3+1)
    if len(meta)!=count*3:
        raise RuntimeError("Invalid training metadata length")
    raw = struct.unpack(f"<{count}B{count}H",meta)
    y = np.array(raw[:count],dtype=np.int64)
    groups = np.array(raw[count:],dtype=np.int64)
    if set(y.tolist())!={0,1} or any(len(set(groups[y==label].tolist()))<2 for label in (0,1)):
        raise RuntimeError("Insufficient groups per class")
    scores = np.full((3,count),np.nan,dtype=np.float64)
    visits = np.zeros(count,dtype=np.int64)
    for number,(train,test) in enumerate(LeaveOneGroupOut().split(X,y,groups),1):
        note(f"Grouped classifier evaluation: fold {number}/{len(set(groups.tolist()))}")
        if (set(groups[train]).intersection(groups[test]) or set(y[train].tolist())!={0,1}
                or len(train)<5 or len(test)==0):
            raise RuntimeError("Invalid grouped split")
        visits[test]+=1
        lr = LogisticRegression(class_weight="balanced",solver="lbfgs",max_iter=2000,random_state=0)
        svm = LinearSVC(C=1.0,class_weight="balanced",dual="auto",max_iter=10000,random_state=0)
        knn = KNeighborsClassifier(n_neighbors=5,metric="cosine",weights="distance",n_jobs=1)
        for i,estimator in enumerate((lr,svm,knn)):
            estimator.fit(X[train],y[train])
            if list(estimator.classes_)!=[0,1]:
                raise RuntimeError("Unexpected class order")
            scores[i,test] = estimator.decision_function(X[test]) if i==1 else estimator.predict_proba(X[test])[:,1]
    if not (visits==1).all() or not np.isfinite(scores).all():
        raise RuntimeError("Incomplete OOF score matrix")
    # Fixed array only, never serialize a trained estimator.
    (out/"scores.f64").write_bytes(struct.pack(f"<{3*count}d",*scores.flatten().tolist()))
    note("Grouped CV finished")
    return 71


def run():
    expected = [os.path.normcase(str(root/"runtime"/n)) for n in ("Lib","DLLs","packages")]
    if ([os.path.normcase(os.path.abspath(p)) for p in sys.path]!=expected
        or not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode)
        or "site" in sys.modules):
        raise RuntimeError("Unexpected runtime import paths or flags")
    if len(sys.argv)!=3 or sys.argv[1] not in ("features","evaluate"):
        return 99
    count = int(sys.argv[2])
    if not 2<=count<=MAX_IMAGES:
        return 99
    return features(count) if sys.argv[1]=="features" else evaluate(count)


if __name__=="__main__":
    try:
        code = run()
    except Exception as exc:
        try:
            prior = (out/"diagnostic.txt").read_text(encoding="ascii")[:300]
            note(prior+": "+repr(exc)[:650])
        except Exception:
            pass
        code=98
    sys.exit(code)
