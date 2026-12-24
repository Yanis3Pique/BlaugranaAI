"""Fixed synthetic model probe; staged and executed inside AppContainer only."""
import os
import socket
import struct
import sys
from pathlib import Path

root = Path(__file__).parent
out = root / "outputs"


def note(message):
    (out / "diagnostic.txt").write_text(message[:1000], encoding="ascii", errors="backslashreplace")


def denied(action):
    try:
        action()
    except PermissionError as exc:
        return getattr(exc, "winerror", None) in (5, None)
    return False


def infer():
    note("Importing CPU ML runtime")
    import torch
    import numpy as np
    import PIL
    import transformers
    import safetensors
    from PIL import Image
    from transformers import Dinov2Config, Dinov2Model
    packages = root / "runtime" / "packages"
    for package, version in ((torch, "2.16.0"), (np, "2.5.5"), (PIL, "13.0.0"),
                             (transformers, "5.27.1"), (safetensors, "0.8.0")):
        if getattr(package, "__version__", None) not in ((version, version + "+cpu") if package is torch else (version,)):
            raise RuntimeError("Unexpected package version: " + package.__name__)
        if not Path(package.__file__).resolve().is_relative_to(packages.resolve()):
            raise RuntimeError("Unexpected package origin: " + package.__name__)
    torch.set_num_threads(2)
    torch.set_num_interop_threads(1)
    note("Loading pinned DINOv2-S/14 safetensors on CPU")
    # Explicit reviewed architecture; directory contains ONLY the verified safetensors.
    # No AutoModel, repo code, pickle checkpoint, network or custom kernels.
    config = Dinov2Config(hidden_size=384, num_hidden_layers=12,
                          num_attention_heads=6, image_size=518, patch_size=14,
                          num_channels=3, mlp_ratio=4, hidden_act="gelu",
                          layer_norm_eps=1e-6, layerscale_value=1.0,
                          qkv_bias=True, use_swiglu_ffn=False,
                          hidden_dropout_prob=0.0, attention_probs_dropout_prob=0.0,
                          drop_path_rate=0.0)
    model, info = Dinov2Model.from_pretrained(
        str(root / "readonly" / "model"), config=config,
        local_files_only=True, use_safetensors=True,
        dtype=torch.float32, attn_implementation="eager",
        output_loading_info=True,
    )
    if any(info.get(k) for k in ("missing_keys", "unexpected_keys", "mismatched_keys", "error_msgs")):
        raise RuntimeError("Model tensor loading did not fully match: " + repr(info)[:600])
    model = model.to(device="cpu", dtype=torch.float32).eval()
    if any(param.device.type != "cpu" for param in model.parameters()):
        raise RuntimeError("Unexpected parameter device")
    if any(param.dtype != torch.float32 for param in model.parameters()):
        raise RuntimeError("Unexpected parameter dtype")
    note("Running synthetic image preprocessing and inference")

    def preprocess(pattern):
        # Synthetic RGB pixels, no compressed files or real dataset access.
        yy, xx = np.indices((256, 320), dtype=np.int32)
        if pattern == 0:
            rgb = np.stack((xx % 256, yy % 256, (xx+yy) % 256), axis=-1)
        else:
            chess = ((xx//16 + yy//16) % 2)*255
            rgb = np.stack((chess, 255-chess, np.full_like(chess, 64)), axis=-1)
        with Image.fromarray(rgb.astype(np.uint8), mode="RGB") as image:
            # 256-pixel short edge (already correct), 224x224 center crop.
            crop = image.crop((48, 16, 272, 240))
            pixels = np.array(crop, dtype=np.float32) / 255.0
        mean = np.array([0.485, 0.456, 0.406], dtype=np.float32)
        std = np.array([0.229, 0.224, 0.225], dtype=np.float32)
        return torch.from_numpy(((pixels - mean) / std).transpose(2, 0, 1).copy()).unsqueeze(0)

    vectors = []
    with torch.inference_mode():
        for pattern in (0, 1, 0):
            x = preprocess(pattern)
            value = model(pixel_values=x).last_hidden_state[:, 0, :]
            if value.shape != (1, 384) or not torch.isfinite(value).all():
                raise RuntimeError("Unexpected synthetic model output")
            norm = value.norm(dim=1, keepdim=True)
            if not torch.isfinite(norm).all() or (norm <= 0).any():
                raise RuntimeError("Invalid feature vector norm")
            vectors.extend((value/norm).flatten().tolist())

    (out / "embeddings.bin").write_bytes(struct.pack("<1152f", *vectors))
    if (root / "readonly" / "input.txt").read_bytes() != b"public fixture":
        return 24
    if not denied((root / "private" / "private.txt").read_bytes):
        return 25
    if not denied(lambda: (root / "private" / "new.txt").write_bytes(b"probe")):
        return 26
    if not denied(lambda: (root / "readonly" / "input.txt").write_bytes(b"probe")):
        return 27
    if not denied(lambda: (root / "runtime" / "new.txt").write_bytes(b"probe")):
        return 28
    if not denied(lambda: (out / "unapproved.txt").write_bytes(b"probe")):
        return 29
    # Open only, without modifying the model, for the write denial test.
    def model_write():
        with (root / "readonly" / "model" / "model.safetensors").open("r+b"):
            pass
    if not denied(model_write):
        return 30
    note("Synthetic inference and fixed ACL probes completed")
    return 71


def run():
    expected = [os.path.normcase(str(root / "runtime" / n)) for n in ("Lib", "DLLs", "packages")]
    paths = [os.path.normcase(os.path.abspath(p)) for p in sys.path]
    if paths != expected or not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode):
        raise RuntimeError("Unexpected runtime import paths or flags")
    if "site" in sys.modules:
        raise RuntimeError("Site processing occurred")
    if sys.argv[1:] == ["infer"]:
        return infer()
    if len(sys.argv) == 3 and sys.argv[1] == "network":
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(3)
                s.connect(("127.0.0.1", int(sys.argv[2])))
            return 74
        except TimeoutError:
            return 76
        except OSError as exc:
            return 73 if getattr(exc, "winerror", None) == 10013 else 75
    return 99


if __name__ == "__main__":
    try:
        code = run()
    except Exception as exc:
        try:
            prior = (out / "diagnostic.txt").read_text(encoding="ascii")[:300]
            note(prior + ": " + repr(exc)[:650])
        except Exception:
            pass
        code = 98
    sys.exit(code)
