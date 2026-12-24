# BlaugranaAI

A Windows desktop wallpaper picker that learns which FC Barcelona photos you like. It checks the [first-team gallery](https://www.fcbarcelona.com/en/football/first-team/photos) each morning and keeps your current wallpaper when no photo scores high enough.

**Windows 11 x64 · Python 3.13 · DINOv2-S/14 · Linear SVM · CPU inference**

The project runs locally. Windows Task Scheduler starts it at 08:00 local time. No background server is required, and the app leaves the lock screen alone.

> **Source release**  
> The photos, labels, trained classifier and model weights stay outside Git. To reproduce the workflow, download the pinned backbone and train a classifier on your own labelled examples. The metrics below describe one personal dataset.

## How it works

```mermaid
flowchart LR
    A[Gallery index] --> B[Queue unseen IDs]
    B --> C[Fetch landscape photos]
    C --> D[Decode and rebuild BMPs]
    D --> E[DINOv2 embeddings]
    E --> F[Linear SVM]
    F --> G{Best margin ≥ 0.50?}
    G -->|Yes| H[Verify and apply desktop image]
    G -->|No| I[Keep current wallpaper]
```

The first run queues the first gallery listed and records the rest as a baseline. Each subsequent run discovers new IDs and processes **one queued gallery**. A gallery that exceeds 48 eligible photos or the 512 MiB decoded input budget is deferred. Edits to previously seen IDs can be missed.

DINOv2 maps each image to a normalized 384-dimensional vector. A linear SVM trained on personal preferences scores each vector. The highest margin wins if it reaches **+0.50**. Scores from +0.25 up to +0.50 are flagged for review. Margins are decision scores, not probabilities. The daily task uses a frozen classifier and never retrains itself.

## Evaluation

The experimental dataset contained **133 images across 18 groups**, with 19 positives and 114 negatives. Leave-one-group-out evaluation held out every image in a group together to reduce leakage between photos from the same shoot.

| Classifier | Pooled out-of-fold average precision |
| --- | ---: |
| Linear SVM | **0.920** |
| Logistic regression | 0.897 |
| k-nearest neighbors | 0.816 |

| SVM margin | Precision | Recall | False positives | Missed positives |
| ---: | ---: | ---: | ---: | ---: |
| +0.25 | 88.9% | 84.2% | 2 | 3 |
| **+0.50** | **91.7%** | **57.9%** | **1** | **8** |

Moving to +0.50 avoided one unwanted selection at the cost of missing five more liked photos. I chose that trade-off because an unwanted wallpaper change is more disruptive than keeping yesterday’s photo. These are image-level estimates from the same folds used to compare models and thresholds. Performance on future galleries remains uncertain.

## Setup

Use a normal PowerShell session from the repository root on Windows 11 with standard 64-bit CPython 3.13. Use a local fixed drive. The commands below assume a fresh checkout.

### 1. Prepare the environments

```powershell
py -3.13 -m venv .venv
py -3.13 -m venv .venv-ml
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: --require-hashes -r .\requirements-image-win.lock
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

### 2. Acquire the pinned ML dependencies

The worker stages its runtime from the wheelhouse. Keep the downloaded wheels in place.

```powershell
.\.venv-ml\Scripts\python.exe -I -m pip --isolated download --no-index --no-deps --only-binary=:all: --require-hashes --dest .\phase6a\wheelhouse -r .\phase6a\ml-download.lock
.\.venv-ml\Scripts\python.exe -I -S .\phase6a\ml_wheel_audit.py .\phase6a\wheelhouse
```

Download the pinned [DINOv2-Small weights](https://huggingface.co/facebook/dinov2-small/tree/ed25f3a31f01632728cabb09d1542f84ab7b0056) and verify the file before inference.

```powershell
New-Item -ItemType Directory -Force .\models\dinov2-small
$model = '.\models\dinov2-small\model.safetensors'
curl.exe --fail --location --proto '=https' --proto-redir '=https' --max-filesize 100000000 --max-time 300 --output $model 'https://huggingface.co/facebook/dinov2-small/resolve/ed25f3a31f01632728cabb09d1542f84ab7b0056/model.safetensors'
if ($LASTEXITCODE -ne 0) { throw 'Model download failed' }
if ((Get-FileHash $model -Algorithm SHA256).Hash -ne 'ae1e99fcefd534ed978cdeb8326f08030c96e28b7a81ffcbc98a857c84d14be1') { throw 'Model hash mismatch' }
.\.venv\Scripts\python.exe -m src.blaugrana.security.ml_runtime_probe
```

### 3. Build a personal dataset

Place up to eight authorized JPEG, PNG or WebP images per batch under `data/inbox/<batch>`. For example, put the first batch in `data/inbox/match-001-a/`. Give batches from the same shoot the same group ID. Both classes need examples in at least two distinct groups. The experiment accepts up to 256 unique images and 2 GiB of decoded inputs.

```powershell
.\.venv\Scripts\python.exe -m src.blaugrana.dataset_review prepare --batch match-001-a --group match-001
.\.venv\Scripts\python.exe -m src.blaugrana.dataset_gui
```

Label and publish the batches in the GUI. Repeat with additional shoots, then audit the dataset and inspect any near-duplicate pairs before evaluation.

```powershell
.\.venv\Scripts\python.exe -m src.blaugrana.dataset_review audit
.\.venv\Scripts\python.exe -m src.blaugrana.near_duplicate_audit
.\.venv\Scripts\python.exe -m src.blaugrana.security.ml_dataset_experiment
```

### 4. Fit and preview

Copy the generated `run-...` identifier from the experiment output. Use live collection only when you have permission to retrieve and process the images.

```powershell
$run = Read-Host 'Training run ID'
.\.venv\Scripts\python.exe -m src.blaugrana.security.ml_final_experiment fit --run $run
.\.venv\Scripts\python.exe -m src.blaugrana.daily_preview --preview --authorized-use --run $run
```

Preview records completed galleries in the same queue as automatic mode. A completed preview will not be replayed as a desktop change.

### 5. Enable desktop updates

The first command can change the desktop immediately. The second registers the recurring task for the signed-in user.

```powershell
.\.venv\Scripts\python.exe -m src.blaugrana.daily_apply --apply --authorized-use --run $run
.\Install-BlaugranaTask.ps1 -Install -RunId $run
```

The installer is unsigned. If local policy blocks it, use Task Scheduler with the settings below. Keep the project at its installed path.

| Task setting | Value |
| --- | --- |
| Program | Absolute path to `.venv\Scripts\python.exe` |
| Arguments | `-E -s -B -m src.blaugrana.daily_task --apply --authorized-use --run YOUR_RUN_ID` |
| Start in | Absolute repository root |
| Trigger | Daily at 08:00 local time |
| Account | Current user, logged on, limited privileges |
| Settings | Start when available, ignore overlapping runs, 40-minute limit |

Replace `YOUR_RUN_ID` with the actual training run ID. The task does not wake the machine. Check the last result or pause the task with the following commands.

```powershell
Get-ScheduledTaskInfo -TaskName 'BlaugranaAI Daily Wallpaper'
Get-Content .\data\daily_preview\latest-task.log -Encoding UTF8 -Tail 35
# Optional
Disable-ScheduledTask -TaskName 'BlaugranaAI Daily Wallpaper'
```

## Security and limitations

The downloader runs in an AppContainer with internet access. Separate decoder and inference workers have zero declared capabilities. Job Objects limit worker resources. The controller checks canonical BMP structure, dimensions and file hashes before applying a wallpaper. See [SECURITY.md](SECURITY.md) for trust boundaries and recovery notes.

This is an independent fan project with no affiliation with FC Barcelona. The repository excludes club photography. Third-party images, software and model weights remain subject to their respective terms.
