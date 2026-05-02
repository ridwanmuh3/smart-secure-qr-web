# Vision AI — Physical QR Forgery Detection

## Problem Definition

Current `verify-image.post.ts` pipeline:

```
Upload image → readQRFromImage() → verifySecureId() → crypto result
```

The crypto layer is blind to the image source. Three distinct attack surfaces exist that produce a decodable QR but are not physical:

| Class | Description | Current detection |
|---|---|---|
| **P — Physical** | Photo of printed QR on paper / card | None (assumed genuine) |
| **S — Screen** | Photo of QR on LCD/OLED display | None |
| **F — Fabricated** | Digitally synthesized or composited QR | None |

Goal: insert a **pre-decoding classifier** that returns a physical authenticity score and source label before `readQRFromImage()` is called. Crypto verification proceeds regardless; the forgery score is an additional signal in `VerificationResult`.

---

## Physical Signal Taxonomy

Seven distinct artifact channels separate physical prints from digital captures:

### 1. Moiré Patterns
- Camera pixel grid interferes with screen subpixel grid when photographing a display
- Produces periodic sinusoidal ripple in spatial domain
- Absent in: screenshots, paper photos
- Present in: photos of screens
- Detection: FFT off-DC periodic peaks, Gabor filter bank, CNN texture

### 2. Print Halftone Structure
- Inkjet and laser printers use halftone dot patterns (CMYK dots at ±15°/75° angles)
- Visible at close crop or high resolution
- Absent in: screenshots and screen photos
- Detection: LBP (Local Binary Pattern) texture, high-frequency FFT ring analysis, Gabor at halftone spatial frequency

### 3. JPEG Double-Compression Artifacts
- Screenshot saved as JPEG then re-uploaded = compressed twice
- DCT block boundaries at 8×8 pixel grid become inconsistent between passes
- Absent in: single-compression direct photos
- Detection: DCT coefficient histogram asymmetry, Blocking Artifact Metric (BAM), CNN trained in DCT domain

### 4. Sensor Noise / Photo Response Non-Uniformity (PRNU)
- Every camera sensor has unique fixed-pattern noise (manufacturing variation)
- Screenshots and screen photos have structured display noise, not camera PRNU
- Detection: subtract denoised image → analyze noise residual statistics; PCA or CNN on noise map

### 5. Specular Reflection and Lighting Gradients
- Screens emit uniform backlight → flat illumination across the image
- Paper reflects ambient light → gradient illumination, shadows, hotspots
- Detection: Laplacian of the luminance gradient, illumination uniformity map

### 6. Depth of Field and Natural Blur
- Camera optics: natural defocus blur at image edges from finite depth of field
- Screenshots: pixel-perfect sharpness uniformly across all modules
- Detection: Laplacian variance map per region, sharpness gradient analysis

### 7. QR Module Edge Profile
- Printed modules: irregular edges from ink spread, paper fiber texture
- Screenshots: mathematically sharp, pixel-aligned module boundaries
- Detection: sub-pixel edge sharpness uniformity, edge gradient statistics per module

---

## Algorithm Selection

### Primary Architecture — Dual-Stream CNN

Best accuracy for this problem. Proven in deepfake detection literature ("Thinking in Frequency: Face Forgery Detection by Mining Frequency-aware Clues", ECCV 2020). Adapted here for QR physical forgery.

```
Input Image (RGB, 224×224)
        │
        ├──── Spatial Stream ────────────────────────────────
        │     SRM filter layer (30 high-pass kernels, fixed init)
        │     → EfficientNet-B3 backbone (ImageNet pretrained)
        │     → Global Average Pooling
        │     → 512-d feature vector
        │
        ├──── Frequency Stream ──────────────────────────────
        │     2D FFT → log-magnitude spectrum (center-cropped 64×64)
        │     → 4-layer small CNN
        │     → 256-d feature vector
        │
        └──── Noise Residual Stream ─────────────────────────
              High-pass filter (subtract Gaussian blur σ=2)
              → 4-layer small CNN
              → 256-d feature vector
                       │
              Concatenate [512 + 256 + 256] → 1024-d
                       │
              MLP: 1024 → 256 → 64 → 3 classes
              (Physical / Screen-captured / Fabricated)
                       │
              Softmax → confidence scores [p_P, p_S, p_F]
```

**Why EfficientNet-B3 for spatial stream:**
- Best accuracy/FLOPS tradeoff in image classification benchmarks
- Compound scaling (depth + width + resolution) captures both fine texture and global structure
- B3 (300×300 native) fine-tuned to 224×224 still retains multi-scale sensitivity

**Why SRM as first layer:**
- Steganalysis Rich Model: 30 high-pass kernels tuned to suppress image semantics and amplify statistical residuals
- Proven in image manipulation detection (Fridrich & Kodovsky, IEEE Trans. Information Forensics 2012)
- Fixed initialization → optionally unfrozen after initial warmup epochs

### Algorithm Comparison

| Algorithm | Signal Targeted | Strength | Weakness |
|---|---|---|---|
| **Dual-Stream CNN (Spatial + Freq)** | All channels | Highest accuracy, end-to-end | High compute, needs labeled dataset |
| **EfficientNet-B0 single stream** | Spatial texture | Fast, simpler | Misses frequency artifacts |
| **FFT + classical ML (SVM/RF)** | Moiré, halftone | No labeled data for core features | Not robust to image variations |
| **LBP + SVM** | Texture (halftone) | Interpretable, fast | Single signal, fails on screen photos |
| **DCT coefficient histogram** | JPEG artifacts | Effective for double-compression | Fails on PNG screenshots |
| **MobileNetV3 + FFT** | All channels | Lightweight, deployable | ~3–5% accuracy drop vs. B3 |
| **Vision Transformer (ViT-B/16)** | Global pattern | Strong moiré detection | Needs more data, slower |

**Recommended default:** Dual-Stream with EfficientNet-B3 + SRM for research/training. For server deployment: export spatial stream alone as MobileNetV3-ONNX INT8 if latency is priority.

### Moiré-Specific Algorithm Detail

Gabor filter bank parameters for moiré detection:
- Scales: σ ∈ {1, 2, 4, 8, 16} pixels
- Orientations: θ ∈ {0°, 22.5°, 45°, 67.5°, 90°, 112.5°, 135°, 157.5°} (8 directions)
- Total: 40 filters → compute energy per filter → 40-d feature vector
- Moiré produces strong response at specific scale+orientation combinations absent in prints

FFT peak detection:
- Compute 2D FFT magnitude
- Suppress DC component (center 5×5 pixels zeroed)
- Find local maxima above threshold in annular region (r=8 to r=64 pixels from center)
- Moiré: ≥2 symmetric peaks with energy > 3σ above mean
- Paper photo: no such peaks (noise floor only)

---

## Training Strategy

### Dataset Construction

**Required classes:**

| Class | Samples Target | Collection Method |
|---|---|---|
| Physical (P) | 15,000+ | Print QR on inkjet/laser/thermal paper, photo with varied cameras, lighting, angles |
| Screen (S-photo) | 10,000+ | Display QR on LCD/OLED phone/monitor, photograph from varied distances |
| Screen (S-screenshot) | 10,000+ | OS-level screenshot from phone/browser/desktop |
| Fabricated (F) | 5,000+ | Composited QR on clean backgrounds, synthetic generation, GAN-generated |

**Variation factors to cover per class:**
- 4+ printer models (inkjet, laser, thermal, offset)
- 6+ screen types (LCD IPS, OLED, AMOLED, TN, e-ink, CRT analog)
- 8+ camera devices (flagship phone, budget phone, webcam, DSLR)
- 3 lighting conditions (natural, fluorescent, low-light)
- Rotation: ±0°, ±15°, ±30°
- Distance: near (QR fills frame), medium (QR at 50% frame), far (QR at 20% frame)

**Public datasets to leverage (transfer/augmentation):**
- RAISE-2K — high-res raw camera images for sensor noise references
- Dresden Image Database — camera forensics benchmark dataset
- ScreenQA — screen-captured document images
- USCISI Image Splicing Dataset — forgery artifacts reference

### Augmentation Pipeline

```python
# Albumentations pipeline
A.Compose([
    # Geometric
    A.RandomRotate90(p=0.3),
    A.Perspective(scale=(0.02, 0.05), p=0.4),
    A.ShiftScaleRotate(shift_limit=0.05, scale_limit=0.1, rotate_limit=15, p=0.5),

    # Simulated capture artifacts
    A.GaussianBlur(blur_limit=(3, 7), p=0.3),          # camera defocus
    A.GaussNoise(var_limit=(5, 30), p=0.4),             # sensor noise
    A.ImageCompression(quality_lower=40, quality_upper=95, p=0.5),  # JPEG recompression

    # Simulated screen artifacts
    A.HueSaturationValue(p=0.3),                        # screen color cast
    A.RandomBrightnessContrast(brightness_limit=0.2, p=0.4),

    # Custom transforms (implement separately):
    MoireSimulate(strength=(0.1, 0.5), p=0.3),          # for screen class augmentation
    HalftoneSimulate(dpi_range=(150, 600), p=0.3),      # for print class augmentation
    ShadowOverlay(p=0.2),                               # lighting gradients on paper class
])
```

### Training Protocol

```
Phase 1 — Warm-up (5 epochs):
  - Freeze backbone (EfficientNet-B3)
  - Train only classification head + frequency/noise streams
  - LR = 1e-3, Adam

Phase 2 — Fine-tune (30 epochs):
  - Unfreeze all layers
  - Differential LR: backbone = 1e-5, head = 1e-4
  - Cosine annealing scheduler
  - Gradient clipping: max_norm=1.0

Phase 3 — SRM unfreeze (10 epochs):
  - Unfreeze SRM filter layer (allow learning from base initialization)
  - LR = 1e-5 everywhere
  - Label smoothing = 0.1

Loss:
  L_total = CrossEntropy(main_head) + 0.4 × CrossEntropy(aux_artifact_head)
  (auxiliary head: moiré / halftone / JPEG-artifact / clean — multi-label)

Class weights: inverse frequency of collected samples
```

---

## Optimization for Production Deployment

### Inference Stack (Node.js Server)

Two framework options. Both produce a native Node.js binding that runs inside the Nuxt server process — no Python subprocess required at inference time.

#### Option A — PyTorch + ONNX Runtime

```
Training (Python / PyTorch + timm)
        │
        ▼
  torch.onnx.export()          ← converts model to ONNX format
        │
        ▼
  ONNX model + INT8 quantization
  (via onnxruntime Python quantization tools)
        │
        ▼
  onnxruntime-node (npm package)
  runs inside Nuxt server process
        │
  Input: sharp-preprocessed image buffer (already in stack)
  Output: Float32Array [p_Physical, p_Screen, p_Fabricated]
```

**Why ONNX Runtime Node:**
- `onnxruntime-node` is a native Node.js binding — no Python subprocess needed
- Runs in the same Nuxt server process as `verify-image.post.ts`
- `sharp` already handles resize/normalize (no new image library)
- Latency target: < 50 ms CPU inference for 224×224 INT8 MobileNetV3, < 150 ms for EfficientNet-B3

#### Option B — TensorFlow + TensorFlow.js Node

```
Training (Python / TensorFlow + Keras)
        │
        ▼
  model.save('saved_model/')   ← TensorFlow SavedModel format
        │
        ▼
  tensorflowjs_converter       ← one CLI command, no manual export code
  (pip install tensorflowjs)
        │
        ▼
  @tensorflow/tfjs-node (npm package)
  runs inside Nuxt server process
        │
  Input: sharp-preprocessed image buffer (already in stack)
  Output: Float32Array [p_Physical, p_Screen, p_Fabricated]
```

**EfficientNetB3 is built into Keras — no extra library:**
```python
# PyTorch (requires timm)
import timm
backbone = timm.create_model('efficientnet_b3', pretrained=True, num_classes=0)

# TensorFlow (built-in)
backbone = tf.keras.applications.EfficientNetB3(
    include_top=False, weights='imagenet', input_shape=(224, 224, 3)
)
```

**Server inference code (TF.js Node):**
```typescript
import * as tf from '@tensorflow/tfjs-node'

const model = await tf.loadLayersModel('file://./models/forgery/model.json')

const tensor = tf.node.decodeImage(imageBuffer)
  .resizeBilinear([224, 224])
  .expandDims(0)
  .div(255.0)

const [pPhysical, pScreen, pFabricated] = (model.predict(tensor) as tf.Tensor)
  .dataSync()
```

#### Option Comparison

| | Option A: PyTorch + ONNX | Option B: TensorFlow + TF.js |
|---|---|---|
| EfficientNet source | `timm` (external pip install) | `tf.keras.applications` (built-in) |
| Node.js runtime | `onnxruntime-node` | `@tensorflow/tfjs-node` |
| Conversion step | `torch.onnx.export` + ONNX quantize tools | `tensorflowjs_converter` (one CLI command) |
| INT8 quantization | ONNX Runtime tools | TF Lite converter (simpler pipeline) |
| Mobile export | ONNX → CoreML / TFLite (extra steps) | TF Lite directly |
| Research ecosystem | Dominant — most forgery detection papers release PyTorch code | Smaller but sufficient |
| Deployment simplicity | Medium — ONNX conversion pipeline | Higher — SavedModel → TF.js is straightforward |
| Debugging | Better (PyTorch eager default) | Fine (TF 2.x eager mode) |

**Choose PyTorch** if closely following research papers (most release PyTorch checkpoints — easier baseline reproduction).

**Choose TensorFlow** if prioritizing simpler Node.js deployment or if the team is already Keras-familiar.

### Quantization

| Method | Size reduction | Latency speedup | Accuracy drop |
|---|---|---|---|
| FP32 baseline | 1× | 1× | — |
| FP16 | 2× | 1.5× | ~0.1% |
| INT8 (post-training) | 4× | 2–4× | ~0.5–1% |
| INT8 (quantization-aware training) | 4× | 2–4× | ~0.2% |

**Recommended:** INT8 post-training quantization via ONNX Runtime quantization tools. EfficientNet-B3 FP32 ~48 MB → INT8 ~12 MB.

### Latency Targets per Component

| Component | Target latency |
|---|---|
| `sharp` resize + normalize | < 10 ms |
| FFT preprocessing | < 5 ms |
| SRM filter application | < 3 ms |
| ONNX inference (MobileNetV3 INT8) | < 40 ms |
| ONNX inference (EfficientNet-B3 INT8) | < 120 ms |
| **Total added latency to verify-image** | **< 150 ms** |

---

## Integration Architecture

### Modified `verify-image.post.ts` Flow

```
Upload image buffer (≤10 MB)
        │
        ▼
[NEW] runForgeryCheck(fileBuffer)
        │   uses: sharp (resize) + onnxruntime-node (inference)
        │   returns: { label: 'physical'|'screen'|'fabricated',
        │              score: 0.0–1.0,
        │              artifacts: string[] }
        │
        ├── score < LOW_THRESHOLD (e.g. 0.4)
        │       → status: 'forgery_suspected'
        │       → message: 'QR image appears to be a screen capture or fabricated'
        │       → still return forgery_score in result for research logging
        │
        ├── LOW_THRESHOLD ≤ score < HIGH_THRESHOLD (0.4–0.7)
        │       → status: passes through (crypto decides)
        │       → add field: physical_confidence: 'uncertain'
        │
        └── score ≥ HIGH_THRESHOLD (0.7+)
                → status: passes through
                → physical_confidence: 'high'
        │
        ▼
readQRFromImage(fileBuffer)   ← unchanged
        │
        ▼
verifySecureId(...)           ← unchanged
        │
        ▼
Merge forgery result into VerificationResult
```

### New fields in `VerificationResult`

```typescript
export interface VerificationResult {
  // ... existing fields ...
  physical_source?: 'physical' | 'screen' | 'fabricated' | 'unknown'
  physical_confidence?: number        // 0.0–1.0
  physical_artifacts?: string[]       // ['moire', 'jpeg_double_compression', ...]
  forgery_suspected?: boolean
}
```

---

## Framework and Tool Stack

### Option A — PyTorch Stack

| Layer | Tool | Notes |
|---|---|---|
| **Training framework** | PyTorch 2.x + torchvision | |
| **Model backbone** | `timm` — EfficientNet-B3, MobileNetV3 | `pip install timm` |
| **Augmentation** | Albumentations | Framework-agnostic (numpy), GPU-accelerated |
| **Frequency analysis** | `torch.fft` | Built-in, no extra dep |
| **SRM filters** | Custom `nn.Module` layer | Fixed kernel init from Fridrich 2012 |
| **Training utilities** | PyTorch Lightning | Boilerplate reduction |
| **ONNX export** | `torch.onnx` | Opset 17 |
| **Quantization** | `onnxruntime` Python tools | INT8 post-training quantization |
| **Server inference** | `onnxruntime-node` npm | Native Node.js binding |
| **Explainability** | `pytorch-grad-cam` | GradCAM for debugging + paper figures |

### Option B — TensorFlow Stack

| Layer | Tool | Notes |
|---|---|---|
| **Training framework** | TensorFlow 2.x + Keras | |
| **Model backbone** | `tf.keras.applications.EfficientNetB3` | Built-in, no extra dep |
| **Augmentation** | Albumentations | Same as Option A — framework-agnostic |
| **Frequency analysis** | `tf.signal.fft2d` | Built-in |
| **SRM filters** | Custom `tf.keras.layers.Layer` | `Conv2D` with fixed kernel init |
| **Training utilities** | Keras callbacks | Built-in (ModelCheckpoint, EarlyStopping, ReduceLROnPlateau) |
| **TF.js conversion** | `tensorflowjs_converter` CLI | `pip install tensorflowjs` |
| **Quantization** | TF Lite converter | Simpler pipeline than ONNX tools; also enables mobile export |
| **Server inference** | `@tensorflow/tfjs-node` npm | Native Node.js binding, no ONNX step |
| **Explainability** | `tf-keras-vis` | GradCAM equivalent for Keras |

### Shared Tools (Both Options)

| Layer | Tool | Notes |
| --- | --- | --- |
| **Image preprocessing** | `sharp` | Already in stack — resize + raw buffer extraction |
| **Evaluation** | `scikit-learn` | Confusion matrix, ROC-AUC, F1 |
| **Experiment tracking** | Weights & Biases or MLflow | Training curves, hyperparameter search |

---

## Evaluation Metrics

### Per-Class Metrics

```
Confusion matrix (3×3): Physical / Screen / Fabricated

Key operational metrics:
- FAR (False Acceptance Rate): Physical misclassified as Screen/Fabricated
  → costly: legitimate users rejected
  → target: FAR < 5%

- FRR (False Rejection Rate): Screen/Fabricated accepted as Physical
  → costly: forged QR accepted
  → target: FRR < 3%

- F1-macro across 3 classes
- ROC-AUC one-vs-rest per class
- Calibration curve: predicted confidence vs. actual frequency
```

### Operational Threshold Selection

Use FAR/FRR tradeoff curve. Select operating threshold based on:
- Low-security context (informational QR): balanced threshold (F1-optimal)
- High-security context (document auth): FRR-biased threshold (minimize forgery pass-through)

---

## Research Contributions

| Contribution | Description |
|---|---|
| **New problem framing** | Physical-layer QR forgery detection as independent security layer atop cryptographic verification — no prior work defines or benchmarks this |
| **Dataset** | First labeled dataset of physical-vs-screen-vs-fabricated QR images across varied print/display/camera conditions |
| **Dual-stream architecture** | Application of frequency-domain + spatial forensic fusion to QR image source attribution |
| **Integration model** | Layered security architecture: crypto integrity × behavioral anomaly × physical authenticity — each orthogonal, all necessary |
| **Benchmark** | Forgery detection accuracy, latency, FAR/FRR tradeoff on QR-specific corpus |

---

## Limitations and Open Problems

- **High-resolution screen capture** — 4K OLED photos approach physical print quality, narrowing the signal gap
- **Dataset bias** — model may overfit to specific printer/camera combos rather than generalizing to the signal itself
- **Adversarial attacks** — adversary aware of the classifier may simulate halftone or add synthetic camera noise to fool the frequency stream
- **Image quality floor** — heavily compressed or blurry images degrade all artifact signals; classifier should output `unknown` below a quality threshold rather than forcing a prediction
- **Cold-start** — zero performance without a labeled dataset; dataset collection is the primary bottleneck
