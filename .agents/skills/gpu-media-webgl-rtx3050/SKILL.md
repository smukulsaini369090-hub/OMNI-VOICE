---
name: gpu-media-webgl-rtx3050
description: >-
  Local GPU media pipelines (FFmpeg 9.1, h264_nvenc/hevc_nvenc, Whisper, Ollama) and 60fps Three.js/WebGL/Canvas loops tuned for NVIDIA RTX 3050 6GB VRAM.
  Trigger when building video/audio transcoders, Whisper/CUDA stages, shaders, or real-time 2D/3D renderers.
  Do NOT load for REST CRUD APIs, SQL migrations, Tailwind forms, or Android Gradle tasks.
---

# RTX 3050 6GB GPU Media & 60fps WebGL Protocol

## 1. Hardware-Specific Architecture (6 GB VRAM Ceiling)
- **Sequential Stage Execution:** Never co-load Whisper/vision/LLM models simultaneously in `6 GB` VRAM. Run stage -> extract result -> explicitly release (`del model; torch.cuda.empty_cache(); gc.collect()`), or unload Ollama models (`keep_alive: 0`) before NVENC/CUDA tasks.
- **FFmpeg 9.1 + NVENC Pipeline:** Default to `-c:v h264_nvenc -preset p4 -cq 23 -pix_fmt yuv420p` for speed; use lossless keyframe pre-roll slicing for frame-accurate cuts. Always include automatic CPU fallback (`libx264 -preset veryfast`) when CUDA/NVENC initialization fails.
- **60fps WebGL / Three.js Loop:** Separate fixed `16.67ms` simulation step from `requestAnimationFrame` draw (`<10ms` CPU frame budget). Batch static geometry (`InstancedMesh`, texture atlases, target `<100` draw calls), pre-allocate vectors/arrays outside the loop, and handle `webglcontextlost`/`webglcontextrestored`.

## 2. Anti-Pattern & Bug-Prevention Checklist
- [ ] **No OOM Cascade:** Batch audio/video chunks and downscale frames before GPU inference; guard `cuda.OutOfMemoryError` with deterministic CPU fallback.
- [ ] **No Orphan FFmpeg Processes:** Run subprocesses with explicit `timeout`, `stdin=DEVNULL`, captured `stderr`, and `try/finally` process termination + temp `cache/` cleanup.
- [ ] **No Shader Branch Divergence:** Replace dynamic `if/else` in hot fragment shaders with `step`, `smoothstep`, `mix`, and `clamp`.
- [ ] **No Raw Uncompressed Media Loops:** Keep heavy intermediate WAV/YUV artifacts in `.gitignore`d `cache/` and purge on success or failure.

## 3. Domain Verification Commands (PowerShell 5.1)
```powershell
nvidia-smi --query-gpu=name,memory.used,memory.total --format=csv,noheader
ffmpeg -hide_banner -encoders | rg "nvenc"
python -c "import torch; print('CUDA:', torch.cuda.is_available(), torch.cuda.get_device_name(0) if torch.cuda.is_available() else 'CPU')"
```
- Confirm zero orphan `ffmpeg.exe` processes (`Get-Process ffmpeg -ErrorAction SilentlyContinue`) and verify rendered output streams via `ffprobe -v error -show_format -show_streams <output>`.
