# Scores the libexif functions with the Forge v2 adapter on a Windows laptop (NVIDIA GPU, 4-bit).
# Writes forge-scores.json next to this script. Nothing is sent anywhere.
# Usage (PowerShell):  .\forge-libexif.ps1            (GPU, 4-bit, libexif)
#                      .\forge-libexif.ps1 -Project md4c
#                      .\forge-libexif.ps1 -Cpu       (no GPU: scores 40 functions only, slow)
param([switch]$Cpu, [ValidateSet('libexif', 'md4c')][string]$Project = 'libexif')
$ErrorActionPreference = 'Stop'
$work = Join-Path $PSScriptRoot 'forge-run'  # the folder the script is run from
New-Item -ItemType Directory -Force $work | Out-Null
Set-Location $work

# Run from another drive than Windows (for example E:\forge): keep caches and temp files there, so
# nothing is written to C:. Run from C:, the normal user caches are used, so a model already
# downloaded is reused and nothing is fetched twice.
if ((Split-Path -Qualifier $work) -ne $env:SystemDrive) {
  $env:HF_HOME = Join-Path $work 'hf-cache'
  $env:PIP_CACHE_DIR = Join-Path $work 'pip-cache'
  $env:TORCH_HOME = Join-Path $work 'torch-cache'
  $env:TEMP = Join-Path $work 'tmp'
  $env:TMP = $env:TEMP
  New-Item -ItemType Directory -Force $env:HF_HOME, $env:PIP_CACHE_DIR, $env:TORCH_HOME, $env:TEMP | Out-Null
}

# transformers 5 tries to swap in GPU kernels from the Hugging Face hub (liger-kernels), which need
# triton, and triton does not exist on Windows. USE_HUB_KERNELS=NO is transformers' own switch for
# that (read in transformers/integrations/hub_kernels.py). Scoring uses the plain model code.
$env:USE_HUB_KERNELS = 'NO'

# 1. Python 3.11 venv
$py = if (Get-Command py -ErrorAction SilentlyContinue) { 'py -3.11' } else { 'python' }
Invoke-Expression "$py --version"
if (-not (Test-Path .venv)) { Invoke-Expression "$py -m venv .venv" }
$p = Join-Path $work '.venv\Scripts\python.exe'

# 2. Packages. CUDA build of torch for the GPU run, CPU build otherwise.
if ($Cpu) { & $p -m pip install -q torch --index-url https://download.pytorch.org/whl/cpu }
else      { & $p -m pip install -q torch --index-url https://download.pytorch.org/whl/cu124 }
& $p -m pip install -q "transformers>=4.51" "peft>=0.21.2,<1" "accelerate>=1.6,<2" "safetensors>=0.5,<1" "bitsandbytes>=0.45,<1" gdown

# 3. Code: the scorer, and libexif at the vulnerable commit (no line-ending conversion)
if (-not (Test-Path VulnForge)) { git clone -q https://github.com/seif2222/VulnForge.git }
git -C VulnForge pull -q
$cfg = @{
  libexif = @{ url = 'https://github.com/libexif/libexif.git'; sha = 'd0ebd6eac1f67c9a7b970179c0a88ea2b229c300'; map = 'datasets\forge-libexif\libexif-d0ebd6e-map.json'; limit = 255; out = 'forge-scores.json' }
  md4c    = @{ url = 'https://github.com/mity/md4c.git'; sha = 'f9e5eb232b95b737373ae706648cb75bd259ed1a'; map = 'datasets\forge-md4c\md4c-f9e5eb2-map.json'; limit = 200; out = 'forge-scores-md4c.json' }
}[$Project]
if (-not (Test-Path $Project)) { git -c core.autocrlf=false clone -q $cfg.url $Project }
git -C $Project -c advice.detachedHead=false checkout -q $cfg.sha
$head = git -C $Project rev-parse HEAD
if ($head -ne $cfg.sha) { throw "$Project is at $head, expected $($cfg.sha)" }

# 4. The v2 adapter from Drive (two files: config + weights)
New-Item -ItemType Directory -Force adapter | Out-Null
& $p -m gdown "https://drive.google.com/uc?id=1YpaBm9DBqCX7kFGy7-Azm5GH8zfYwr8U" -O adapter\adapter_config.json
& $p -m gdown "https://drive.google.com/uc?id=1By1bLG19KPklFzVSZNRl4Qh2wU9vaq_L" -O adapter\adapter_model.safetensors

# 5. Score. The adapter fingerprint must be de152648...e0b10 (it is printed in the output file).
$device = if ($Cpu) { 'cpu' } else { 'cuda' }
$limit  = if ($Cpu) { 40 } else { $cfg.limit }
Set-Location (Join-Path $work 'VulnForge\scripts')
& $p forge_score_functions.py --project (Join-Path $work $Project) `
  --map (Join-Path $work (Join-Path 'VulnForge' $cfg.map)) `
  --adapter (Join-Path $work 'adapter') --out (Join-Path $PSScriptRoot $cfg.out) `
  --device $device --limit $limit
$outFile = Join-Path $PSScriptRoot $cfg.out
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $outFile)) {
  Write-Host "FAILED: no scores file was written. Copy the red error above and send it." -ForegroundColor Red
  exit 1
}
Write-Host "Done. Send $outFile"
