# Scores the libexif functions with the Forge arm C adapter on a Windows laptop (NVIDIA GPU, 4-bit).
# Writes forge-scores.json next to this script. Nothing is sent anywhere.
# Needs Node 20.11 or newer: arm C's prompt includes the scanner's evidence for each function.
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

# 3b. Node: arm C's prompt needs the scanner's evidence for each function, and that step is Node.
if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
  throw "Node 20.11 or newer is required: the evidence step builds the scanner. Install Node 22 LTS, reopen PowerShell, run this script again."
}
$nodeVersion = (& node --version) -replace '^v', ''
if ([version]($nodeVersion.Split('-')[0]) -lt [version]'20.11') {
  throw "Node $nodeVersion is too old. Install Node 22 LTS and run this again."
}
Set-Location (Join-Path $work 'VulnForge')
if (-not (Get-Command pnpm -ErrorAction SilentlyContinue)) { & npm i -g pnpm@10.33.0 | Out-Null }
& pnpm install --frozen-lockfile | Out-Null
& pnpm build | Out-Null
if (-not (Test-Path 'packages\scanner\dist\index.js')) { throw "The scanner build did not produce dist. Copy the red error above and send it." }
Set-Location $work

# 4. The arm C adapter from Drive (one folder: adapter_config.json + weights)
New-Item -ItemType Directory -Force adapter | Out-Null
& $p -m gdown --folder "https://drive.google.com/drive/folders/1jQW-ZX4HZLTknvinpPQJKQt1bY4iHEh1" -O adapter-dl
$found = Get-ChildItem -Path adapter-dl -Recurse -Filter adapter_config.json | Select-Object -First 1
if ($null -eq $found) { throw "The adapter folder download did not contain adapter_config.json." }
Copy-Item (Join-Path $found.DirectoryName 'adapter_config.json') adapter\ -Force
$weights = Get-ChildItem -Path $found.DirectoryName -Filter 'adapter_model.*' | Select-Object -First 1
if ($null -eq $weights) { throw "The adapter folder download did not contain adapter_model.*." }
Copy-Item $weights.FullName adapter\ -Force

# 4b. The scanner's evidence for every function in the map (arm C's prompt)
& node (Join-Path $work 'VulnForge\scripts\forge_project_evidence.mjs') `
  (Join-Path $work (Join-Path 'VulnForge' $cfg.map)) `
  (Join-Path $work $Project) (Join-Path $work 'evidence.jsonl')
if ($LASTEXITCODE -ne 0 -or -not (Test-Path (Join-Path $work 'evidence.jsonl'))) {
  throw "The evidence step failed. Copy the red error above and send it."
}

# 5. Score. Arm C: the adapter fingerprint starts 83be14f7 and the threshold is -0.4062; both are printed in the output file.
$device = if ($Cpu) { 'cpu' } else { 'cuda' }
$limit  = if ($Cpu) { 40 } else { $cfg.limit }
Set-Location (Join-Path $work 'VulnForge\scripts')
& $p forge_score_functions.py --project (Join-Path $work $Project) `
  --map (Join-Path $work (Join-Path 'VulnForge' $cfg.map)) `
  --evidence (Join-Path $work 'evidence.jsonl') `
  --adapter (Join-Path $work 'adapter') --out (Join-Path $PSScriptRoot $cfg.out) `
  --mode both --threshold -0.4062 `
  --model-id "Qwen/Qwen2.5-Coder-1.5B-Instruct+forge-arm-c" `
  --device $device --limit $limit
$outFile = Join-Path $PSScriptRoot $cfg.out
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $outFile)) {
  Write-Host "FAILED: no scores file was written. Copy the red error above and send it." -ForegroundColor Red
  exit 1
}
Write-Host "Done. Send $outFile"
