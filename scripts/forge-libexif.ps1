# Scores the libexif functions with the merged Forge arm C model on a Windows laptop.
# Writes forge-scores.json next to this script. Nothing is sent anywhere.
# The model is the merged folder from the arm C merge run: one zip, hash-checked, expanded to
# C:\forge\models\forge-armC-merged. That folder is what the -0.4062 threshold was calibrated on
# (unquantized weights, no adapter on top). On the GPU it loads in fp16, about 3.1 GB of weights.
# Needs Node 20.11 or newer: arm C's prompt includes the scanner's evidence for each function.
# Usage (PowerShell):  .\forge-libexif.ps1            (GPU, fp16, libexif)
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
# The scorers set this themselves now, so a hand-run command is covered too; set here as well so
# anything else started from this window stays on the plain PyTorch forward.
$env:USE_HUB_KERNELS = 'NO'

# 1. Python 3.11 venv
$py = if (Get-Command py -ErrorAction SilentlyContinue) { 'py -3.11' } else { 'python' }
Invoke-Expression "$py --version"
if (-not (Test-Path .venv)) { Invoke-Expression "$py -m venv .venv" }
$p = Join-Path $work '.venv\Scripts\python.exe'

# 2. Packages. CUDA build of torch for the GPU run, CPU build otherwise.
if ($Cpu) { & $p -m pip install -q torch --index-url https://download.pytorch.org/whl/cpu }
else      { & $p -m pip install -q torch --index-url https://download.pytorch.org/whl/cu124 }
& $p -m pip install -q "transformers>=5.22.1,<5.28" "peft>=0.21.2,<1" "accelerate>=1.6,<2" "safetensors>=0.5,<1" "bitsandbytes>=0.45,<1" gdown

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

# 4. The merged arm C model from Drive: one zip, checked against the hash the merge run printed,
# then expanded to C:\forge\models\forge-armC-merged.
$modelZip = Join-Path $work 'forge-armC-merged.zip'
$modelZipSha256 = '8476bfc7bb1c12c7179e9887a106ab36222e1438855ae8123a50a7d0d4ffd3d8'
$modelsRoot = Join-Path $env:SystemDrive 'forge\models'
$modelDir = Join-Path $modelsRoot 'forge-armC-merged'
if (-not (Test-Path $modelZip)) {
  & $p -m gdown "https://drive.google.com/uc?id=1fxBGadH1ESBV-Ax3Tmx7AD4-G2fcz1iv" -O $modelZip
}
$zipHash = (Get-FileHash -Path $modelZip -Algorithm SHA256).Hash.ToLower()
if ($zipHash -ne $modelZipSha256) {
  throw "STOP. Do not score. The downloaded model is not the file the merge run produced: expected $modelZipSha256, got $zipHash. Delete $modelZip and run this script again to download it once more."
}

# The zip holds one folder, forge-armC-merged. About 3.1 GB packed, 3.1 GB expanded.
if (-not (Test-Path (Join-Path $modelDir 'config.json'))) {
  $drive = [System.IO.DriveInfo]::new($modelsRoot)
  $free = [math]::Round($drive.AvailableFreeSpace / 1GB, 1)
  if ($drive.AvailableFreeSpace -lt 3.4GB) {
    throw "Not enough free space on $($drive.Name): $free GB free, about 3.4 GB needed to expand the model."
  }
  New-Item -ItemType Directory -Force $modelsRoot | Out-Null
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  [System.IO.Compression.ZipFile]::ExtractToDirectory($modelZip, $modelsRoot, $true)
}

# What forge_score_offline.py needs in a merged folder: config.json with architectures,
# model*.safetensors weights, the tokenizer files, and no adapter_config.json (that would make the
# scorer load it as an adapter). Checked here so a half-copied folder fails with a plain message.
if (-not (Test-Path (Join-Path $modelDir 'config.json'))) {
  throw "The merged model folder has no config.json: $modelDir. Delete it and run this script again."
}
$modelWeights = Get-ChildItem -Path $modelDir -Filter 'model*.safetensors' -File -ErrorAction SilentlyContinue
if ($null -eq $modelWeights) {
  throw "The merged model folder has no model*.safetensors weights: $modelDir. Delete it and run this script again."
}
if (Test-Path (Join-Path $modelDir 'adapter_config.json')) {
  throw "The merged model folder contains adapter_config.json, so the scorer would load it as an adapter: $modelDir. Delete it and run this script again."
}
$hasTokenizer = (Test-Path (Join-Path $modelDir 'tokenizer.json')) -or ((Test-Path (Join-Path $modelDir 'vocab.json')) -and (Test-Path (Join-Path $modelDir 'merges.txt')))
if (-not $hasTokenizer) {
  throw "The merged model folder has no tokenizer files (tokenizer.json, or vocab.json with merges.txt): $modelDir. Delete it and run this script again."
}
$weightGb = [math]::Round((($modelWeights | Measure-Object -Property Length -Sum).Sum) / 1GB, 2)
Write-Host "Model ready: $modelDir ($weightGb GB of weights)."
Write-Host "The zip stays at $modelZip; delete it to free 3.1 GB."

# 4b. The scanner's evidence for every function in the map (arm C's prompt)
& node (Join-Path $work 'VulnForge\scripts\forge_project_evidence.mjs') `
  (Join-Path $work (Join-Path 'VulnForge' $cfg.map)) `
  (Join-Path $work $Project) (Join-Path $work 'evidence.jsonl')
if ($LASTEXITCODE -ne 0 -or -not (Test-Path (Join-Path $work 'evidence.jsonl'))) {
  throw "The evidence step failed. Copy the red error above and send it."
}

# 5. Score with the merged folder. Arm C: the merged fingerprint starts ba9b3451 and the threshold
# is -0.4062; both are printed in the output file.
$device = if ($Cpu) { 'cpu' } else { 'cuda' }
$limit  = if ($Cpu) { 40 } else { $cfg.limit }
Set-Location (Join-Path $work 'VulnForge\scripts')
& $p forge_score_offline.py --project (Join-Path $work $Project) `
  --map (Join-Path $work (Join-Path 'VulnForge' $cfg.map)) `
  --evidence (Join-Path $work 'evidence.jsonl') `
  --model $modelDir --out (Join-Path $PSScriptRoot $cfg.out) `
  --mode both --threshold -0.4062 `
  --model-id "Qwen/Qwen2.5-Coder-1.5B-Instruct+forge-arm-c-merged" `
  --device $device --limit $limit
$outFile = Join-Path $PSScriptRoot $cfg.out
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $outFile)) {
  Write-Host "FAILED: no scores file was written. Copy the red error above and send it." -ForegroundColor Red
  exit 1
}
$fingerprint = (Get-Content $outFile -Raw | ConvertFrom-Json).adapterSha256
if ($fingerprint -notlike 'ba9b3451*') {
  Write-Host "NOTE: the merged fingerprint is $($fingerprint.Substring(0, [Math]::Min(8, $fingerprint.Length))), not ba9b3451, the merged arm C model the merge verification ran on. Check the model folder before using these scores." -ForegroundColor Yellow
}
Write-Host "Done. Send $outFile"
