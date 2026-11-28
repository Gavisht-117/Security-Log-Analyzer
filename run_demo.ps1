param([switch]$CheckOnly)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$bundledPython = Join-Path $env:USERPROFILE '.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe'
$projectPython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
$workspacePython = Join-Path (Split-Path $PSScriptRoot -Parent) '.venv\Scripts\python.exe'
$pythonCandidates = @($workspacePython, $projectPython, $bundledPython, 'E:\python\python.exe')
foreach ($commandName in @('python', 'py')) {
    $resolvedCommand = Get-Command $commandName -ErrorAction SilentlyContinue
    if ($resolvedCommand) { $pythonCandidates += $resolvedCommand.Source }
}
$selectedPython = $null
foreach ($candidate in $pythonCandidates) {
    if (-not (Test-Path -LiteralPath $candidate)) { continue }
    $probePassed = $false
    try {
        & $candidate -c "import sys; assert sys.version_info >= (3,11)" 2>$null
        $probePassed = $LASTEXITCODE -eq 0
    } catch { }
    if ($probePassed) { $selectedPython = $candidate; break }
}
if (-not $selectedPython) {
    Write-Host 'Python 3.11 or newer is needed for the live demo. You can also run the included notebook in Google Colab.'
    Read-Host 'Press Enter to close'
    exit 1
}
$dependenciesReady = $false
try {
    & $selectedPython -c "import bootstrap; import sklearn, joblib; assert sklearn.__version__ == '1.7.2'" 2>$null
    $dependenciesReady = $LASTEXITCODE -eq 0
} catch { }
if (-not $dependenciesReady) {
    Write-Host 'Installing the project Python environment. This first setup needs internet.'
    & $selectedPython -m venv (Join-Path $PSScriptRoot '.venv')
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the Python environment.' }
    $selectedPython = $projectPython
    & $selectedPython -m pip install -r (Join-Path $PSScriptRoot 'requirements.txt')
    if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed.' }
}
if ($CheckOnly) { Write-Host "Python and model dependencies ready: $selectedPython"; exit 0 }
& $selectedPython (Join-Path $PSScriptRoot 'serve.py')
if ($LASTEXITCODE -ne 0) { Read-Host 'The demo stopped with an error. Press Enter to close' }
