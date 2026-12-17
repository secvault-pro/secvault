param(
    [string]$DbPath = "demo_data/secvault_demo.db"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    Write-Host "[SecVault] Creazione ambiente virtuale .venv e installazione dipendenze..." -ForegroundColor Cyan
    python -m venv .venv
    & $VenvPython -m pip install --upgrade pip
    & $VenvPython -m pip install -e ".[dev]"
}

if (-not $env:SECVAULT_DEMO_PASSPHRASE) {
    $sec = Read-Host "Inserisci una Master Password dimostrativa per inizializzare il vault" -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try {
        $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
    $env:SECVAULT_DEMO_PASSPHRASE = $plain
}

Write-Host "[SecVault] Generazione vault dimostrativo Multi-DEK + Honey-Section..." -ForegroundColor Cyan
& $VenvPython scripts/demo_seed.py --db $DbPath

$env:SECVAULT_DB_PATH = $DbPath
Remove-Item Env:\SECVAULT_DEMO_PASSPHRASE -ErrorAction SilentlyContinue

Write-Host "[SecVault] Avvio Dashboard Web locale Streamlit su http://localhost:8501 ..." -ForegroundColor Green
& $VenvPython -m streamlit run secvault/ui/app.py
