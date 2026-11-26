param(
    [int]$Count = 1,
    [string]$Seed = "C0FFEE",
    [string]$Out = "puzzles"
)

$ErrorActionPreference = "Stop"

Push-Location $PSScriptRoot

try {
    $env:BINSAFE_CREATE_PUZZLES = $Count
    $env:BINSAFE_SEED = $Seed
    $env:BINSAFE_PUZZLES = Join-Path $PSScriptRoot $Out
    cargo test -p tests create_puzzles -- --test-threads=1 --nocapture
}
finally {
    Pop-Location
}
