
using namespace System.IO
using namespace System.Collections.Generic

param(
    [Parameter(Mandatory, Position = 0)]
    [DirectoryInfo]$Example,

    [Parameter(Position = 1, ValueFromRemainingArguments)]
    [string[]]$Arguments
)

$ErrorActionPreference = "Stop"

$Configuration = "debug"

$Parameters = [List[string]]::new()

$Features = [List[string]]::new()

foreach ($Argument in $Arguments) {
    if ($Argument -in @("debug", "release")) {
        $Configuration = $Argument
    }
    elseif ($Argument -in @("profile", "trace")) {
        $Features.Add($Argument)
    }
    else {
        $Parameters.Add($Argument)
    }
}

$Language = Split-Path (Split-Path $Example -Parent) -Leaf

$Build = @("build", "--bin", "obfuscator")

if ($Configuration -eq "release") {
    $Build += "--release"
}

if ($Features.Count -gt 0) {
    $Build += @("--features", ($Features -join ","))
}

cargo @Build

if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

switch ($Language) {
    "rust" {
        $Manifest = Join-Path $Example.FullName "Cargo.toml"

        if ($Configuration -eq "release") {
            cargo build --manifest-path $Manifest --release
        }
        else {
            cargo build --manifest-path $Manifest
        }

        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

        $Metadata = cargo metadata --manifest-path $Manifest --format-version 1 --no-deps | ConvertFrom-Json

        $Manifest = [Path]::GetFullPath($Manifest)

        $Package = $Metadata.packages |
        Where-Object { [Path]::GetFullPath($_.manifest_path) -eq $Manifest } |
        Select-Object -First 1

        $Target = $Package.targets |
        Where-Object { $_.kind -contains "bin" } |
        Select-Object -First 1

        $Source = Join-Path $Metadata.target_directory "$Configuration/$($Target.name).exe"
    }

    "cpp" {
        $Main = Join-Path $Example.FullName "main.cpp"
        $Source = Join-Path $Example.Parent.Parent.FullName "$($Example.Name).exe"

        if ($Configuration -eq "release") {
            g++ $Main -o $Source -O2
        }
        else {
            g++ $Main -o $Source -O0 -g
        }

        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }

    default {
        throw "Unsupported language: $Language"
    }
}

$Source = [Path]::GetFullPath($Source)
$Obfuscator = Join-Path $PWD "target/$Configuration/obfuscator.exe"

& $Obfuscator @Parameters $Source

if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$Destination = [Path]::ChangeExtension($Source, ".protected.exe")

& $Destination

$Code = $LASTEXITCODE

# Remove-Item $Source -Force -ErrorAction SilentlyContinue
# Remove-Item $Destination -Force -ErrorAction SilentlyContinue

exit $Code
