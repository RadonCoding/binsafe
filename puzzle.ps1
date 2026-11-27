param(
    [Parameter(Position = 0)]
    [string]$Example = "examples/cpp/puzzle",

    [Parameter(Position = 1, ValueFromRemainingArguments)]
    [string[]]$Arguments
)

$ErrorActionPreference = "Stop"

& "$PSScriptRoot/example.ps1" $Example release --virtualization --puzzle @Arguments
