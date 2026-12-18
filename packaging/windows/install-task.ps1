param(
    [string]$ExePath = "",
    [ValidateRange(0, 3600)]
    [int]$DelaySeconds = 15
)

$ErrorActionPreference = "Stop"
if ($ExePath) {
    $Candidates = @($ExePath)
} else {
    $Candidates = @(
        (Join-Path $PSScriptRoot "..\..\target\release\syszen.exe"),
        (Join-Path $PSScriptRoot "..\..\syszen.exe"),
        (Join-Path $PSScriptRoot "..\syszen.exe")
    )
}
$Found = $Candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if (-not $Found) {
    throw "syszen.exe was not found. Checked: $($Candidates -join '; '). Build it first from the repository root (cargo build --release --locked), run packaging/windows/bootstrap.ps1, or pass -ExePath <path-to-syszen.exe>."
}
$Resolved = (Resolve-Path -LiteralPath $Found).Path
$TaskName = "syszen-user-daemon"
$CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

$Action = New-ScheduledTaskAction -Execute $Resolved -Argument "daemon --foreground" -WorkingDirectory (Split-Path $Resolved)
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $CurrentUser
if ($DelaySeconds -gt 0) {
    $Trigger.Delay = "PT${DelaySeconds}S"
}
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0) -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable
$Principal = New-ScheduledTaskPrincipal -UserId $CurrentUser -LogonType Interactive -RunLevel Limited

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Principal $Principal -Description "syszen autonomous Windows optimizer" -Force | Out-Null
Write-Host "Installed Scheduled Task '$TaskName' -> $Resolved"
