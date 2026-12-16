param(
    [string]$ExePath = (Join-Path $PSScriptRoot "..\..\target\release\syszen.exe"),
    [ValidateRange(0, 3600)]
    [int]$DelaySeconds = 15
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
    throw "syszen.exe was not found at '$ExePath'. Build it first from the repository root (cargo build --release --locked) or run packaging/windows/bootstrap.ps1."
}
$Resolved = (Resolve-Path -LiteralPath $ExePath).Path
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
