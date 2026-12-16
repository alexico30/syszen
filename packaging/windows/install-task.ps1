param(
    [string]$ExePath = (Join-Path $PSScriptRoot "..\..\target\release\syszen.exe")
)

$ErrorActionPreference = "Stop"
$Resolved = (Resolve-Path $ExePath).Path
$TaskName = "syszen-user-daemon"

$Action = New-ScheduledTaskAction -Execute $Resolved -Argument "daemon --foreground"
$Trigger = New-ScheduledTaskTrigger -AtLogOn
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0)

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Description "syszen autonomous Windows optimizer" -Force | Out-Null
Write-Host "Installed Scheduled Task '$TaskName' -> $Resolved"
