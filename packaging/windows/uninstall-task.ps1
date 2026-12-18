$TaskName = "syszen-user-daemon"
$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($task -and $task.State -eq "Running") {
    $exe = $null
    $actions = @($task.Actions)
    if ($actions.Count -gt 0 -and $actions[0].Execute -and (Test-Path -LiteralPath $actions[0].Execute -PathType Leaf)) {
        $exe = $actions[0].Execute
    } else {
        $candidates = @(
            (Join-Path $PSScriptRoot "..\..\target\release\syszen.exe"),
            (Join-Path $PSScriptRoot "..\..\syszen.exe"),
            (Join-Path $PSScriptRoot "..\syszen.exe")
        )
        $exe = $candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    }
    $graceful = $false
    if ($exe) {
        & $exe daemon stop
        $graceful = ($LASTEXITCODE -eq 0)
    }
    if (-not $graceful) {
        Write-Warning "Graceful daemon stop was not confirmed; stopping the scheduled task. Applied tweaks will be recovered from the journal on the next daemon start."
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    }
}
if ($task) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
}
Write-Host "Removed Scheduled Task '$TaskName'"
