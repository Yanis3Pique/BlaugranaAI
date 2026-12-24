# Registers only the explicitly requested current-user daily wallpaper task.
# Run from a normal PowerShell terminal. Do not bypass execution policy.
param([switch]$Install, [Parameter(Mandatory=$true)][ValidatePattern('^run-[0-9a-f]{20}$')][string]$RunId)
$ErrorActionPreference = 'Stop'
if (-not $Install) { throw 'Explicit -Install flag required.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principalCheck = New-Object Security.Principal.WindowsPrincipal($identity)
if ($principalCheck.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from a normal, non-administrator terminal.'
}
$root = (Get-Item -LiteralPath $PSScriptRoot).FullName
$drive = [System.IO.DriveInfo]::new([System.IO.Path]::GetPathRoot($root))
if ($drive.DriveType -ne [System.IO.DriveType]::Fixed) { throw 'Use a local fixed drive.' }
$python = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) { throw 'Existing .venv Python not found.' }
if (-not (Test-Path -LiteralPath (Join-Path $root 'src\blaugrana\daily_task.py') -PathType Leaf)) { throw 'Phase 8B files not found.' }
$taskName = 'BlaugranaAI Daily Wallpaper'
$taskPath = '\'
if (Get-ScheduledTask -TaskName $taskName -TaskPath $taskPath -ErrorAction SilentlyContinue) {
    throw 'Task already exists. Inspect it; this installer will not overwrite it.'
}
$argString = "-E -s -B -m src.blaugrana.daily_task --apply --authorized-use --run $RunId"
$action = New-ScheduledTaskAction -Execute $python -Argument $argString -WorkingDirectory $root
$trigger = New-ScheduledTaskTrigger -Daily -At (Get-Date -Hour 8 -Minute 0 -Second 0)
$principal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 40) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $taskName -TaskPath $taskPath -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings -Description 'BlaugranaAI: verified new-gallery desktop wallpaper, daily at 08:00 local time.' | Out-Null
try {
    $actual = Get-ScheduledTask -TaskName $taskName -TaskPath $taskPath
    if ($actual.Principal.RunLevel -ne 'Limited' -or $actual.Principal.LogonType -ne 'Interactive' -or
        @($actual.Actions).Count -ne 1 -or $actual.Actions[0].Execute -ne $python -or
        $actual.Actions[0].Arguments -ne $argString -or $actual.Actions[0].WorkingDirectory -ne $root -or
        $actual.Settings.MultipleInstances -ne 'IgnoreNew' -or @($actual.Triggers).Count -ne 1) {
        throw 'Task readback mismatch.'
    }
    $actualUser = $actual.Principal.UserId
    if ($actualUser -ne $identity.Name -and $actualUser -ne $identity.User.Value) {
        throw 'Task user readback mismatch.'
    }
    $actualTime = [datetime]::Parse($actual.Triggers[0].StartBoundary)
    if ($actualTime.Hour -ne 8 -or $actualTime.Minute -ne 0 -or $actual.Triggers[0].DaysInterval -ne 1) {
        throw 'Task trigger readback mismatch.'
    }
} catch {
    Disable-ScheduledTask -TaskName $taskName -TaskPath $taskPath | Out-Null
    throw
}
Write-Host '[PASS] Registered and read back 08:00 interactive, limited-user task.'
Get-ScheduledTaskInfo -TaskName $taskName -TaskPath $taskPath
