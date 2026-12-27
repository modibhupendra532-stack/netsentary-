# Current-user background operation. Login registration is a separate opt-in action.
[CmdletBinding(SupportsShouldProcess)]
param([ValidateSet('Preview','Start','Status','Stop','Install','Remove')][string]$Action = 'Preview')
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$python = (Resolve-Path -LiteralPath (Join-Path $root '.venv\Scripts\python.exe')).Path
$config = (Resolve-Path -LiteralPath (Join-Path $root 'config\settings.yaml')).Path
$operator = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot 'operations.py')).Path
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$name = 'NetSentry Passive Monitor ' + $user.User.Value
$arguments = '"{0}" --config "{1}" supervise' -f $operator,$config
if ($Action -eq 'Start') {
    if ($PSCmdlet.ShouldProcess('Current login','Start NetSentry passive supervisor')) {
        Start-Process -FilePath $python -ArgumentList $arguments -WorkingDirectory $root -WindowStyle Hidden
    }
    return
}
if ($Action -in 'Status','Stop') {
    if ($Action -eq 'Status' -or $PSCmdlet.ShouldProcess('Supervisor','Request graceful stop')) {
        & $python $operator --config $config $Action.ToLowerInvariant()
        if ($LASTEXITCODE) { throw 'NetSentry operation failed' }
    }
    return
}
if ($Action -eq 'Remove') {
    $installed = Get-ScheduledTask -TaskName $name
    if ($installed.Actions.Execute -ne $python -or $installed.Actions.Arguments -ne $arguments) {
        throw 'The registration belongs to another installation.'
    }
    if ($PSCmdlet.ShouldProcess($name,'Remove current-user startup')) {
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
    }
    return
}
$job = New-ScheduledTaskAction -Execute $python -Argument $arguments -WorkingDirectory $root
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user.Name
$principal = New-ScheduledTaskPrincipal -UserId $user.Name -LogonType Interactive -RunLevel Limited
$options = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 2) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$task = New-ScheduledTask -Action $job -Trigger $trigger -Principal $principal -Settings $options -Description 'NetSentry passive monitoring, verified local backup and audit checks.'
if ($Action -eq 'Preview') {
    [PSCustomObject]@{ LoginTrigger=$task.Triggers.Count; RunLevel=$task.Principal.RunLevel; RestartCount=$task.Settings.RestartCount; Registered=$false }
    return
}
if ($PSCmdlet.ShouldProcess($name,'Register passive monitor for future logins')) {
    Register-ScheduledTask -TaskName $name -InputObject $task
}
