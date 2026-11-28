$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (!(Test-Path .venv\Scripts\python.exe)) { python -m venv .venv }
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw 'pip failed' }
if (!(Test-Path config.json)) {
  $secret = Read-Host 'Railway AGENT_SECRET' -AsSecureString
  $plain = [Net.NetworkCredential]::new('', $secret).Password
  if ([string]::IsNullOrWhiteSpace($plain)) { throw 'Missing secret' }
  @{AGENT_SECRET=$plain; RAILWAY_URL='https://alisa-kompyuter-production.up.railway.app'} | ConvertTo-Json | Set-Content -Encoding UTF8 config.json
  $plain=$null
}
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute "$PSScriptRoot\.venv\Scripts\pythonw.exe" -Argument ('"'+$PSScriptRoot+'\agent.py"') -WorkingDirectory $PSScriptRoot
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName 'PCControlAgentV2' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName 'PCControlAgentV2'
Write-Host 'Agent scheduled at Windows logon.'
