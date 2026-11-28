$ErrorActionPreference = 'Stop'
$dest = Read-Host 'Existing Agent directory (example C:\Users\YourName\Desktop\Agent)'
$dest = (Resolve-Path -LiteralPath $dest).Path
if (!(Test-Path -LiteralPath (Join-Path $dest 'config.json')) -or !(Test-Path -LiteralPath (Join-Path $dest 'agent.py'))) { throw 'Existing Agent/config not found' }
$task = Get-ScheduledTask -TaskName 'PCControlAgentV2' -ErrorAction Stop
Stop-ScheduledTask -TaskName 'PCControlAgentV2' -ErrorAction Stop
$backup=Join-Path $dest ('agent.backup-'+(Get-Date -Format yyyyMMdd-HHmmss)+'.py')
Copy-Item -LiteralPath (Join-Path $dest 'agent.py') -Destination $backup
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'agent.py') -Destination (Join-Path $dest 'agent.py') -Force
try { Start-ScheduledTask -TaskName 'PCControlAgentV2' -ErrorAction Stop } catch { Copy-Item -LiteralPath $backup -Destination (Join-Path $dest 'agent.py') -Force; Start-ScheduledTask -TaskName 'PCControlAgentV2'; throw }
Write-Host "Agent updated. Configuration preserved. Backup: $backup"
