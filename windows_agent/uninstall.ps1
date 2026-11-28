Stop-ScheduledTask -TaskName 'PCControlAgentV2' -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName 'PCControlAgentV2' -Confirm:$false -ErrorAction SilentlyContinue
Write-Host 'Scheduled task removed; files and configuration retained.'
