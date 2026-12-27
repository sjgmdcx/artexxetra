# Sends this machine's Windows events to ARTEXXETRA, one to a line, as the XML
# Windows writes them. Run it as an administrator, as a scheduled task that
# starts with the machine.
#
#   .\collect-windows.ps1 -Out C:\ProgramData\artexxetra\events.jsonl
#   .\collect-windows.ps1 -Url https://artexxetra.internal:8443/intake/host `
#       -Ca intake.crt -HeaderFile artexxetra.header
#
# It starts with what happens from now on. Events are lost if a log is cleared
# or fills and wraps before they are read. It has not been run on a real
# Windows machine yet.
param(
    [string]$Out,
    [string]$Url,
    [string]$Ca = "intake.crt",
    # Holds one line: Authorization: Bearer TOKEN
    [string]$HeaderFile = "artexxetra.header",
    [int]$Every = 5
)

if ([bool]$Out -eq [bool]$Url) { throw "Give -Out, a file, or -Url, the service's /intake/host address." }

$ids = @{
    "Microsoft-Windows-Sysmon/Operational"           = 1, 3, 4, 11, 13, 22
    "Microsoft-Windows-PowerShell/Operational"       = @(4104)
    "Microsoft-Windows-Windows Defender/Operational" = 5001, 5007, 5010, 5012
    "Security"                                       = 1102, 4688
    "System"                                         = 104, 7040
}

# A batch is at most 1 MiB, so this many lines of under 64 KiB always fit.
$most = 15

# The newest record of each log, so that only later ones are sent.
function Newest($log) {
    $e = Get-WinEvent -LogName $log -MaxEvents 1 -ErrorAction SilentlyContinue
    if ($e) { [long]$e.RecordId } else { [long]0 }
}
$last = @{}
foreach ($log in $ids.Keys) { $last[$log] = Newest $log }

while ($true) {
    $more = $false
    foreach ($log in $ids.Keys) {
        if ((Newest $log) -lt $last[$log]) { $last[$log] = [long]0 } # the log was cleared
        $wanted = ($ids[$log] | ForEach-Object { "EventID=$_" }) -join " or "
        $query = "*[System[($wanted) and EventRecordID>$($last[$log])]]"
        $events = @(Get-WinEvent -LogName $log -FilterXPath $query -Oldest -MaxEvents $most -ErrorAction SilentlyContinue)
        if ($events.Count -eq 0) { continue }
        # A line over 64 KiB is refused, so it is left out.
        $lines = @($events | ForEach-Object { $_.ToXml() -replace "`r", "&#13;" -replace "`n", "&#10;" } |
                Where-Object { [Text.Encoding]::UTF8.GetByteCount($_) -lt 65000 })
        if ($lines.Count -gt 0 -and $Out) {
            Add-Content -LiteralPath $Out -Value $lines -Encoding UTF8
        }
        elseif ($lines.Count -gt 0) {
            $batch = New-TemporaryFile
            [IO.File]::WriteAllLines($batch.FullName, [string[]]$lines)
            curl.exe --silent --show-error --fail --cacert $Ca -H "@$HeaderFile" --data-binary "@$($batch.FullName)" $Url | Out-Null
            $sent = $LASTEXITCODE -eq 0
            Remove-Item $batch.FullName
            if (-not $sent) { continue } # try again next time
        }
        $last[$log] = [long]$events[-1].RecordId
        $more = $true
    }
    if (-not $more) { Start-Sleep -Seconds $Every }
}
