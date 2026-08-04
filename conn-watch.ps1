<#
  vHack Connection Watch (PowerShell, Windows)
  -----------------------------------------------------------------------
  Lists EVERY remote endpoint the game process talks to, live.

  This answers "is NC Miner using a different host?" without touching DNS
  or the hosts file. It reads the OS connection table directly, so it sees
  connections made by hard-coded IPs too (which DNS logging cannot catch).

  Usage (normal or Administrator PowerShell):
    powershell -ExecutionPolicy Bypass -File conn-watch.ps1
    powershell -ExecutionPolicy Bypass -File conn-watch.ps1 -Match "vhack|unity|Revolution"

  Open the game, then open the NC Miner screen and watch for NEW lines.
  Press Ctrl+C to stop and print the summary.
#>

param(
  [string]$Match = "vhack|hack|revolution",
  [int]$IntervalMs = 700
)

$seen = @{}

Write-Host "------------------------------------------------------------"
Write-Host " vHack Connection Watch"
Write-Host " Process filter : $Match"
Write-Host " Poll interval  : $IntervalMs ms"
Write-Host "------------------------------------------------------------"
Write-Host " Open the game, then open NC Miner. Watch for NEW lines."
Write-Host ""

try {
  while ($true) {
    $procs = Get-Process | Where-Object { $_.ProcessName -match $Match }

    if (-not $procs) {
      Start-Sleep -Milliseconds $IntervalMs
      continue
    }

    foreach ($p in $procs) {
      $conns = Get-NetTCPConnection -OwningProcess $p.Id -ErrorAction SilentlyContinue
      foreach ($c in $conns) {
        if ($c.RemoteAddress -eq "0.0.0.0" -or $c.RemoteAddress -eq "::") { continue }

        $key = "$($p.ProcessName):$($c.RemoteAddress):$($c.RemotePort)"
        if ($seen.ContainsKey($key)) {
          $seen[$key] = $seen[$key] + 1
          continue
        }
        $seen[$key] = 1

        # Reverse lookup so you can see the hostname behind the IP
        $host_name = ""
        try {
          $host_name = [System.Net.Dns]::GetHostEntry($c.RemoteAddress).HostName
        } catch {
          $host_name = "(no PTR)"
        }

        $ts = (Get-Date).ToString("HH:mm:ss.fff")
        Write-Host "$ts [NEW] $($p.ProcessName) (pid $($p.Id)) -> $($c.RemoteAddress):$($c.RemotePort)  $($c.State)  $host_name"
      }
    }

    Start-Sleep -Milliseconds $IntervalMs
  }
}
finally {
  Write-Host ""
  Write-Host "---- SUMMARY: every remote endpoint observed ----"
  if ($seen.Count -eq 0) {
    Write-Host " (nothing observed - is the process filter correct?)"
    Write-Host " Try: Get-Process | Select-Object Id, ProcessName | Sort-Object ProcessName"
  }
  $seen.GetEnumerator() | Sort-Object -Property Value -Descending | ForEach-Object {
    Write-Host ("{0,6}x  {1}" -f $_.Value, $_.Key)
  }
}
