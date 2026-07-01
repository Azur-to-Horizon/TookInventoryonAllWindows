# ============================================================
# 3-InCaseOfFailure_RebuildFromLOGtoCSV.ps1
# Reconstruit le CSV depuis le fichier log en cas de perte
# Parse les lignes SVC= ET les lignes HW | pour recuperer les infos CPU/RAM
# ============================================================

# --- Parametres ---
$logPath  = "C:\temp\logs\inventory_db_20260324_1122.log"
$csvOut   = "C:\temp\resultats_check_infracarto_REBUILT.csv"

# ============================================================
# Passe 1 : collecte des lignes HW par serveur
# Format : "yyyyMMdd HH:mm | INFO  | SERVEUR | HW | Sockets=1 | PhysicalCores=8 | LogicalCores=8 | Vendor=AMD | Freq=2.44GHz | Model=AMD EPYC 7763 64-Core Processor | RAM=32GB"
# On stocke dans une hashtable : cle = serveur, valeur = PSCustomObject HW
# ============================================================
$hwMap = @{}

foreach ($line in Get-Content $logPath -Encoding UTF8) {

    if ($line -notmatch "\| INFO\s+\|" -or $line -notmatch "\| HW \|") { continue }

    if ($line -match "^\d{8} \d{2}:\d{2} \| INFO\s+\| (.+?)\s+\| HW \|(.+)$") {
        $server  = $matches[1].Trim()
        $hwPart  = $matches[2]

        $sockets  = if ($hwPart -match "Sockets=(\d+)")       { [int]$matches[1] }    else { $null }
        $phyCores = if ($hwPart -match "PhysicalCores=(\d+)") { [int]$matches[1] }    else { $null }
        $logCores = if ($hwPart -match "LogicalCores=(\d+)")  { [int]$matches[1] }    else { $null }
        $vendor   = if ($hwPart -match "Vendor=([^|]+)")      { $matches[1].Trim() }  else { "" }
        $freq     = if ($hwPart -match "Freq=([\d\.]+)GHz")   { $matches[1].Trim() }  else { "" }
        $model    = if ($hwPart -match "Model=([^|]+)")       { $matches[1].Trim() }  else { "" }
        $ram      = if ($hwPart -match "RAM=([\d\.]+)GB")     { $matches[1].Trim() }  else { "" }

        # On garde la derniere ligne HW trouvee pour ce serveur
        $hwMap[$server] = [PSCustomObject]@{
            CPUSockets    = $sockets
            PhysicalCores = $phyCores
            LogicalCores  = $logCores
            CPUVendor     = $vendor
            CPUFreqGHz    = $freq
            CPUModel      = $model
            MemoryGB      = $ram
        }
    }
}

Write-Host "HW entries trouvees dans le log : $($hwMap.Count)" -ForegroundColor Cyan

# ============================================================
# Passe 2 : collecte des lignes SVC= et enrichissement avec HW
# Format : "yyyyMMdd HH:mm | INFO  | SERVEUR | SVC=... | TYPE=... | STATUS=... | PORTS=... | BUILD=... | BIN=..."
# ============================================================
$results = [System.Collections.Generic.List[PSCustomObject]]::new()

foreach ($line in Get-Content $logPath -Encoding UTF8) {

    if ($line -notmatch "\| INFO\s+\|" -or $line -notmatch "SVC=") { continue }

    if ($line -match "^\d{8} \d{2}:\d{2} \| INFO\s+\| (.+?)\s+\| SVC=(.+)$") {
        $ts     = ($line -split "\|")[0].Trim()
        $server = $matches[1].Trim()
        $rest   = $matches[2]

        $svc    = if ($rest -match "SVC=([^|]+)")    { $matches[1].Trim() } else { "" }
        $type   = if ($rest -match "TYPE=([^|]+)")   { $matches[1].Trim() } else { "" }
        $status = if ($rest -match "STATUS=([^|]+)") { $matches[1].Trim() } else { "" }
        $ports  = if ($rest -match "PORTS=([^|]+)")  { $matches[1].Trim() } else { "" }
        $build  = if ($rest -match "BUILD=([^|]+)")  { $matches[1].Trim() } else { "" }
        $bin    = if ($rest -match "BIN=(.+)$")      { $matches[1].Trim() } else { "" }

        # Recuperation des infos HW associees a ce serveur
        $hw = $hwMap[$server]

        $results.Add([PSCustomObject]@{
            Timestamp     = $ts
            ServerName    = $server
            ServiceName   = $svc
            DBType        = $type
            Status        = $status
            Ports         = $ports
            OSBuild       = $build
            CPUSockets    = if ($hw) { $hw.CPUSockets    } else { "" }
            PhysicalCores = if ($hw) { $hw.PhysicalCores } else { "" }
            LogicalCores  = if ($hw) { $hw.LogicalCores  } else { "" }
            CPUVendor     = if ($hw) { $hw.CPUVendor     } else { "" }
            CPUFreqGHz    = if ($hw) { $hw.CPUFreqGHz    } else { "" }
            CPUModel      = if ($hw) { $hw.CPUModel      } else { "" }
            MemoryGB      = if ($hw) { $hw.MemoryGB      } else { "" }
            BinaryPath    = $bin
        })
    }
}

# ============================================================
# Export CSV
# ============================================================
if ($results.Count -eq 0) {
    Write-Host "Aucune ligne SVC trouvee dans le log : $logPath" -ForegroundColor Yellow
} else {
    $results | Export-Csv -Path $csvOut -NoTypeInformation -Encoding UTF8 -Delimiter ";"
    Write-Host "CSV reconstruit : $csvOut ($($results.Count) lignes)" -ForegroundColor Green
    Write-Host "Serveurs avec HW renseigne : $(($results | Where-Object { $_.CPUSockets -ne '' }).Count)" -ForegroundColor Cyan
    Write-Host "Serveurs sans HW           : $(($results | Where-Object { $_.CPUSockets -eq '' }).Count)" -ForegroundColor Yellow
}
