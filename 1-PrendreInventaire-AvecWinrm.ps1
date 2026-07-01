# ============================================================
# Inventory-DBServices.ps1  v9
# Inventaire des services de bases de données sur serveurs distants
# Log enrichi : timestamp, hostname, service, type BDD, binaire, ports, hardware
# v8 : collecte CPU/RAM meme si aucun service BDD n'est detecte
# v9 : detection etendue - MariaDB, MongoDB, Redis, Couchbase, DB2, Sybase/SAP ASE,
#      Firebird, InterBase, Cassandra, CouchDB, Neo4j, InfluxDB, Elasticsearch,
#      Memcached, RavenDB, Percona, CockroachDB, TimescaleDB, Teradata, Informix
# Compatibilite : Windows 2003/2008/2012/2016/2019/2022 (WMI, netstat fallback)
# ============================================================

# --- Mode DEBUG : $true = messages d'erreur complets, $false = tronqués à 80 cars ---
$DEBUG_MODE  = $false

$timestamp   = Get-Date -Format "yyyyMMdd_HHmm"
$servers     = Get-Content "D:\Exploit\PARAM\servers_infra.txt"
$csvPath     = "C:\temp\resultats_check_infracarto_$timestamp.csv"
$logDir      = "C:\temp\logs"
$logPath     = "$logDir\inventory_db_$timestamp.log"

# Timeout WinRM : OpenTimeout = temps max pour etablir la connexion
#                 OperationTimeout = temps max pour l'execution du scriptblock
$opt = New-PSSessionOption -OpenTimeout 15000 -OperationTimeout 30000

if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir | Out-Null }

# --- Fonction de log ---
function Write-Log {
    param(
        [string]$Level,
        [string]$Server,
        [string]$Message
    )
    $ts   = Get-Date -Format "yyyyMMdd HH:mm"
    $line = "$ts | $($Level.PadRight(5)) | $($Server.PadRight(25)) | $Message"
    Add-Content -Path $logPath -Value $line -Encoding UTF8
    switch ($Level) {
        "ERROR" { Write-Host $line -ForegroundColor Red    }
        "WARN"  { Write-Host $line -ForegroundColor Yellow }
        default { Write-Host $line -ForegroundColor Cyan   }
    }
}

# --- Nettoyage et troncature conditionnelle des messages d'erreur ---
function Format-ErrMsg {
    param(
        [string]$Msg,
        [bool]$DebugMode = $false
    )
    $clean = $Msg -replace "`r`n|`n|`r", " " `
                  -replace "`t",         " " `
                  -replace "\s{2,}",     " " `
                  -replace '"',          "'"
    if (-not $DebugMode -and $clean.Length -gt 80) {
        return $clean.Substring(0, 80).TrimEnd() + " [...]"
    }
    return $clean
}

# --- Fonction helper : PSCustomObject vide avec toutes les colonnes ---
function New-CsvRow {
    param(
        [string]$Timestamp    = "",
        [string]$ServerName   = "",
        [string]$ServiceName  = "",
        [string]$DisplayName  = "",
        [string]$Status       = "",
        [string]$DBType       = "",
        [string]$Ports        = "",
        [string]$OSBuild      = "",
        [string]$CPUSockets   = "",
        [string]$PhysicalCores= "",
        [string]$LogicalCores = "",
        [string]$CPUVendor    = "",
        [string]$CPUFreqGHz   = "",
        [string]$CPUModel     = "",
        [string]$MemoryGB     = "",
        [string]$BinaryPath   = ""
    )
    return [PSCustomObject]@{
        Timestamp     = $Timestamp
        ServerName    = $ServerName
        ServiceName   = $ServiceName
        DisplayName   = $DisplayName
        Status        = $Status
        DBType        = $DBType
        Ports         = $Ports
        OSBuild       = $OSBuild
        CPUSockets    = $CPUSockets
        PhysicalCores = $PhysicalCores
        LogicalCores  = $LogicalCores
        CPUVendor     = $CPUVendor
        CPUFreqGHz    = $CPUFreqGHz
        CPUModel      = $CPUModel
        MemoryGB      = $MemoryGB
        BinaryPath    = $BinaryPath
    }
}

# ============================================================
# ScriptBlock exécuté sur chaque serveur distant
# ============================================================
$scriptBlock = {

    $results     = @()
    $knownStates = @("Stopped","StartPending","StopPending","Running",
                     "ContinuePending","PausePending","Paused")

    # ----------------------------------------------------------
    # TABLE DE CORRESPONDANCE : pattern service -> type BDD
    # Ordre important : du plus specifique au plus generique
    # Chaque entree : @{ Like = "pattern*" ; NotLike = "exclu*" (optionnel) ; Type = "NomBDD" }
    # ----------------------------------------------------------
    $dbPatterns = @(

        # ---- Microsoft SQL Server ----
        # Exclusions : WID (Windows Internal DB), MSSQLFDL (Full-Text Daemon)
        @{ Like = "MSSQL$*"           ; Type = "SQLServer"      }   # instance nommee
        @{ Like = "MSSQLSERVER"       ; Type = "SQLServer"      }   # instance par defaut
        @{ Like = "MSSQL*"            ; NotLike1 = "*WID*"
                                      ; NotLike2 = "MSSQLFDL*"
                                      ; NotLike3 = "*ORACLEMTS*"
                                      ; Type = "SQLServer"      }

        # ---- MariaDB ----
        @{ Like = "MARIADB*"          ; Type = "MariaDB"        }
        @{ Like = "MARIA DB*"         ; Type = "MariaDB"        }

        # ---- MySQL / Percona Server (fork compatible MySQL) ----
        @{ Like = "MYSQL*"            ; Type = "MySQL"          }
        @{ Like = "PERCONA*"          ; Type = "Percona"        }

        # ---- PostgreSQL / TimescaleDB (extension Postgres) ----
        @{ Like = "POSTGRES*"         ; Type = "PostgreSQL"     }
        @{ Like = "POSTGRESQL*"       ; Type = "PostgreSQL"     }
        @{ Like = "TIMESCALEDB*"      ; Type = "TimescaleDB"    }

        # ---- Oracle ----
        @{ Like = "ORACLESERVICE*"    ; NotLike1 = "*ORACLEMTS*"; Type = "Oracle"        }
        @{ Like = "ORACLEORADB*"      ; Type = "Oracle"         }   # listeners Oracle
        @{ Like = "ORACLEORAHOME*"    ; Type = "Oracle"         }

        # ---- MongoDB ----
        @{ Like = "MONGODB*"          ; Type = "MongoDB"        }
        @{ Like = "MONGOD*"           ; Type = "MongoDB"        }

        # ---- Redis ----
        @{ Like = "REDIS*"            ; Type = "Redis"          }

        # ---- Couchbase ----
        @{ Like = "COUCHBASE*"        ; Type = "Couchbase"      }
        @{ Like = "COUCHBASESVC*"     ; Type = "Couchbase"      }

        # ---- CouchDB ----
        @{ Like = "COUCHDB*"          ; Type = "CouchDB"        }
        @{ Like = "APACHE COUCHDB*"   ; Type = "CouchDB"        }

        # ---- IBM DB2 ----
        @{ Like = "DB2*"              ; Type = "DB2"            }
        @{ Like = "IBM DB2*"          ; Type = "DB2"            }
        @{ Like = "IBMDB2*"           ; Type = "DB2"            }

        # ---- Sybase / SAP ASE / SAP IQ ----
        @{ Like = "SYBASE*"           ; Type = "Sybase"         }
        @{ Like = "SAPASE*"           ; Type = "SAP_ASE"        }
        @{ Like = "SAP ASE*"          ; Type = "SAP_ASE"        }
        @{ Like = "SAPIQ*"            ; Type = "SAP_IQ"         }
        @{ Like = "SAP IQ*"           ; Type = "SAP_IQ"         }
        @{ Like = "SQLANYWHERE*"      ; Type = "SAP_SQLAnywhere"}
        @{ Like = "SQL ANYWHERE*"     ; Type = "SAP_SQLAnywhere"}
        @{ Like = "SQLBACKTRACK*"     ; Type = "SAP_ASE"        }   # backup server Sybase

        # ---- Firebird ----
        @{ Like = "FIREBIRD*"         ; Type = "Firebird"       }
        @{ Like = "FIREBIRDGUARDIAN*" ; Type = "Firebird"       }

        # ---- InterBase (ancetre de Firebird / Embarcadero) ----
        @{ Like = "INTERBASE*"        ; Type = "InterBase"      }
        @{ Like = "IBSERVER*"         ; Type = "InterBase"      }

        # ---- Apache Cassandra ----
        @{ Like = "CASSANDRA*"        ; Type = "Cassandra"      }

        # ---- Neo4j (graphe) ----
        @{ Like = "NEO4J*"            ; Type = "Neo4j"          }

        # ---- InfluxDB (time-series) ----
        @{ Like = "INFLUXDB*"         ; Type = "InfluxDB"       }
        @{ Like = "INFLUX*"           ; Type = "InfluxDB"       }

        # ---- Elasticsearch ----
        @{ Like = "ELASTICSEARCH*"    ; Type = "Elasticsearch"  }

        # ---- Memcached ----
        @{ Like = "MEMCACHED*"        ; Type = "Memcached"      }

        # ---- RavenDB ----
        @{ Like = "RAVENDB*"          ; Type = "RavenDB"        }

        # ---- CockroachDB ----
        @{ Like = "COCKROACHDB*"      ; Type = "CockroachDB"    }
        @{ Like = "COCKROACH*"        ; Type = "CockroachDB"    }

        # ---- Teradata (TD Express installe sur Windows) ----
        @{ Like = "TDEXPRESS*"        ; Type = "Teradata"       }
        @{ Like = "TERADATA*"         ; Type = "Teradata"       }
        @{ Like = "TDSQLENGINEDE*"    ; Type = "Teradata"       }

        # ---- IBM Informix ----
        @{ Like = "INFORMIX*"         ; Type = "Informix"       }
        @{ Like = "IBM INFORMIX*"     ; Type = "Informix"       }

        # ---- Access Database Engine / ACE (surtout pour compatibilite OLE DB) ----
        # generalement pas un service standalone mais peut apparaitre
        @{ Like = "MSACCESS*"         ; Type = "MSAccess"       }

        # ---- Ingres / ActianVector ----
        @{ Like = "INGRES*"           ; Type = "Ingres"         }
        @{ Like = "ACTIAN*"           ; Type = "Actian"         }
        @{ Like = "VECTORWISE*"       ; Type = "Actian"         }

        # ---- Interbase/Advantage Database Server (Sybase ADS) ----
        @{ Like = "ADSSYS*"           ; Type = "Advantage_DB"   }
        @{ Like = "ADVANTAGEDATABASE*"; Type = "Advantage_DB"   }

        # ---- FoxPro / Visual FoxPro (service OLEDB ou wrapper) ----
        @{ Like = "VFPOLEDB*"         ; Type = "FoxPro"         }

        # ---- SQLite service wrapper (rare mais existe en prod embarquee) ----
        @{ Like = "SQLITE*"           ; Type = "SQLite"         }

        # ---- Windows Internal Database (WID - SQL Server embarque) ----
        # Detecte separement (etait exclu avant car souvent du bruit)
        @{ Like = "MSSQL$MICROSOFT##WID" ; Type = "WID"         }
        @{ Like = "MSSQL$MICROSOFT##SSEE"; Type = "WID"         }   # version ancienne

        # ---- SQL Server Reporting Services (moteur BDD embarque) ----
        @{ Like = "REPORTSERVER*"     ; Type = "SSRS"           }

        # ---- SQL Server Integration Services ----
        @{ Like = "MSDTSSERVER*"      ; Type = "SSIS"           }

        # ---- SQL Server Analysis Services ----
        @{ Like = "MSOLAP*"           ; Type = "SSAS"           }
        @{ Like = "MSSQLSERVEROLAPSERVICE*" ; Type = "SSAS"     }
    )

    # ----------------------------------------------------------
    # Fonction interne : resoudre le type BDD d'un service
    # Retourne $null si le service ne correspond a aucun pattern
    # ----------------------------------------------------------
    function Resolve-DBType {
        param([string]$ServiceName, [string]$DisplayName)

        $nameUP    = $ServiceName.ToUpper()
        $displayUP = $DisplayName.ToUpper()

        foreach ($p in $dbPatterns) {
            # Test sur le nom du service ET le nom affiche
            $matchName    = $nameUP    -like $p.Like.ToUpper()
            $matchDisplay = $displayUP -like $p.Like.ToUpper()

            if ($matchName -or $matchDisplay) {
                # Verifier les exclusions eventuelles
                $excluded = $false
                if ($p.NotLike1 -and ($nameUP -like $p.NotLike1.ToUpper())) { $excluded = $true }
                if ($p.NotLike2 -and ($nameUP -like $p.NotLike2.ToUpper())) { $excluded = $true }
                if ($p.NotLike3 -and ($nameUP -like $p.NotLike3.ToUpper())) { $excluded = $true }

                if (-not $excluded) { return $p.Type }
            }
        }
        return $null
    }

    # ----------------------------------------------------------
    # Détection OS pour choix méthode ports
    # (doit etre fait AVANT le filtrage pour etre disponible
    #  meme si aucun service BDD n'est trouve)
    # ----------------------------------------------------------
    $osBuild   = 0
    $useNetTCP = $false
    try {
        $osBuild   = [int](Get-WmiObject Win32_OperatingSystem).BuildNumber
        $useNetTCP = $osBuild -ge 9200   # >= Windows Server 2012
    } catch {
        $osBuild = 0
    }

    # ----------------------------------------------------------
    # Collecte Hardware CPU
    # Effectuee AVANT le filtrage des services pour etre disponible
    # meme si aucun service BDD n'est detecte.
    # Fonctionne sur tous les OS de 2003 a 2022 via WMI Win32_Processor
    # ----------------------------------------------------------
    $cpuSockets       = ""
    $cpuPhysicalCores = ""
    $cpuLogicalCores  = ""
    $cpuVendor        = ""
    $cpuFreqGHz       = ""
    $cpuModel         = ""

    try {
        $cpus       = @(Get-WmiObject Win32_Processor)
        $cpuSockets = $cpus.Count

        # NumberOfLogicalProcessors absent sur tres vieux OS (2003) -> fallback
        $sumLogical = try {
            ($cpus | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum
        } catch { $null }
        $cpuLogicalCores = if ($sumLogical) { $sumLogical } else { "" }

        # NumberOfCores absent sur tres vieux OS -> fallback
        $sumCores = try {
            ($cpus | Measure-Object -Property NumberOfCores -Sum).Sum
        } catch { $null }
        $cpuPhysicalCores = if ($sumCores) { $sumCores } else { "" }

        $firstCPU  = $cpus[0]

        $cpuVendor = switch -Wildcard ($firstCPU.Name.ToUpper()) {
            "*INTEL*" { "Intel" }
            "*AMD*"   { "AMD"   }
            default   { $firstCPU.Manufacturer }
        }

        $cpuFreqGHz = if ($firstCPU.MaxClockSpeed) {
                          [math]::Round($firstCPU.MaxClockSpeed / 1000, 2)
                      } else { "" }

        $cpuModel = ($firstCPU.Name -replace "\s{2,}", " ").Trim()

    } catch {
        $cpuModel = "CPU-Error: $($_.Exception.Message -replace '\s+',' ')"
    }

    # ----------------------------------------------------------
    # Collecte Hardware RAM
    # TotalPhysicalMemory est en octets sur Win32_ComputerSystem
    # ----------------------------------------------------------
    $memGB = ""
    try {
        $cs    = Get-WmiObject Win32_ComputerSystem
        $memKB = $cs.TotalPhysicalMemory
        $memGB = if ($memKB) { [math]::Round($memKB / 1GB, 1) } else { "" }
    } catch {
        $memGB = "MEM-Error: $($_.Exception.Message -replace '\s+',' ')"
    }

    # ----------------------------------------------------------
    # Filtrage des services : on recupere TOUS les services
    # puis on filtre via Resolve-DBType
    # ----------------------------------------------------------
    $allServices = Get-WmiObject Win32_Service
    $services    = @()

    foreach ($svc in $allServices) {
        $dbType = Resolve-DBType -ServiceName $svc.Name -DisplayName $svc.DisplayName
        if ($dbType) {
            # On attache le type resolu directement sur l'objet pour ne pas recalculer
            $svc | Add-Member -NotePropertyName ResolvedDBType -NotePropertyValue $dbType -Force
            $services += $svc
        }
    }

    # ----------------------------------------------------------
    # CAS : aucun service BDD detecte
    # On retourne quand meme une ligne avec le hardware (CPU/RAM)
    # ----------------------------------------------------------
    if (-not $services -or $services.Count -eq 0) {
        $results += [PSCustomObject]@{
            ServiceName   = "No DB Services Found"
            DisplayName   = ""
            Status        = "N/A"
            DBType        = "None"
            BinaryPath    = ""
            Ports         = "N/A"
            OSBuild       = $osBuild
            CPUSockets    = $cpuSockets
            PhysicalCores = $cpuPhysicalCores
            LogicalCores  = $cpuLogicalCores
            CPUVendor     = $cpuVendor
            CPUFreqGHz    = $cpuFreqGHz
            CPUModel      = $cpuModel
            MemoryGB      = $memGB
        }
        return $results
    }

    # --- Boucle sur les services détectés ---
    foreach ($wmiSvc in $services) {

        $dbType = $wmiSvc.ResolvedDBType

        # Statut (State est une string dans Win32_Service)
        $stateRaw   = "$($wmiSvc.State)".Trim()
        $statusText = if ($knownStates -contains $stateRaw) { $stateRaw } `
                      else { "Unknown($stateRaw)" }

        # Binaire
        $binaryPath = try { $wmiSvc.PathName -replace '"', '' } catch { "N/A" }

        # Ports
        $portsInfo = "N/A"
        $svcPid    = $wmiSvc.ProcessId

        if ($svcPid -and $svcPid -gt 0) {
            if ($useNetTCP) {
                # Get-NetTCPConnection disponible a partir de Windows Server 2012
                try {
                    $ports = Get-NetTCPConnection -State Listen -ErrorAction Stop |
                             Where-Object { $_.OwningProcess -eq $svcPid } |
                             Select-Object -ExpandProperty LocalPort |
                             Sort-Object -Unique
                    $portsInfo = if ($ports) { $ports -join "," } else { "No LISTEN port" }
                } catch {
                    $portsInfo = "NetTCP-Error: $($_.Exception.Message -replace '\s+',' ')"
                }
            } else {
                # Fallback netstat pour Windows 2003/2008 (pas de Get-NetTCPConnection)
                try {
                    $ports = & netstat -ano 2>$null |
                             Select-String "LISTENING" |
                             ForEach-Object {
                                 $cols = ($_ -split "\s+") | Where-Object { $_ -ne "" }
                                 if ($cols[-1] -eq $svcPid) { ($cols[1] -split ":")[-1] }
                             } |
                             Where-Object { $_ } |
                             Sort-Object -Unique
                    $portsInfo = if ($ports) { ($ports -join ",") + " (netstat)" } `
                                 else { "No LISTEN port" }
                } catch {
                    $portsInfo = "Netstat-Error: $($_.Exception.Message -replace '\s+',' ')"
                }
            }
        }

        $results += [PSCustomObject]@{
            ServiceName   = $wmiSvc.Name
            DisplayName   = $wmiSvc.DisplayName
            Status        = $statusText
            DBType        = $dbType
            BinaryPath    = $binaryPath
            Ports         = $portsInfo
            OSBuild       = $osBuild
            CPUSockets    = $cpuSockets
            PhysicalCores = $cpuPhysicalCores
            LogicalCores  = $cpuLogicalCores
            CPUVendor     = $cpuVendor
            CPUFreqGHz    = $cpuFreqGHz
            CPUModel      = $cpuModel
            MemoryGB      = $memGB
        }
    }

    return $results
}

# ============================================================
# Boucle principale
# ============================================================
$csvResults    = [System.Collections.Generic.List[PSCustomObject]]::new()
$globalErrors  = 0   # compteur d'erreurs critiques (echec export CSV)

Write-Log "INFO" "LOCALHOST" "=== Debut inventaire ($($servers.Count) serveurs) | DEBUG=$DEBUG_MODE ==="

foreach ($server in $servers) {
    Write-Log "INFO" $server "Connexion en cours..."
    $ts = Get-Date -Format "yyyyMMdd HH:mm"

    # --- Pré-check WinRM avant Invoke-Command ---
    $reachable = Test-NetConnection -ComputerName $server -Port 5985 -WarningAction SilentlyContinue
    if (-not $reachable.TcpTestSucceeded) {
        Write-Log "WARN" $server "Port 5985 inaccessible - WinRM injoignable (firewall ou service arrete ?)"
        $csvResults.Add((New-CsvRow -Timestamp $ts -ServerName $server -ServiceName "UNREACHABLE"))
        continue
    }

    try {
        $remoteResults = Invoke-Command -ComputerName $server `
                                        -ScriptBlock $scriptBlock `
                                        -SessionOption $opt `
                                        -ErrorAction Stop

        if ($remoteResults) {
            foreach ($r in $remoteResults) {
                Write-Log "INFO" $server (
                    "SVC=$($r.ServiceName) | TYPE=$($r.DBType) | STATUS=$($r.Status) " +
                    "| PORTS=$($r.Ports) | BUILD=$($r.OSBuild) | BIN=$($r.BinaryPath)"
                )
                Write-Log "INFO" $server (
                    "HW | Sockets=$($r.CPUSockets) | PhysicalCores=$($r.PhysicalCores) | LogicalCores=$($r.LogicalCores) | Vendor=$($r.CPUVendor) | Freq=$($r.CPUFreqGHz)GHz | Model=$($r.CPUModel) | RAM=$($r.MemoryGB)GB"
                )

                $csvResults.Add((New-CsvRow `
                    -Timestamp     $ts `
                    -ServerName    $server `
                    -ServiceName   $r.ServiceName `
                    -DisplayName   $r.DisplayName `
                    -Status        $r.Status `
                    -DBType        $r.DBType `
                    -Ports         $r.Ports `
                    -OSBuild       "$($r.OSBuild)" `
                    -CPUSockets    "$($r.CPUSockets)" `
                    -PhysicalCores "$($r.PhysicalCores)" `
                    -LogicalCores  "$($r.LogicalCores)" `
                    -CPUVendor     $r.CPUVendor `
                    -CPUFreqGHz    "$($r.CPUFreqGHz)" `
                    -CPUModel      $r.CPUModel `
                    -MemoryGB      "$($r.MemoryGB)" `
                    -BinaryPath    $r.BinaryPath
                ))
            }
        } else {
            Write-Log "WARN" $server "Aucun resultat retourne par le scriptblock"
            $csvResults.Add((New-CsvRow -Timestamp $ts -ServerName $server -ServiceName "No Result"))
        }

    } catch {
        $errMsg = Format-ErrMsg -Msg $_.Exception.Message -DebugMode $DEBUG_MODE
        Write-Log "ERROR" $server "Echec WinRM : $errMsg"
        $csvResults.Add((New-CsvRow -Timestamp $ts -ServerName $server -ServiceName "ERROR" -BinaryPath $errMsg))
    }
}

# --- Export CSV horodate ---
$csvExportOk = $false
try {
    $csvResults | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8 -Delimiter ";"
    # Verifier que le fichier existe et n'est pas vide
    if ((Test-Path $csvPath) -and (Get-Item $csvPath).Length -gt 0) {
        Write-Log "INFO" "LOCALHOST" "CSV horodate : $csvPath ($($csvResults.Count) lignes)"
        $csvExportOk = $true
    } else {
        Write-Log "ERROR" "LOCALHOST" "CSV horodate produit mais vide ou introuvable : $csvPath"
        $globalErrors++
    }
} catch {
    Write-Log "ERROR" "LOCALHOST" "Echec export CSV horodate : $($_.Exception.Message -replace '\s+',' ')"
    $globalErrors++
}

# --- Copie vers fichier fixe (ecrasement) pour compatibilite scripts aval ---
$csvPathFixed = "C:\temp\resultats_check_infracarto.csv"
if ($csvExportOk) {
    try {
        if (Test-Path $csvPathFixed) {
            $stream = [System.IO.File]::Open($csvPathFixed, 'Open', 'ReadWrite', 'None')
            $stream.Close()
            $stream.Dispose()
        }
        Copy-Item -Path $csvPath -Destination $csvPathFixed -Force
        Write-Log "INFO" "LOCALHOST" "CSV fixe mis a jour : $csvPathFixed"
    } catch {
        Write-Log "WARN" "LOCALHOST" "Fichier fixe verrouille ou inaccessible - conserver uniquement le CSV horodate : $csvPath"
    }
}

# --- Bilan et code retour ---
# On considere l'inventaire en echec seulement si le CSV n'a pas pu etre produit.
# Les erreurs WinRM individuelles (serveurs UNREACHABLE/ERROR) sont normales
# et ne font pas echouer le script global.
$countUnreachable = ($csvResults | Where-Object { $_.ServiceName -eq "UNREACHABLE" }).Count
$countWinrmErr    = ($csvResults | Where-Object { $_.ServiceName -eq "ERROR" }).Count
$countOk          = $csvResults.Count - $countUnreachable - $countWinrmErr

Write-Log "INFO" "LOCALHOST" ("=== Termine. Serveurs traites=$($servers.Count) | " +
    "Lignes CSV=$($csvResults.Count) | UNREACHABLE=$countUnreachable | WinRM-ERROR=$countWinrmErr | OK=$countOk ===")
Write-Log "INFO" "LOCALHOST" "CSV : $csvPath | LOG : $logPath"

if ($globalErrors -gt 0) {
    Write-Log "ERROR" "LOCALHOST" "Echec critique : CSV non produit. Consultez le log : $logPath"
    exit 1
}

exit 0
