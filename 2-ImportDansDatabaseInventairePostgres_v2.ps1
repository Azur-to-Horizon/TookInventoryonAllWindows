# ============================================================
# Import-CSVToPostgres.ps1
# Import du fichier CSV d'inventaire BDD vers une table PostgreSQL
# Lit la configuration depuis sql-server-config.conf
# ============================================================

# --- Parametres ---
$configFile   = "D:\Exploit\PARAM\sql-server-config.conf"

# --- Recherche du dernier CSV horodate ---
$csvDir     = "C:\temp"
$csvPattern = "resultats_check_infracarto_*.csv"

$lastCsv = Get-ChildItem -Path $csvDir -Filter $csvPattern |
           Sort-Object LastWriteTime -Descending |
           Select-Object -First 1

if (-not $lastCsv) {
    Write-Host "Aucun fichier CSV trouve dans $csvDir avec le pattern $csvPattern" -ForegroundColor Red
    exit 1
}

$csvPath = $lastCsv.FullName

$logDir       = "C:\temp\logs"
$timestamp    = Get-Date -Format "yyyyMMdd_HHmm"
$logPath      = "$logDir\import_pg_$timestamp.log"
$tmpSQL       = "C:\temp\import_pg_tmp.sql"

if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir | Out-Null }

# --- Fonction de log ---
function Write-Log {
    param([string]$Level, [string]$Message)
    $ts   = Get-Date -Format "yyyyMMdd HH:mm"
    $line = "$ts | $($Level.PadRight(5)) | $Message"
    Add-Content -Path $logPath -Value $line -Encoding UTF8
    switch ($Level) {
        "ERROR" { Write-Host $line -ForegroundColor Red    }
        "WARN"  { Write-Host $line -ForegroundColor Yellow }
        default { Write-Host $line -ForegroundColor Cyan   }
    }
}

# --- Echappement des valeurs texte pour SQL ---
function Escape-PgValue {
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value)) { return "NULL" }
    $escaped = $Value -replace "'", "''"
    return "'$escaped'"
}

# --- Echappement des valeurs numeriques pour SQL ---
function Escape-PgNumeric {
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value) -or $Value -eq "N/A") { return "NULL" }
    $clean = $Value -replace "[^0-9\.]", ""
    if ([string]::IsNullOrEmpty($clean)) { return "NULL" }
    return $clean
}

# --- Lecture du fichier de configuration ---
function Read-Config {
    param([string]$Path)
    $config = @{}
    if (-not (Test-Path $Path)) {
        Write-Log "ERROR" "Fichier de configuration introuvable : $Path"
        exit 1
    }
    foreach ($line in Get-Content $Path -Encoding UTF8) {
        if ($line -match "^\s*#" -or $line -match "^\s*$") { continue }
        if ($line -match '^([A-Z_]+)="([^"]*)"') {
            $config[$matches[1]] = $matches[2]
        }
    }
    return $config
}

# --- Execution d'une commande psql via fichier temporaire ---
function Invoke-Psql {
    param(
        [string]$PsqlPath,
        [string]$PgHost,
        [string]$PgPort,
        [string]$PgUser,
        [string]$PgDatabase,
        [string]$SqlContent,
        [string]$TmpFile
    )
    $SqlContent | Out-File -FilePath $TmpFile -Encoding UTF8
    $result = & $PsqlPath `
        -h $PgHost `
        -p $PgPort `
        -U $PgUser `
        -d $PgDatabase `
        -w `
        -v ON_ERROR_STOP=1 `
        -f $TmpFile 2>&1
    return @{ ExitCode = $LASTEXITCODE; Output = $result }
}

# ============================================================
# Lecture configuration
# ============================================================
$config = Read-Config -Path $configFile

if ($config["PG_ENABLED"] -ne "true") {
    Write-Log "WARN" "PG_ENABLED != true dans la config - import annule"
    exit 0
}

$pgHost     = $config["PG_HOST"]
$pgPort     = $config["PG_PORT"]
$pgDatabase = $config["PG_DATABASE"]
$pgUser     = $config["PG_USER"]
$pgPassword = $config["PG_PASSWORD"]
$pgTable    = $config["PG_TABLE"]

Write-Log "INFO" "Config chargee : config file=$configFile "
Write-Log "INFO" "Config chargee : user=$pgUser pass=$pgPassword"
Write-Log "INFO" "Config chargee : host=$pgHost port=$pgPort "
Write-Log "INFO" "Config chargee : db=$pgDatabase table=$pgTable"

# --- Forcer UTF-8 pour eviter les warnings d'encodage psql ---
$env:PGCLIENTENCODING = "UTF8"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
chcp 65001 | Out-Null

# ============================================================
# Detection psql
# ============================================================
$psqlPath = $null

# 1. Recherche dans le PATH via Get-Command
$psqlCmd = Get-Command psql -ErrorAction SilentlyContinue
if ($psqlCmd) {
    $psqlPath = $psqlCmd.Source
    Write-Log "INFO" "psql trouve via PATH : $psqlPath"
}

# 2. Chemins standards PostgreSQL Windows
if (-not $psqlPath) {
    $candidates = @(
        "C:\Program Files\PostgreSQL\17\bin\psql.exe",
        "C:\Program Files\PostgreSQL\16\bin\psql.exe",
        "C:\Program Files\PostgreSQL\15\bin\psql.exe",
        "C:\Program Files\PostgreSQL\14\bin\psql.exe",
        "C:\Program Files\PostgreSQL\13\bin\psql.exe",
        "C:\Program Files (x86)\PostgreSQL\17\bin\psql.exe",
        "C:\Program Files (x86)\PostgreSQL\16\bin\psql.exe"
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) {
            $psqlPath = $c
            Write-Log "INFO" "psql trouve via chemin standard : $psqlPath"
            break
        }
    }
}

# 3. Recherche dans les variables d'environnement PATH manuellement
if (-not $psqlPath) {
    $envPaths = $env:PATH -split ";"
    foreach ($p in $envPaths) {
        $candidate = Join-Path $p "psql.exe"
        if (Test-Path $candidate) {
            $psqlPath = $candidate
            Write-Log "INFO" "psql trouve via env PATH : $psqlPath"
            break
        }
    }
}

# 4. Recherche recursive dans Program Files en dernier recours
if (-not $psqlPath) {
    Write-Log "WARN" "psql introuvable dans les chemins connus, recherche recursive sur C:\Program Files..."
    $found = Get-ChildItem -Path "C:\Program Files" -Filter "psql.exe" `
                           -Recurse -ErrorAction SilentlyContinue |
             Select-Object -First 1
    if ($found) {
        $psqlPath = $found.FullName
        Write-Log "INFO" "psql trouve par recherche recursive : $psqlPath"
    }
}

# 5. Abandon si toujours pas trouve
if ([string]::IsNullOrEmpty($psqlPath)) {
    Write-Log "ERROR" "psql.exe introuvable - ajouter manuellement le chemin dans le script ou dans le PATH"
    exit 1
}

# --- Verification CSV ---
if (-not (Test-Path $csvPath)) {
    Write-Log "ERROR" "Fichier CSV introuvable : $csvPath"
    exit 1
}

# ============================================================
# Creation de la table si elle n'existe pas
# ============================================================
$createTableSQL = @"
-- Sequence pour le batch_id (identifiant unique par execution du script)
CREATE SEQUENCE IF NOT EXISTS seq_import_batch;

CREATE TABLE IF NOT EXISTS $pgTable (
    id              SERIAL PRIMARY KEY,
    batch_id        BIGINT,
    imported_at     TIMESTAMP DEFAULT NOW(),
    timestamp_inv   VARCHAR(20),
    server_name     VARCHAR(100),
    service_name    VARCHAR(100),
    display_name    VARCHAR(200),
    status          VARCHAR(30),
    db_type         VARCHAR(30),
    ports           VARCHAR(200),
    os_build        VARCHAR(20),
    cpu_sockets     SMALLINT,
    physical_cores  SMALLINT,
    logical_cores   SMALLINT,
    cpu_vendor      VARCHAR(20),
    cpu_freq_ghz    NUMERIC(5,2),
    cpu_model       VARCHAR(200),
    memory_gb       NUMERIC(8,1),
    binary_path     VARCHAR(2000)
);
-- Mise a jour si la table existait deja avec une taille insuffisante
ALTER TABLE $pgTable ALTER COLUMN binary_path TYPE VARCHAR(2000);
-- Ajout colonne batch_id si table existait sans elle
ALTER TABLE $pgTable ADD COLUMN IF NOT EXISTS batch_id BIGINT;
"@

Write-Log "INFO" "Verification/creation de la table $pgTable..."

$env:PGPASSWORD = $pgPassword
$res = Invoke-Psql -PsqlPath $psqlPath -PgHost $pgHost -PgPort $pgPort `
                   -PgUser $pgUser -PgDatabase $pgDatabase `
                   -SqlContent $createTableSQL -TmpFile $tmpSQL

if ($res.ExitCode -ne 0) {
    Write-Log "ERROR" "Echec creation table : $($res.Output -join ' ')"
    exit 1
}
Write-Log "INFO" "Table OK"

# --- Recuperation du batch_id depuis la sequence PostgreSQL ---
# Un seul nextval par execution — identifie tout le lot insere
$getBatchIdSQL = "SELECT nextval('seq_import_batch');"
$resBatch = Invoke-Psql -PsqlPath $psqlPath -PgHost $pgHost -PgPort $pgPort `
                        -PgUser $pgUser -PgDatabase $pgDatabase `
                        -SqlContent $getBatchIdSQL -TmpFile $tmpSQL

if ($resBatch.ExitCode -ne 0) {
    Write-Log "ERROR" "Echec recuperation batch_id : $($resBatch.Output -join ' ')"
    exit 1
}

# psql retourne le resultat sous forme : " nextval\n--------\n      42\n(1 row)"
# On extrait la valeur numerique
$batchId = ($resBatch.Output | Select-String "^\s*\d+\s*$" | Select-Object -First 1).ToString().Trim()
if (-not $batchId) {
    Write-Log "ERROR" "Impossible d'extraire le batch_id depuis la reponse psql"
    exit 1
}
Write-Log "INFO" "=== batch_id de ce lot : $batchId ==="

# ============================================================
# Lecture CSV et insertion
# ============================================================
$rows = Import-Csv -Path $csvPath -Encoding UTF8 -Delimiter ";"

if (-not $rows -or $rows.Count -eq 0) {
    Write-Log "WARN" "CSV vide ou non lisible : $csvPath"
    exit 0
}

Write-Log "INFO" "=== Debut import : $($rows.Count) lignes a inserer ==="

$countOK  = 0
$countErr = 0

foreach ($row in $rows) {

    $valTimestamp     = Escape-PgValue   $row.Timestamp
    $valServer        = Escape-PgValue   $row.ServerName
    $valService       = Escape-PgValue   $row.ServiceName
    $valDisplay       = Escape-PgValue   $row.DisplayName
    $valStatus        = Escape-PgValue   $row.Status
    $valDbType        = Escape-PgValue   $row.DBType
    $valPorts         = Escape-PgValue   $row.Ports
    $valOsBuild       = Escape-PgValue   $row.OSBuild
    $valCpuSockets    = Escape-PgNumeric $row.CPUSockets
    $valPhysicalCores = Escape-PgNumeric $row.PhysicalCores
    $valLogicalCores  = Escape-PgNumeric $row.LogicalCores
    $valCpuVendor     = Escape-PgValue   $row.CPUVendor
    $valCpuFreq       = Escape-PgNumeric $row.CPUFreqGHz
    $valCpuModel      = Escape-PgValue   $row.CPUModel
    $valMemoryGB      = Escape-PgNumeric $row.MemoryGB
    $valBinary        = Escape-PgValue   $row.BinaryPath

    $insertSQL = @"
INSERT INTO $pgTable
    (batch_id, timestamp_inv, server_name, service_name, display_name, status,
     db_type, ports, os_build, cpu_sockets, physical_cores, logical_cores,
     cpu_vendor, cpu_freq_ghz, cpu_model, memory_gb, binary_path)
VALUES
    ($batchId, $valTimestamp, $valServer, $valService, $valDisplay, $valStatus,
     $valDbType, $valPorts, $valOsBuild, $valCpuSockets, $valPhysicalCores, $valLogicalCores,
     $valCpuVendor, $valCpuFreq, $valCpuModel, $valMemoryGB, $valBinary);
"@

    $res = Invoke-Psql -PsqlPath $psqlPath -PgHost $pgHost -PgPort $pgPort `
                       -PgUser $pgUser -PgDatabase $pgDatabase `
                       -SqlContent $insertSQL -TmpFile $tmpSQL

    if ($res.ExitCode -ne 0) {
        $errMsg = ($res.Output -join " ") -replace "\s{2,}", " "
        Write-Log "ERROR" "Echec insert [$($row.ServerName) / $($row.ServiceName)] : $errMsg"
        $countErr++
    } else {
        Write-Log "INFO" "INSERT OK : $($row.ServerName) | $($row.ServiceName) | $($row.DBType)"
        $countOK++
    }
}

# ============================================================
# Bilan final
# ============================================================
if (Test-Path $tmpSQL) { Remove-Item $tmpSQL -Force }

$env:PGPASSWORD = ""

Write-Log "INFO" "=== Import termine : batch_id=$batchId | OK=$countOK | ERREURS=$countErr | TOTAL=$($rows.Count) ==="
Write-Log "INFO" "LOG : $logPath"

# Code retour : 1 si au moins une erreur d'insertion, 0 si tout est OK
if ($countErr -gt 0) {
    Write-Log "ERROR" "Des erreurs d'insertion ont ete detectees ($countErr ligne(s) en echec)."
    Write-Log "ERROR" "Verifier le log pour le detail : $logPath"
    exit 1
}

exit 0
