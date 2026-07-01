# ============================================================
# 0-Inventaire-Windows.ps1
# Orchestrateur principal de l'inventaire BDD Windows
#
# Chaine d'execution :
#   1-PrendreInventaire-AvecWinrm.ps1   -> collecte WinRM -> CSV + LOG
#   2-ImportDansDatabaseInventairePostgres_v2.ps1 -> import CSV -> PostgreSQL
#
# En cas d'echec de l'import :
#   3-InCaseOfFailure_RebuildFromLOGtoCSV_v2.ps1 peut rejouer l'import
#   depuis le fichier LOG genere par le script 1
#
# ============================================================

Set-StrictMode -Off
$ErrorActionPreference = "Continue"

# ============================================================
# PARAMETRES - adapter si les scripts sont dans un autre dossier
# ============================================================
$scriptDir  = $PSScriptRoot                          # dossier du present script
$paramDir   = "D:\Exploit\PARAM"                     # dossier des fichiers de config
$configFile = Join-Path $paramDir "sql-server-config.conf"
$csvDir     = "C:\temp"
$csvPattern = "resultats_check_infracarto_*.csv"
$logDir     = "C:\temp\logs"
$timestamp  = Get-Date -Format "yyyyMMdd_HHmm"
$logPath    = "$logDir\orchestrateur_$timestamp.log"

$script1 = Join-Path $scriptDir "1-PrendreInventaire-AvecWinrm.ps1"
$script2 = Join-Path $scriptDir "2-ImportDansDatabaseInventairePostgres_v2.ps1"
$script3 = Join-Path $scriptDir "3-InCaseOfFailure_RebuildFromLOGtoCSV_v2.ps1"

# ============================================================
# FONCTIONS
# ============================================================
function Write-Log {
    param([string]$Level, [string]$Message)
    if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir | Out-Null }
    $ts   = Get-Date -Format "yyyyMMdd HH:mm:ss"
    $line = "$ts | $($Level.PadRight(5)) | $Message"
    Add-Content -Path $logPath -Value $line -Encoding UTF8
    switch ($Level) {
        "ERROR" { Write-Host $line -ForegroundColor Red     }
        "WARN"  { Write-Host $line -ForegroundColor Yellow  }
        "OK"    { Write-Host $line -ForegroundColor Green   }
        default { Write-Host $line -ForegroundColor Cyan    }
    }
}

function Write-Banner {
    param([string]$Text)
    $sep = "=" * 70
    Write-Host ""
    Write-Host $sep          -ForegroundColor DarkCyan
    Write-Host "  $Text"     -ForegroundColor White
    Write-Host $sep          -ForegroundColor DarkCyan
    Write-Host ""
}

function Show-Config {
    param([string]$Path)
    Write-Banner "Configuration PostgreSQL : $Path"
    if (-not (Test-Path $Path)) {
        Write-Host "  [ABSENT] Le fichier n'existe pas encore." -ForegroundColor Yellow
        return
    }
    $lines = Get-Content $Path -Encoding UTF8
    foreach ($line in $lines) {
        # Masquer le mot de passe a l'ecran
        if ($line -match '^PG_PASSWORD=') {
            $masked = $line -replace '="[^"]*"', '="********"'
            Write-Host "  $masked" -ForegroundColor Gray
        } else {
            Write-Host "  $line" -ForegroundColor Gray
        }
    }
    Write-Host ""
}

function New-DefaultConfig {
    param([string]$Path)
    $dir = Split-Path $Path
    if (-not (Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir | Out-Null
        Write-Log "INFO" "Dossier cree : $dir"
    }
    $content = @'
# Activer ou desactiver l'insertion des donnees dans PostgreSQL
# Valeurs possibles: "true" ou "false"
PG_ENABLED="true"

# Adresse du serveur PostgreSQL
PG_HOST="127.0.0.1"
# Pour connexion locale via socket Unix, utilisez:
# PG_HOST="/tmp/"

# Port du serveur PostgreSQL (par defaut: 5432)
PG_PORT="5432"

# Nom de la base de donnees PostgreSQL
PG_DATABASE="inventaire_db"

# Nom d'utilisateur PostgreSQL
PG_USER="inventaire_user"

# Mot de passe PostgreSQL
PG_PASSWORD="changeme"

# Nom de la table pour stocker les informations des bases de donnees
PG_TABLE="HostNbrCPU_inventory"
'@
    $content | Out-File -FilePath $Path -Encoding UTF8
    Write-Log "WARN" "Fichier de config cree avec valeurs par defaut : $Path"
    Write-Log "WARN" ">>> PENSEZ A EDITER $Path AVANT DE RELANCER <<<"
}

# ============================================================
# ETAPE 0 : verification de la presence des scripts
# ============================================================
Write-Banner "ETAPE 0 - Verification des pre-requis"

$missingScripts = $false
foreach ($s in @($script1, $script2, $script3)) {
    if (Test-Path $s) {
        Write-Log "OK"   "Script present    : $s"
    } else {
        Write-Log "ERROR" "Script ABSENT     : $s"
        $missingScripts = $true
    }
}

# Verification / creation du fichier de config
if (-not (Test-Path $configFile)) {
    Write-Log "WARN" "Fichier de config absent : $configFile"
    New-DefaultConfig -Path $configFile
}

# Affichage de la config dans tous les cas
Show-Config -Path $configFile

if ($missingScripts) {
    Write-Log "ERROR" "Un ou plusieurs scripts sont manquants. Arret."
    Write-Log "ERROR" "Verifier que les scripts suivants sont dans : $scriptDir"
    Write-Log "ERROR" "  1-PrendreInventaire-AvecWinrm.ps1"
    Write-Log "ERROR" "  2-ImportDansDatabaseInventairePostgres_v2.ps1"
    Write-Log "ERROR" "  3-InCaseOfFailure_RebuildFromLOGtoCSV_v2.ps1"
    exit 1
}

# ============================================================
# ETAPE 1 : execution du script d'inventaire WinRM
# ============================================================
Write-Banner "ETAPE 1 - Inventaire WinRM : $script1"
Write-Log "INFO" "Lancement de $script1 ..."

$beforeTs = Get-Date

try {
    & powershell.exe -NonInteractive -NoProfile -ExecutionPolicy Bypass `
                     -File $script1
    $rc1 = $LASTEXITCODE
} catch {
    Write-Log "ERROR" "Exception au lancement du script 1 : $($_.Exception.Message)"
    $rc1 = -1
}

Write-Log "INFO" "Script 1 termine avec code retour : $rc1"

if ($rc1 -ne 0) {
    Write-Log "ERROR" "Le script d'inventaire a retourne une erreur (code=$rc1)."
    Write-Log "ERROR" "Verifier les logs dans $logDir pour le detail."
    Write-Log "WARN"  "Si un LOG d'inventaire a quand meme ete genere, vous pouvez utiliser :"
    Write-Log "WARN"  "  $script3"
    Write-Log "WARN"  "pour reconstruire le CSV et relancer l'import."
    exit 1
}

# ============================================================
# ETAPE 1b : verification du CSV produit
# ============================================================
Write-Banner "ETAPE 1b - Verification du CSV produit"

# On cherche le CSV le plus recent produit APRES le demarrage du script 1
$latestCsv = Get-ChildItem -Path $csvDir -Filter $csvPattern -ErrorAction SilentlyContinue |
             Where-Object { $_.LastWriteTime -gt $beforeTs } |
             Sort-Object LastWriteTime -Descending |
             Select-Object -First 1

if (-not $latestCsv) {
    Write-Log "ERROR" "Aucun CSV d'inventaire trouve dans $csvDir apres l'execution du script 1."
    Write-Log "ERROR" "Pattern recherche : $csvPattern"
    Write-Log "WARN"  "Si un LOG a ete genere, vous pouvez utiliser :"
    Write-Log "WARN"  "  $script3"
    Write-Log "WARN"  "pour reconstruire le CSV depuis le log et relancer l'import."
    exit 1
}

if ($latestCsv.Length -eq 0) {
    Write-Log "ERROR" "Le CSV produit est vide (taille = 0) : $($latestCsv.FullName)"
    Write-Log "WARN"  "Si un LOG a ete genere, vous pouvez utiliser :"
    Write-Log "WARN"  "  $script3"
    exit 1
}

Write-Log "OK"   "CSV valide trouve : $($latestCsv.FullName) ($([math]::Round($latestCsv.Length/1KB,1)) Ko)"

# ============================================================
# ETAPE 2 : import PostgreSQL
# ============================================================
Write-Banner "ETAPE 2 - Import PostgreSQL : $script2"
Write-Log "INFO" "Lancement de $script2 ..."

# Identifier le LOG d'inventaire genere par le script 1
# (utile pour guider l'utilisateur en cas d'echec script 2)
$inventoryLog = Get-ChildItem -Path $logDir -Filter "inventory_db_*.log" -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -gt $beforeTs } |
                Sort-Object LastWriteTime -Descending |
                Select-Object -First 1

try {
    & powershell.exe -NonInteractive -NoProfile -ExecutionPolicy Bypass `
                     -File $script2
    $rc2 = $LASTEXITCODE
} catch {
    Write-Log "ERROR" "Exception au lancement du script 2 : $($_.Exception.Message)"
    $rc2 = -1
}

Write-Log "INFO" "Script 2 termine avec code retour : $rc2"

if ($rc2 -ne 0) {
    Write-Log "ERROR" "L'import PostgreSQL a retourne une erreur (code=$rc2)."

    $sep = "-" * 70
    Write-Host ""
    Write-Host $sep -ForegroundColor Yellow
    Write-Host "  IMPORT POSTGRES EN ECHEC - MARCHE A SUIVRE" -ForegroundColor Yellow
    Write-Host $sep -ForegroundColor Yellow
    Write-Host "  Le CSV d'inventaire a bien ete produit mais l'import a echoue." -ForegroundColor Yellow
    Write-Host "  Vous pouvez relancer l'import ulterieurement via :" -ForegroundColor Yellow
    Write-Host ""

    if ($inventoryLog) {
        Write-Host "  OPTION A : relancer uniquement l'import depuis le CSV :" -ForegroundColor Yellow
        Write-Host "    powershell -File ""$script2""" -ForegroundColor Cyan
        Write-Host ""
        Write-Host "  OPTION B : reconstruire depuis le LOG d'inventaire (plus robuste) :" -ForegroundColor Yellow
        Write-Host "    1. Editer : $script3" -ForegroundColor Cyan
        Write-Host "       Mettre a jour la variable `$logPath avec :" -ForegroundColor Yellow
        Write-Host "       $($inventoryLog.FullName)" -ForegroundColor White
        Write-Host "    2. Lancer : powershell -File ""$script3""" -ForegroundColor Cyan
    } else {
        Write-Host "  Relancer directement :" -ForegroundColor Yellow
        Write-Host "    powershell -File ""$script2""" -ForegroundColor Cyan
    }

    Write-Host $sep -ForegroundColor Yellow
    Write-Host ""

    Write-Log "WARN"  "CSV conserve : $($latestCsv.FullName)"
    if ($inventoryLog) {
        Write-Log "WARN" "LOG inventaire : $($inventoryLog.FullName)"
        Write-Log "WARN" "Pour relancer depuis le log : editer variable logPath dans $script3"
        Write-Log "WARN" "puis lancer : powershell -File ""$script3"""
    }
    Write-Log "INFO" "LOG orchestrateur : $logPath"
    exit 1
}

# ============================================================
# BILAN FINAL
# ============================================================
Write-Banner "TERMINE AVEC SUCCES"
Write-Log "OK"   "Inventaire et import termines sans erreur."
Write-Log "OK"   "CSV produit  : $($latestCsv.FullName)"
if ($inventoryLog) {
    Write-Log "OK" "LOG inventaire : $($inventoryLog.FullName)"
}
Write-Log "OK"   "LOG orchestrateur : $logPath"

exit 0
