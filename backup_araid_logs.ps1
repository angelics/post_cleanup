$log = "$env:SystemRoot\araid\araid_post.log"

$logDirectory = Split-Path -Path $log -Parent
if (!(Test-Path $logDirectory)) {
    New-Item -ItemType Directory -Path $logDirectory -Force | Out-Null
}

Function Write-Log {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message,

        [string]$Color = "White"
    )

    try {
        $timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        Add-Content -Path $log -Value "[$timestamp] $Message"
        Write-Host $Message -ForegroundColor $Color
    } catch {
        Write-Host "Failed to write log: $_" -ForegroundColor Red
    }
}

# shortcut: mirror copy of Backup-AraidLogFolder in post_cleanup_update.ps1; update both together.
function Backup-AraidLogFolder {
    $source = Split-Path -Path $log -Parent
    if (-not (Test-Path -Path $source -PathType Container)) {
        Write-Log "Log folder not found; backup skipped: $source" "Yellow"
        return
    }

    # Recovery partitions created by diskpart: Windows RE type GUID + label "Recovery".
    $partitions = Get-Partition -ErrorAction SilentlyContinue |
        Where-Object {
            ($_.GptType -replace '[{}]', '') -eq 'de94bba4-06d1-4d40-a16a-bfd50179d6ac' -and
            (Get-Volume -Partition $_ -ErrorAction SilentlyContinue).FileSystemLabel -eq 'Recovery'
        }

    if (-not $partitions) {
        Write-Log "Recovery partition not found; log backup skipped." "Yellow"
        return
    }

    foreach ($partition in $partitions) {
        # Determine drive letter: use existing or borrow a free one
        $hadLetter = [bool]$partition.DriveLetter
        $letter = if ($hadLetter) {
            [string]$partition.DriveLetter
        } else {
            $used = @(Get-PSDrive -PSProvider FileSystem | Select-Object -ExpandProperty Name)
            @('R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z') |
                Where-Object { $_ -notin $used } |
                Select-Object -First 1
        }

        if (-not $letter) {
            Write-Log "No free drive letter for Recovery backup on Disk $($partition.DiskNumber) Part $($partition.PartitionNumber); skipped." "Yellow"
            continue
        }

        $accessPath = "${letter}:\"
        $destination = "${accessPath}araid"
        $assigned = -not $hadLetter

        try {
            if (-not $hadLetter) {
                Set-Partition -DiskNumber $partition.DiskNumber -PartitionNumber $partition.PartitionNumber -NewDriveLetter $letter -ErrorAction Stop
            }

            if ($destination -notmatch '^[A-Z]:\\araid$') {
                throw "Unsafe backup destination: $destination"
            }

            if (Test-Path -Path $destination) {
                Remove-Item -Path $destination -Recurse -Force -ErrorAction Stop
            }
            New-Item -ItemType Directory -Path $destination -Force -ErrorAction Stop | Out-Null
            Copy-Item -Path (Join-Path $source '*') -Destination $destination -Recurse -Force -ErrorAction Stop
            Write-Log "Mirrored $source to $destination (Disk $($partition.DiskNumber) Part $($partition.PartitionNumber) ${letter}:)"
        } catch {
            Write-Log "Log backup failed for Disk $($partition.DiskNumber) Part $($partition.PartitionNumber): $_" "Yellow"
        } finally {
            # Always attempt to remove the drive letter after backup (whether pre-existing or assigned)
            # Always attempt to remove the drive letter after backup (whether pre-existing or assigned)
            # Retry up to 3 times with delay if volume is locked
            $released = $false
            for ($i = 1; $i -le 3; $i++) {
                try {
                    Remove-PartitionAccessPath -DiskNumber $partition.DiskNumber -PartitionNumber $partition.PartitionNumber -AccessPath $accessPath -ErrorAction Stop
                    Write-Log "Released Recovery drive letter ${letter} (Disk $($partition.DiskNumber) Part $($partition.PartitionNumber))"
                    $released = $true
                    break
                } catch {
                    if ($i -lt 3) {
                        Write-Log "Release attempt $i failed for ${letter}, retrying in 2s: $_" "Yellow"
                        Start-Sleep -Seconds 2
                    } else {
                        Write-Log "Failed to release Recovery drive letter ${letter} (Disk $($partition.DiskNumber) Part $($partition.PartitionNumber)) after 3 attempts: $_" "Yellow"
                    }
                }
            }
        }
    }
}

Backup-AraidLogFolder
