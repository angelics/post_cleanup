Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$global:wingetChecked = $false

$log = "$env:SystemRoot\araid\araid_post.log"

# Get the directory of the original log file
$logDirectory = Split-Path -Path $log -Parent

# Function to log messages to the specified log file
Function Write-Log {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message,

        [string]$Color = "White"
    )

    try {
        # Timestamp for log entry
        $timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")

        # Write to log file
        Add-Content -Path $log -Value "[$timestamp] $Message"

        # Also show live output
        Write-Host $Message -ForegroundColor $Color
    }
    catch {
        Write-Host "Failed to write log: $_" -ForegroundColor Red
    }
}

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

$ErrorActionPreference = "Continue"
trap {
    Write-Log "Error (continuing): $_" "Red"
    continue
}

# Ensure log directory exists
if (!(Test-Path $logDirectory)) {
    New-Item -ItemType Directory -Path $logDirectory -Force | Out-Null
}

Write-Log "=== Run started $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') ==="

Write-Log "System Information:"
systeminfo | ForEach-Object {
    Add-Content -Path $log -Value "    $_"
}

Function Set-RegistryProperty {
    param(
        [Parameter(Mandatory)][string]$registryPath,
        [Parameter(Mandatory)][string]$propertyName,
        [Parameter(Mandatory)][object]$value
    )

    if (-not (Test-Path $registryPath)) {
        New-Item -Path $registryPath -Force | Out-Null
    }

    Set-ItemProperty -Path $registryPath -Name $propertyName -Value $value -Force
    Write-Log "Set $propertyName in $registryPath"
}


# https://gist.githubusercontent.com/mark05e/745afaf5604487b804ede2cdc38a977f/raw/95f5a609972cff862ce3d92ac4c2b918d37de1c1/DriveClean.ps1
# https://github.com/inode64/WindowsClearCache
#------------------------------------------------------------------#
#- Clear-GlobalWindowsCache                                        #
#------------------------------------------------------------------#
Function Clear-GlobalWindowsCache
{
	#$env:WINDIR = C:\Windows
	#$env:SystemRoot = C:\Windows
	#$env:homedrive = C:\
	#$env:ProgramData = C:\ProgramData
    Remove-SubFile "$env:SystemRoot\Temp"
    Remove-SubFile "$env:SystemRoot\CbsTemp"
    Remove-SubFile "$env:SystemRoot\SystemTemp"
    Remove-SubFile "$env:SystemRoot\Minidump"
    Remove-SubFile "$env:homedrive\Temp"
    Remove-SubFile "$env:homedrive\tmp"
    Remove-SubFile "$env:SystemRoot\Prefetch"
    Remove-SubFile "$env:SystemRoot\ServiceProfiles\NetworkService\Appdata\Local\Microsoft\DeliveryOptimization\Logs\*.etl"
    Remove-Path "$env:homedrive\Intel"
    Remove-Path "$env:homedrive\AMD"
    Remove-Path "$env:homedrive\NVIDIA"
    Remove-Path "$env:homedrive\SWSetup"
	Remove-SubFile "$env:ProgramData\USOShared\Logs" # Delivery Optimization Files
	Remove-SubFile "$env:ProgramData\Microsoft\Windows\WER\Temp" # Delivery Optimization Files
#1: Temporary Internet Files
#2: Cookies
#4: History
#8: Form Data
#16: Passwords
#32: Phishing Filter Data
#64: Web Page Recovery Data
#128: Download History
#256: Tracking Protection, ActiveX Filtering, and Do Not Track data
#512: Browser Session Restore
#1024: InPrivate Filtering Data
#2048: Cached feeds and WebSlices
#4096: Preferences
    Start-Process -FilePath "$env:SystemRoot\System32\rundll32.exe" -ArgumentList "InetCpl.cpl, ClearMyTracksByProcess 8191" -Wait -NoNewWindow

}

Function Clear-UserCacheFiles
{
    Clear-WindowsSearch

    $profilePaths = @()
    try {
        $profilePaths = @(Get-CimInstance -ClassName Win32_UserProfile -ErrorAction Stop |
            Where-Object { -not $_.Special -and $_.LocalPath } |
            Select-Object -ExpandProperty LocalPath)
    } catch {
        Write-Log "Unable to enumerate user profiles; per-user cache cleanup skipped: $_" "Yellow"
    }

    foreach ($ProfilePath in $profilePaths) {
		Clear-AcrobatCacheFiles $ProfilePath
        Clear-ChromeCacheFiles $ProfilePath
        Clear-DiscordCacheFiles $ProfilePath
        Clear-EdgeCacheFiles $ProfilePath
        Clear-FirefoxCacheFiles $ProfilePath
        Clear-MicrosoftOfficeCacheFiles $ProfilePath
        Clear-SteamCacheFiles $ProfilePath
        Clear-TeamsCacheFiles $ProfilePath
        Clear-NotepadPP $ProfilePath
        Clear-WindowsUserCacheFiles -ProfilePath $ProfilePath
    }
	
	Clear-MicrosoftDefenderAntivirus
	Clear-WindowsUpdateCache
	
}

#------------------------------------------------------------------#
#- Clear-WindowsUserCacheFiles                                     #
#------------------------------------------------------------------#
Function Clear-WindowsUserCacheFiles {
    param([Parameter(Mandatory)][string]$ProfilePath)

    $localAppData = Join-Path $ProfilePath "AppData\Local"
    $appData = Join-Path $ProfilePath "AppData\Roaming"

    Remove-SubFile "$localAppData\Microsoft\Internet Explorer\Cache"
    Remove-SubFile "$localAppData\Microsoft\Internet Explorer\Recovery"
    Remove-SubFile "$localAppData\Microsoft\Internet Explorer\Tiles"
    Remove-SubFile "$localAppData\Microsoft\Terminal Server Client\Cache"
    Remove-SubFile "$localAppData\Microsoft\Windows\Caches"
    Remove-SubFile "$localAppData\Microsoft\Windows\History\low"
    Remove-SubFile "$localAppData\Microsoft\Windows\IECompatCache"
    Remove-SubFile "$localAppData\Microsoft\Windows\IECompatUaCache"
    Remove-SubFile "$localAppData\Microsoft\Windows\IEDownloadHistory"
    Remove-SubFile "$localAppData\Microsoft\Windows\INetCache"
    Remove-SubFile "$localAppData\Packages\MicrosoftWindows.Client.WebExperience_*\AC\INetCache"
    Remove-SubFile "$localAppData\Packages\Microsoft.DesktopAppInstaller_*\AC\INetCache"
    Remove-SubFile "$localAppData\Packages\MicrosoftWindows.Client.CBS_*\AC\INetCache"
    Remove-SubFile "$localAppData\Packages\Microsoft.Windows.StartMenuExperienceHost_*\AC\INetCache"
    Remove-SubFile "$localAppData\Packages\Microsoft.Windows.Client.CBS_*\LocalState\Search"
	Remove-SubFile "$localAppData\Microsoft\Windows\INetCookies"
    Remove-SubFile "$localAppData\Microsoft\Windows\Temporary Internet Files"
    Remove-SubFile "$localAppData\Microsoft\Windows\WebCache"
    Remove-SubFile "$localAppData\Microsoft\Windows\WER"
    Remove-SubFile "$localAppData\Temp"
	Remove-SubFile "$localAppData\CrashDumps"
	Remove-SubFile "$localAppData\D3DSCache" # DirectX Shader Cache
	Remove-SubFile "$localAppData\Microsoft\Windows\Explorer" # Thumbnails
	Remove-SubFile "$localAppData\Packages\Microsoft.WindowsNotepad_*\LocalState\TabState" # Clear Notepad history
	Remove-SubFile "$localAppData\Packages\Microsoft.MicrosoftEdge_*\AC\#!001\MicrosoftEdge\Cache\" # Clear Microsoft Edge cache
	Remove-SubFile "$appData\Microsoft\Windows\Recent"
    Remove-SubFile "$appData\Microsoft\Windows\AutomaticDestinations"
    Remove-SubFile "$appData\Microsoft\Windows\CustomDestinations"
	Remove-SubFile "$ProfilePath\Downloads"
	Remove-SubFile "$ProfilePath\Pictures"
	Remove-SubFile "$ProfilePath\Music"
	Remove-SubFile "$ProfilePath\Videos"
	Remove-SubFile "$ProfilePath\Documents"
	
}

Function Clear-MicrosoftDefenderAntivirus
{
	#$env:ProgramData = C:\ProgramData
    Remove-SubFile "$env:ProgramData\Microsoft\Windows Defender\Scans\History\CacheManager"
    Remove-SubFile "$env:ProgramData\Microsoft\Windows Defender\Scans\History\Results\Quick"
    Remove-SubFile "$env:ProgramData\Microsoft\Windows Defender\Scans\History\Results\Resource"
    Remove-SubFile "$env:ProgramData\Microsoft\Windows Defender\Scans\History\Service"
    Remove-SubFile "$env:ProgramData\Microsoft\Windows Defender\Scans\History\Store"
    Remove-SubFile "$env:ProgramData\Microsoft\Windows Defender\Scans\History\Results\System"
    Remove-SubFile "$env:ProgramData\Microsoft\Windows Defender\Scans\mpenginedb.db"
    Remove-SubFile "$env:ProgramData\Microsoft\Windows Defender\Support"
	Remove-SubFile "$env:ProgramData\Microsoft\Windows Defender\Definition Updates\*"
    Remove-Path "$env:ProgramData\Microsoft\Windows Defender\Scans\mpcache-*.bin"
    Remove-Path "$env:ProgramData\Microsoft\Windows Defender\Scans\mpcache-*.log"
}

function Clear-WindowsUpdateCache {
	$services = @(
        "UsoSvc",             # Update Orchestrator
        "wuauserv",           # Windows Update
        "bits",               # Background Intelligent Transfer Service
        "dosvc",              # Delivery Optimization
        "cryptsvc"            # Cryptographic Services
    )
	
	foreach ($svc in $services) {
		Ensure-ServiceStopped -ServiceName $svc
	}
	
	Remove-SubFile "$env:SystemRoot\SoftwareDistribution\Download"
	Write-Log "Windows Update cache files deleted."
	
}

function Clear-WindowsSearch {
	Stop-ServiceSafely -ServiceName "WSearch" -TimeoutSeconds 120
}

Function Remove-SubFile {
    param([Parameter(Mandatory)][string]$Path)

    # Resolve wildcard paths safely
    $targets = @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue)
    if (-not $targets -or $targets.Count -eq 0) {
        # If LiteralPath fails, try wildcard expansion
        $targets = @(Get-ChildItem -Path $Path -Force -ErrorAction SilentlyContinue)
    }

    if (-not $targets -or $targets.Count -eq 0) {
        Write-Log "Nothing found (skipped): $Path" "DarkGray"
        return
    }

    $deleted = 0
    $failed  = 0

    foreach ($t in $targets) {
        # Never follow reparse points (junctions/symlinks)
        if ($t.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            Write-Log "Skipped reparse point: $($t.FullName)" "DarkGray"
            continue
        }

        try {
            Remove-Item -LiteralPath $t.FullName -Force -Recurse -ErrorAction Stop
            $deleted++
        } catch {
            $failed++
            Write-Log "Failed to delete: $($t.FullName). Error: $_" "Yellow"
        }
    }

    Write-Log "Delete result for [$Path] -> Deleted=$deleted Failed=$failed"
}

Function Remove-Path {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (Test-Path -Path $Path) {
        try {
            Remove-Item -Path $Path -Recurse -Force -ErrorAction Stop
            if (Test-Path -Path $Path) {
                throw "path still exists after removal"
            }
            Write-Log "Removed: $Path"
        }
        catch {
            Write-Log "Failed to remove: $Path. Error: $_" "Yellow"
        }
    }
    else {
        Write-Log "File not found (skipped): $Path" "DarkGray"
    }
}

Function Remove-LauncherScript {
    $scriptFile = Join-Path -Path (Split-Path -Path $log -Parent) -ChildPath 'post_cleanup_update.ps1'
    if (Test-Path -LiteralPath $scriptFile -PathType Leaf) {
        try {
            Remove-Item -LiteralPath $scriptFile -Force -ErrorAction Stop
            if (Test-Path -LiteralPath $scriptFile) {
                Write-Log "Failed to remove script: $scriptFile" "Yellow"
            } else {
                Write-Log "Removed script: $scriptFile"
            }
        } catch {
            Write-Log "Failed to remove script ${scriptFile}: $_" "Yellow"
        }
    }
}


#------------------------------------------------------------------#
#- Clear-ChromeTemplate                                            #
#------------------------------------------------------------------#
Function Clear-ChromeTemplate
{
    param(
        [Parameter(Mandatory = $true)][string]$path,
        [Parameter(Mandatory = $true)][string]$name
    )

    if ((Test-Path $path))
    {
        Write-Log "Clear cache $name"
        $possibleCachePaths = @("Cache", "Cache2\entries\", "ChromeDWriteFontCache", "Code Cache", "GPUCache", "JumpListIcons", "JumpListIconsOld", "Media Cache", "Service Worker", "Top Sites", "VisitedLinks", "Web Data", "Preferences", "Local Storage", "Session Storage", "Cookies", "Network", "Sessions" , "IndexedDB")
        ForEach ($cachePath in $possibleCachePaths)
        {
            Remove-SubFile "$path\$cachePath"
        }
		$possibleCacheFiles = @("History", "History-journal", "Shortcuts", "Shortcuts-journal", "DIPS", "DIPS-journal", "Network Action Predictor", "Network Action Predictor-journal")
		ForEach ($cacheFile in $possibleCacheFiles)
        {
            Remove-Path "$path\$cacheFile"
        }
    }
}

#------------------------------------------------------------------#
#- Clear-MozillaTemplate                                           #
#------------------------------------------------------------------#
Function Clear-MozillaTemplate {
    param(
        [Parameter(Mandatory = $true)][string]$path,
		[Parameter(Mandatory = $true)][string]$name
    )

    if (Test-Path $path) {
        $profiles = Get-ChildItem -LiteralPath $path -Directory -ErrorAction SilentlyContinue
        foreach ($profile in $profiles) {
            $AppDataPath = $profile.FullName
            $possibleCachePaths = @("cache", "cache2\entries", "cache2", "thumbnails", "webappsstore.sqlite", "chromeappstore.sqlite", "storage", "sessionstore-backups", "jumpListCache", "thumbnails")
            ForEach ($cachePath in $possibleCachePaths) {
                Remove-SubFile "$AppDataPath\$cachePath"
            }
			$possibleCacheFiles = @("places.sqlite-wal", "places.sqlite", "places.sqlite-shm", "prefs.js","SiteSecurityServiceState.txt", "formhistory.sqlite", "formhistory.sqlite-journal", "favicons.sqlite-wal", "cookies.sqlite")
            ForEach ($cacheFile in $possibleCacheFiles) {
                Remove-Path "$AppDataPath\$cacheFile"
            }
        }
    }
}

#------------------------------------------------------------------#
#- Clear-ChromeCache                                               #
#------------------------------------------------------------------#
Function Clear-ChromeCacheFiles
{
    param([string]$ProfilePath)
    $userData = Join-Path $ProfilePath "AppData\Local\Google\Chrome\User Data"
    Get-ChildItem -LiteralPath $userData -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        Clear-ChromeTemplate $_.FullName "Browser Google Chrome ($($_.Name))"
    }
    Remove-SubFile "$userData\SwReporter\"
}

#------------------------------------------------------------------#
#- Clear-EdgeCache                                                 #
#------------------------------------------------------------------#
Function Clear-EdgeCacheFiles
{
    param([string]$ProfilePath)
    $userData = Join-Path $ProfilePath "AppData\Local\Microsoft\Edge\User Data"
    Get-ChildItem -LiteralPath $userData -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        Clear-ChromeTemplate $_.FullName "Browser Microsoft Edge ($($_.Name))"
        Remove-Path "$($_.FullName)\*.TMP"
        Remove-SubFile "$($_.FullName)\CacheStorage"
    }
}

#------------------------------------------------------------------#
#- Clear-FirefoxCacheFiles                                         #
#------------------------------------------------------------------#
Function Clear-FirefoxCacheFiles
{
    param([string]$ProfilePath)
    Clear-MozillaTemplate "$ProfilePath\AppData\Local\Mozilla\Firefox\Profiles" "Browser Mozilla Firefox"
    Clear-MozillaTemplate "$ProfilePath\AppData\Roaming\Mozilla\Firefox\Profiles" "Browser Mozilla Firefox"
}

#------------------------------------------------------------------#
#- Clear-SteamCacheFiles                                     #
#------------------------------------------------------------------#
Function Clear-SteamCacheFiles
{
    param([string]$ProfilePath)
    Clear-ChromeTemplate "$ProfilePath\AppData\Local\Steam\htmlcache" "Steam"
}

#------------------------------------------------------------------#
#- Clear-DiscordCacheFiles                                     #
#------------------------------------------------------------------#
Function Clear-DiscordCacheFiles
{
    param([string]$ProfilePath)
    Clear-ChromeTemplate "$ProfilePath\AppData\Local\Discord" "Discord"
}

#------------------------------------------------------------------#
#- Clear-AcrobatCacheFiles                                     #
#------------------------------------------------------------------#
Function Clear-AcrobatCacheFiles
{
    param([string]$ProfilePath)
    $DirName = "$ProfilePath\AppData\LocalLow\Adobe\Acrobat"
    if ((Test-Path "$DirName"))
    {
        $possibleCachePaths = @("Cache", "ConnectorIcons")
        ForEach ($AcrobatAppDataPath in (Get-ChildItem "$DirName").Name)
        {
            ForEach ($cachePath in $possibleCachePaths)
            {
                Remove-SubFile "$DirName\$AcrobatAppDataPath\$cachePath"
            }
        }
    }
}

#------------------------------------------------------------------#
#- Clear-TeamsCacheFiles                                           #
#------------------------------------------------------------------#
Function Clear-TeamsCacheFiles
{
    param([string]$ProfilePath)
    $teamsAppDataPath = "$ProfilePath\AppData\Roaming\Microsoft\Teams"
    if ((Test-Path $teamsAppDataPath))
    {
        $possibleCachePaths = @("application cache\cache", "blob_storage", "Cache", "Code Cache", "GPUCache", "logs", "tmp", "Service Worker\CacheStorage", "Service Worker\ScriptCache")
        ForEach ($cachePath in $possibleCachePaths)
        {
            Remove-SubFile "$teamsAppDataPath\$cachePath"
        }
    }
	
	Remove-SubFile "$ProfilePath\AppData\Local\Packages\MSTeams_*\LocalCache\Microsoft\MSTeams"
		
}

#------------------------------------------------------------------#
#- Clear-MicrosoftOfficeCacheFiles                                 #
#------------------------------------------------------------------#
Function Clear-MicrosoftOfficeCacheFiles
{
    param([string]$ProfilePath)
    $outlookDir = "$ProfilePath\AppData\Local\Microsoft\Outlook"
    if ((Test-Path $outlookDir))
    {
        Get-ChildItem "$outlookDir\*.pst" -Recurse -Force -ErrorAction SilentlyContinue |
                remove-item -force -recurse -ErrorAction SilentlyContinue
        Get-ChildItem "$outlookDir\*.ost" -Recurse -Force -ErrorAction SilentlyContinue |
                remove-item -force -recurse -ErrorAction SilentlyContinue
        Get-ChildItem "$ProfilePath\AppData\Local\Microsoft\Windows\Temporary Internet Files\Content.Outlook\*" -Recurse -Force -ErrorAction SilentlyContinue |
                remove-item -force -recurse -ErrorAction SilentlyContinue
        Get-ChildItem "$ProfilePath\AppData\Local\Microsoft\Windows\Temporary Internet Files\Content.MSO\*" -Recurse -Force -ErrorAction SilentlyContinue |
                remove-item -force -recurse -ErrorAction SilentlyContinue
        Get-ChildItem "$ProfilePath\AppData\Local\Microsoft\Windows\Temporary Internet Files\Content.Word\*" -Recurse -Force -ErrorAction SilentlyContinue |
                remove-item -force -recurse -ErrorAction SilentlyContinue
    }
}

Function Clear-NotepadPP {
    param(
        [string]$ProfilePath
    )

    $path = "$ProfilePath\AppData\Roaming\Notepad++"

    if (Test-Path -Path $path) {

        Write-Log "Clearing Notepad++ cache for user: $(Split-Path $ProfilePath -Leaf)"

        $possibleCachePaths = @("backup")
        foreach ($cachePath in $possibleCachePaths) {
            Remove-SubFile (Join-Path $path $cachePath)
        }

        $possibleCacheFiles = @("config.xml", "session.xml")
        foreach ($cacheFile in $possibleCacheFiles) {
            Remove-Path (Join-Path $path $cacheFile)
        }

        Write-Log "Notepad++ cleanup completed for user: $(Split-Path $ProfilePath -Leaf)"
    }
    else {
        Write-Log "Notepad++ not found for user: $(Split-Path $ProfilePath -Leaf) (skipped)" "DarkGray"
    }
}


function ConvertFrom-DismDate {
	[CmdletBinding()]
	param(
		[Parameter(Mandatory = $true)]
		[string]$Value
	)

	foreach ($format in @('M/d/yyyy', 'M/d/yyyy H:mm:ss', 'd.M.yyyy', 'yyyy-MM-dd')) {
		$parsed = [datetime]::MinValue
		if ([datetime]::TryParseExact($Value, $format, [cultureinfo]::InvariantCulture,
				[Globalization.DateTimeStyles]::None, [ref]$parsed)) {
			return $parsed
		}
	}
	return $null
}

function ConvertFrom-DismDriverOutput {
	[CmdletBinding()]
	param(
		[Parameter(Mandatory = $true)]
		[AllowEmptyString()]
		[string[]]$Lines
	)

	$drivers = @()
	$current = $null

	foreach ($line in $Lines) {
		if ([string]::IsNullOrWhiteSpace($line)) {
			if ($null -ne $current) {
				$drivers += $current
				$current = $null
			}
			continue
		}
		if ($line -notmatch '^\s*([^:]+?)\s*:\s*(.*?)\s*$') { continue }

		$field = $Matches[1].Trim()
		$value = $Matches[2].Trim()

		# A record starts at "Published name". Everything before it is DISM header noise,
		# so no fixed line skip is needed.
		if ($field -like 'Published name*') {
			if ($null -ne $current) { $drivers += $current }
			$current = [pscustomobject]@{
				PublishedName    = $value
				OriginalFileName = $null
				ProviderName     = $null
				ClassName        = $null
				DriverName       = $null
				Date             = $null
				Version          = $null
			}
			continue
		}
		if ($null -eq $current) { continue }

		switch -Wildcard ($field) {
			'Driver package name*' { $current.OriginalFileName = $value }
			'Original file name*'  { $current.OriginalFileName = $value }
			'Provider name*'       { $current.ProviderName = $value }
			'Class name*'          { $current.ClassName = $value }
			'Driver name*'         { $current.DriverName = $value }
			'Driver date*'         { $current.Date = ConvertFrom-DismDate -Value $value }
			'Date*'                { $current.Date = ConvertFrom-DismDate -Value $value }
			'Driver version*'      { $current.Version = $value }
			'Version*'             { $current.Version = $value }
		}
	}
	if ($null -ne $current) { $drivers += $current }
	return $drivers
}

function Get-InUseDriverInfNames {
	[CmdletBinding()]
	param()

	$inUse = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

	try {
		$present = @(Get-PnpDevice -PresentOnly -ErrorAction Stop)
	} catch {
		Write-Log "Could not query present devices; driver cleanup skipped." "Yellow"
		return $null
	}
	if ($present.Count -eq 0) { return ,$inUse }

	try {
		$props = @(Get-PnpDeviceProperty -InstanceId @($present.InstanceId) `
			-KeyName 'DEVPKEY_Device_DriverInfPath' -ErrorAction Stop)
	} catch {
		Write-Log "Could not query in-use driver INF paths; driver cleanup skipped." "Yellow"
		return $null
	}
	foreach ($prop in $props) {
		if ($prop.Data) { [void]$inUse.Add([string]$prop.Data) }
	}
	return ,$inUse
}

function Clear-DuplicateOldDrivers {
	[CmdletBinding(SupportsShouldProcess = $true)]
	param()

	$dismOut = @(& dism /online /get-drivers 2>&1)
	if ($LASTEXITCODE -ne 0) {
		Write-Log "dism /online /get-drivers failed with exit code $LASTEXITCODE." "Yellow"
		return
	}

	$Drivers = @(ConvertFrom-DismDriverOutput -Lines $dismOut)

	# Published name (oemN.inf) is unique per package; duplicates share the vendor INF.
	$groups = $Drivers |
		Where-Object { -not [string]::IsNullOrWhiteSpace($_.OriginalFileName) } |
		Group-Object -Property OriginalFileName

	$ToDel = @()
	foreach ($group in $groups) {
		$candidates = @($group.Group | Where-Object { $null -ne $_.Date })
		if ($candidates.Count -lt 2) { continue }
		$sorted = $candidates | Sort-Object -Property @(
			@{ Expression = { $_.Date }; Descending = $true },
			@{ Expression = {
				try { [version]$_.Version } catch { [version]'0.0.0.0' }
			}; Descending = $true }
		)
		$ToDel += @($sorted | Select-Object -Skip 1)
	}

	if (-not $ToDel) {
		Write-Log "No old or duplicate drivers to remove."
		return
	}

	$inUse = Get-InUseDriverInfNames
	if ($null -eq $inUse) { return }

	foreach ($item in $ToDel) {
		$Name = [string]$item.PublishedName

		# Argument crosses into a native command: only accept a driver-store INF name.
		if ($Name -notmatch '^oem\d+\.inf$') {
			Write-Log "Skipped driver removal: invalid published name '$Name'." "Yellow"
			continue
		}
		if ($inUse.Contains($Name)) {
			Write-Log "Skipped in-use driver: $Name"
			continue
		}
		if (-not $PSCmdlet.ShouldProcess($Name, 'Delete old duplicate driver package')) { continue }

		try {
			# No /force: pnputil refuses when a device still references the package.
			$process = Start-Process pnputil.exe `
				-ArgumentList @('/delete-driver', $Name) `
				-Wait -PassThru -NoNewWindow
			if ($process.ExitCode -eq 0) {
				Write-Log "Removed driver: $Name (OriginalFileName=$($item.OriginalFileName), Provider=$($item.ProviderName), Version=$($item.Version))"
			} else {
				Write-Log "Failed to remove driver: $Name, ExitCode=$($process.ExitCode)" "Yellow"
			}
		} catch {
			Write-Log "Failed to remove driver: $Name. Error: $_" "Yellow"
		}
	}
}

function Clear-UnknownDevices {
	[CmdletBinding(SupportsShouldProcess = $true)]
	param()

	# Unknown status alone is not enough: present devices can be temporarily unknown.
	# Stale ghosts are unknown AND not present.
	$unknown = @(Get-PnpDevice -ErrorAction SilentlyContinue |
		Where-Object { $_.Status -eq 'Unknown' -and -not $_.Present })

	if (-not $unknown) {
		Write-Log "No stale Unknown devices to remove."
		return
	}

	$criticalClasses = @('Processor', 'Firmware', 'System', 'Computer', 'Volume')
	foreach ($dev in $unknown) {
		if ($criticalClasses -contains $dev.Class) {
			Write-Log "Skipped $($dev.InstanceId): critical class $($dev.Class)." "Yellow"
			continue
		}
		if (-not $PSCmdlet.ShouldProcess($dev.InstanceId, 'Remove stale device')) { continue }

		try {
			$process = Start-Process -FilePath pnputil.exe `
				-ArgumentList @('/remove-device', $dev.InstanceId) `
				-NoNewWindow -Wait -PassThru
			if ($process.ExitCode -eq 0) {
				Write-Log "Removed stale device: $($dev.InstanceId)"
			} else {
				Write-Log "Failed to remove $($dev.InstanceId): ExitCode=$($process.ExitCode)" "Yellow"
			}
		} catch {
			Write-Log "Failed to remove $($dev.InstanceId): $_" "Yellow"
		}
	}
}

function Get-WingetVersion {
    try {
        # Run winget --version and remove any leading/trailing whitespace and the "v" prefix
        $wingetVersionString = (winget --version) -replace '^v', '' -replace '\s+', ''
        return [version]::Parse($wingetVersionString)
    } catch {
        Write-Log "Failed to parse winget version: $_" "Yellow"
        return $null
    }
}

function Check-Winget {

    if ($global:wingetChecked) {
        return
    }

    Write-Log "Checking winget installation"

    $wingetCmd = Get-Command winget -ErrorAction SilentlyContinue
    if ($wingetCmd) {
        $wingetVersion = Get-WingetVersion
        if ($null -eq $wingetVersion) {
            Write-Log "Winget version could not be determined; skipping version check." "Yellow"
        } else {
            Write-Log "Winget detected. Version: $wingetVersion"
        }
    } else {
        $wingetVersion = [version]"0.0"
        Write-Log "Winget not found"
    }

    $minVersion = [version]"1.6"

    if ($null -ne $wingetVersion -and $wingetVersion -lt $minVersion) {

        Write-Log "Winget upgrade/install required (minimum $minVersion)" "Yellow"

        $temp = Join-Path $env:TEMP "winget"
        New-Item -ItemType Directory -Path $temp -Force | Out-Null

        try {
            Write-Log "Downloading Windows Terminal PreinstallKit"
            Invoke-WebRequest `
                -Uri "https://github.com/microsoft/terminal/releases/download/v1.19.10302.0/Microsoft.WindowsTerminal_1.19.10302.0_8wekyb3d8bbwe.msixbundle_Windows10_PreinstallKit.zip" `
                -OutFile "$temp\PreinstallKit.zip"

            Expand-Archive "$temp\PreinstallKit.zip" "$temp\PreinstallKit" -Force

            $uiXaml = "$temp\Microsoft.UI.Xaml.appx"
            Move-Item `
                "$temp\PreinstallKit\Microsoft.UI.Xaml.2.8_8.2310.30001.0_x64__8wekyb3d8bbwe.appx" `
                $uiXaml -Force

            Write-Log "Installing Microsoft.UI.Xaml"
            Add-AppxPackage -Path $uiXaml -ForceApplicationShutdown

            $vcLibsPath = Join-Path $temp "Microsoft.VCLibs.x64.14.00.Desktop.appx"
            Write-Log "Downloading Microsoft.VCLibs"
            Invoke-WebRequest `
                -Uri "https://aka.ms/Microsoft.VCLibs.x64.14.00.Desktop.appx" `
                -OutFile $vcLibsPath -UseBasicParsing

            Write-Log "Installing Microsoft.VCLibs"
            Add-AppxPackage -Path $vcLibsPath -ForceApplicationShutdown

            $wingetPath = Join-Path $temp "Microsoft.DesktopAppInstaller.msixbundle"
            Write-Log "Downloading winget"
            Invoke-WebRequest `
                -Uri "https://aka.ms/getwinget" `
                -OutFile $wingetPath -UseBasicParsing

            Write-Log "Installing winget"
            Add-AppxPackage -Path $wingetPath -ForceApplicationShutdown

        } catch {
            Write-Log "Winget installation failed: $_" "Red"
            return
        } finally {
            Remove-Item $temp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    # Enable winget setting only if winget exists
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        Write-Log "Configuring winget settings"
        winget settings --enable BypassCertificatePinningForMicrosoftStore 2>$null
    } else {
        Write-Log "Winget not available after install attempt" "Yellow"
    }

    $global:wingetChecked = $true
}

Function Araid-install-package {
	
	Clear-Host
	
	Write-Log "install started."
	Write-Host "Please wait..."
	
	Check-winget

    try {
        $response = Invoke-WebRequest -Uri https://raw.githubusercontent.com/angelics/post_cleanup/main/packages.json -UseBasicParsing
        $FilePath = "$env:SystemRoot\Logs\packages.json"
        $response.Content | Set-Content -Path $FilePath -Force
        Write-Log "Downloaded and saved packages.json to $FilePath"
    } catch {
        Write-Log "Failed to download packages.json: $_"
        return
    }

	Write-Log "Start winget install, with default softwares using: $FilePath"
    $installSucceeded = $true
    try {
        $importProcess = Start-Process cmd.exe -ArgumentList "/c winget import -i $FilePath --ignore-unavailable --ignore-versions --accept-package-agreements --accept-source-agreements --disable-interactivity --no-upgrade" -PassThru -Wait -NoNewWindow
        if ($importProcess.ExitCode -ne 0) {
            $installSucceeded = $false
            Write-Log "winget import failed with exit code $($importProcess.ExitCode)" "Yellow"
        }
    } catch {
        $installSucceeded = $false
        Write-Log "winget import failed: $_" "Yellow"
    }

    # Check if WhatsApp is installed
    $whatsapp = winget list --id "9NKSQGP7F2NH" --exact --accept-source-agreements | Out-String
    if ($whatsapp -match "9NKSQGP7F2NH") {
        Write-Log "WhatsApp is already installed, skipping installation."
    } else {
        Write-Log "WhatsApp not found, installing..."
        try {
            $whatsappProcess = Start-Process cmd.exe -ArgumentList '/c winget install --id "9NKSQGP7F2NH" --exact --source msstore --accept-source-agreements --silent --disable-interactivity --accept-package-agreements --no-upgrade' -PassThru -Wait -NoNewWindow
            if ($whatsappProcess.ExitCode -eq 0) {
                Write-Log "WhatsApp installation complete."
            } else {
                $installSucceeded = $false
                Write-Log "WhatsApp installation failed with exit code $($whatsappProcess.ExitCode)" "Yellow"
            }
        } catch {
            $installSucceeded = $false
            Write-Log "WhatsApp installation failed: $_" "Yellow"
        }
    }
	
    Remove-Item -Path $FilePath -Force

    if ($installSucceeded) {
	    Write-Log "Install done."
    } else {
        Write-Log "Install finished with errors." "Yellow"
    }
}

function Araid-upgrade-package {

    Clear-Host
	
    Write-Log "Upgrade started."
    Write-Host "Please wait..."

    Check-winget

	#clear pin list by force before adding our own list
	Start-Process cmd.exe -ArgumentList "/c winget pin reset --force" -Wait -NoNewWindow
	Write-Log "reset winget pin list --force"
	
    $pinapps = @(
        @{ id = "Microsoft.AppInstaller"; version = "1.23.191*" },
        @{ id = "Cisco.Webex"; version = "" },
        @{ id = "Microsoft.Edge"; version = "" },
        @{ id = "Microsoft.DevHome"; version = "" },
        @{ id = "Microsoft.OneDrive"; version = "" },
        @{ id = "Discord.Discord"; version = "" }
    )

    ForEach ($pinapp in $pinapps) {
        
        $id = $pinapp.id
        $version = $pinapp.version
        
        try {
            # Construct the winget pin command based on whether a version is provided
            $wingetCommand = if ($version) {
                "/c winget pin add --id $id --version `"$version`" --accept-source-agreements"
            } else {
                "/c winget pin add --id $id --blocking --accept-source-agreements"
            }
            
            Start-Process cmd.exe -ArgumentList $wingetCommand -Wait -NoNewWindow
            Write-Log "$id $version blocked from upgrade through winget"
        } catch {
            Write-Log "An error occurred while pinning ${id}: $_"
        }
    }

    try {
		$managementService = Get-CimInstance -Namespace "Root\cimv2\mdm\dmmap" -ClassName "MDM_EnterpriseModernAppManagement_AppManagement01"
        $scanResult = Invoke-CimMethod -InputObject $managementService -MethodName UpdateScanMethod
        if ($scanResult -and $scanResult.ReturnValue -ne 0) {
            throw "UpdateScanMethod failed with return code $($scanResult.ReturnValue)"
        }
        $upgradeProcess = Start-Process cmd.exe -ArgumentList "/c winget upgrade --include-unknown --all --accept-package-agreements --accept-source-agreements --silent --disable-interactivity" -PassThru -Wait -NoNewWindow
        if ($upgradeProcess.ExitCode -ne 0) {
            throw "winget upgrade failed with exit code $($upgradeProcess.ExitCode)"
        }
        Write-Log "Upgrade done."
    } catch {
        Write-Log "An error occurred during the upgrade: $_"
    }

}

function Araid-LegacyRepair {
	
	Clear-Host
	
	Write-Log "Legacy repair started. Recommend to run at least 2 times."
	Write-Host "Please wait..."

	# Disable Automatic Restart
	Write-Log "Disable Automatic Restart"
	$registryPath="HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl"
	$propertyName="AutoReboot"
	$value = 0
	Set-RegistryProperty -registryPath $registryPath -propertyName $propertyName -value $value
	
	# Clear console history
	$ConsoleHistory = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
	Write-Log "Clear console history"
	Remove-Path "$ConsoleHistory"
	  
	Write-Log "Repair started"
	Write-Log "Started Dism Restore Health"
	Start-Process cmd.exe -ArgumentList "/c Dism /Online /Cleanup-Image /RestoreHealth" -Wait -NoNewWindow

	Write-Log "Started System File Checker"
	Start-Process cmd.exe -ArgumentList "/c sfc /scannow" -Wait -NoNewWindow

	$sourceFile = "$env:SystemRoot\Logs\CBS\CBS.log"
	$timestamp  = Get-Date -Format "yyMMddHHmmss"
	$pattern    = "\[SR\] Cannot repair member file"

	if (Test-Path -Path $sourceFile) {
		try {
			$unrepairables = Select-String -Path $sourceFile -Pattern $pattern

			if ($unrepairables) {
				$destinationFile = "$env:SystemRoot\araid\${timestamp}_SFCResults-Unrepairables.log"
				$unrepairables | Out-File -FilePath $destinationFile -Encoding UTF8
				Write-Log "Unrepairable files detected by SFC. Log created: $destinationFile" "Yellow"
			}
			else {
				Write-Log "No unrepairable files detected by SFC."
			}
		}
		catch {
			Write-Log "Error while processing SFC results: $_" "Red"
		}
		
		Invoke-Item -Path $sourceFile
		
	}
	else {
		Write-Log "CBS.log not found, unable to analyze SFC results." "Yellow"
	}
	
	Write-Log "Chkdsk on reboot"
    Start-Process cmd.exe -ArgumentList "/c echo y | chkdsk $env:homedrive /f" -Wait -NoNewWindow
	
	Read-Host -Prompt "Repair done. Press Enter to restart the computer..."

	Remove-LauncherScript

	try {
		Write-Log "Legacy repair complete. Restarting computer now."
		Restart-Computer -Force -ErrorAction Stop
	} catch {
		Write-Log "Automatic restart failed: $_" "Red"
	}

}

function Remove-RegistryPathAndLog {
    param(
        [string]$RegistryPath
    )

    # Check if the registry key path exists
    if (Test-Path -Path $RegistryPath) {
        # Remove the registry key
        try {
			Remove-Item -Path $RegistryPath -Recurse -Force -ErrorAction Stop
			Write-Log "Removed registry path $RegistryPath"
		} catch {
			Write-Log "Failed to remove registry path ${RegistryPath}: $_" "Yellow"
		}
    } else {
        Write-Log "Registry path $RegistryPath does not exist."
    }
}

# Function to remove registry property and log command
function Remove-RegistryPropertyAndLog {
    param(
        [string]$RegistryPath,
        [string]$PropertyName
    )

    # Check if the registry key path exists
    if (Test-Path -Path $RegistryPath) {
        # Check if the property exists before attempting to remove it
        $propertyExists = Get-ItemProperty -Path $RegistryPath -Name $PropertyName -ErrorAction SilentlyContinue
        if ($propertyExists -ne $null) {
            try {
                Remove-ItemProperty -Path $RegistryPath -Name $PropertyName -Force -ErrorAction Stop
                $remainingProperty = Get-ItemProperty -Path $RegistryPath -Name $PropertyName -ErrorAction SilentlyContinue
                if ($null -eq $remainingProperty) {
                    Write-Log ("Removed property $PropertyName from registry path $RegistryPath")
                } else {
                    Write-Log ("Failed to remove property ${PropertyName} from registry path ${RegistryPath}: still present") "Yellow"
                }
            } catch {
                Write-Log ("Failed to remove property ${PropertyName} from registry path ${RegistryPath}: $_") "Yellow"
            }
        } else {
            Write-Log "Property $PropertyName does not exist at path $RegistryPath"
        }
    }
    else {
        Write-Log "Registry path $RegistryPath does not exist."
    }
}


Function Araid-CleanAndRestart {

	Clear-Host
	$Error.Clear()

	Write-Log "Cleaning started."
	Write-Host "Please wait..."

	Disable-Services

	# Clear recycle bin
	Clear-RecycleBin -Force -ErrorAction SilentlyContinue
	Write-Log "Clear recycle bin"
	
	$shortcutsToKeep = @("Microsoft Edge.lnk", "File Explorer.lnk")
    
    $taskbarPath = "$env:APPDATA\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar"
    $allShortcuts = Get-ChildItem -Path $taskbarPath -Filter *.lnk

    foreach ($shortcut in $allShortcuts) {
        if ($shortcutsToKeep -notcontains $shortcut.Name) {
			$shortcutPath = $shortcut.FullName
            try {
                Remove-Path "$shortcutPath"
            }
            catch {
                Write-Log "Failed to remove: $($shortcut.Name). Error: $_"
            }
        }
    }
	
	# Show Taskbar
	$registryPath = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StuckRects3'
	$propertyName = 'Settings'

	# Get the current settings
	$currentSettings = Get-ItemProperty -Path $RegistryPath

	# Update the settings value (index 8) to 2
	$currentSettings.Settings[8] = 2

	Write-Log "Show Taskbar"
	Set-RegistryProperty -registryPath $registryPath -propertyName $propertyName -value $currentSettings.Settings

	# Show Desktop Icons
	Write-Log "Show Desktop Icons"
	$registryPath = "HKCU:\SOFTWARE\Microsoft\Windows\Shell\Bags\1\Desktop"
	$propertyName = 'FFlags'
	$value = 1075839524
	#1075839520 (Auto arrange icons = OFF and Align icons to grid = OFF) 
	#1075839521 (Auto arrange icons = ON and Align icons to grid = OFF) 
	#1075839524 (Auto arrange icons = OFF and Align icons to grid = ON) default
	#1075839525 (Auto arrange icons = ON and Align icons to grid = ON)
	Set-RegistryProperty -registryPath $registryPath -propertyName $propertyName -value $value

	$registryPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
	$propertyName = 'HideIcons'
	$value = 0
	Set-RegistryProperty -registryPath $registryPath -propertyName $propertyName -value $value

	Write-Log "Remove Recent in File Explorer Home"
	$registryPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer'
	$propertyName = 'ShowRecent'
	$value = 0
	Set-RegistryProperty -registryPath $registryPath -propertyName $propertyName -value $value

	Write-Log "Remove Frequent Folders in Quick Access in File Explorer Home"
	$registryPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer'
	$propertyName = 'ShowFrequent'
	$value = 0
	Set-RegistryProperty -registryPath $registryPath -propertyName $propertyName -value $value

	Write-Log "Turn Off Show Files from Office.com in File Explorer Home for Current User"
	$registryPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer'
	$propertyName = 'ShowCloudFilesInQuickAccess'
	$value = 0
	Set-RegistryProperty -registryPath $registryPath -propertyName $propertyName -value $value

	Write-Log "Open File Explorer to This PC"
	$registryPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'
	$propertyName = 'LaunchTo'
	$value = 1
	Set-RegistryProperty -registryPath $registryPath -propertyName $propertyName -value $value
	
	Write-Log "Show hidden files, folders and drives"
	$registryPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'
	$propertyName = 'Hidden'
	$value = 1
	Set-RegistryProperty -registryPath $registryPath -propertyName $propertyName -value $value

	Write-Log "Show This PC on desktop"
	$registryPath="HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\HideDesktopIcons\NewStartPanel"
	$propertyName="{20D04FE0-3AEA-1069-A2D8-08002B30309D}"
	$value = 0
	Set-RegistryProperty -registryPath $registryPath -propertyName $propertyName -value $value

	Write-Log "Disable Automatic Restart"
	$registryPath="HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl"
	$propertyName="AutoReboot"
	$value = 0
	Set-RegistryProperty -registryPath $registryPath -propertyName $propertyName -value $value

	Write-Log "Changed debugging: Kernel memory dump"	
	$propertyName="CrashDumpEnabled"
	$value = 2
	Set-RegistryProperty -registryPath $registryPath -propertyName $propertyName -value $value

	# Clear console history
	$ConsoleHistory = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
	Write-Log "Clear console history"
	Remove-Path "$ConsoleHistory"
	
	# Clear typed history in File Explorer address bar
	$registryPath = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths'
	Write-Log "Clear typed history in File Explorer address bar"
	Remove-RegistryPathAndLog -RegistryPath $registryPath

	# Clear typed history in Run dialog
	$registryPath = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'
	Write-Log "Clear typed history in Run dialog"
	Remove-RegistryPathAndLog -RegistryPath $registryPath
	
	# Clear Media Player Classic
	$registryPath = 'HKCU:\SOFTWARE\MPC-HC\MPC-HC\MediaHistory'
	Write-Log "Clear Media Player Classic"
	Remove-RegistryPathAndLog -RegistryPath $registryPath
	
	# Clear ArcHistory from Compression settings
	$registryPath = 'HKCU:\Software\7-Zip\Compression'
	$propertyName = 'ArcHistory'
	Write-Log "Clear 7zip ArcHistory from Compression settings"
	Remove-RegistryPropertyAndLog -RegistryPath $registryPath -PropertyName $propertyName

	# Clear PathHistory from Extraction settings
	$registryPath = 'HKCU:\Software\7-Zip\Extraction'
	$propertyName = 'PathHistory'
	Write-Log "Clear 7zip PathHistory from Extraction settings"
	Remove-RegistryPropertyAndLog -RegistryPath $registryPath -PropertyName $propertyName

	# Clear CopyHistory from FM settings
	$registryPath = 'HKCU:\Software\7-Zip\FM'
	$propertyName = 'CopyHistory'
	Write-Log "Clear 7zip CopyHistory from FM settings"
	Remove-RegistryPropertyAndLog -RegistryPath $registryPath -PropertyName $propertyName

	# Clear FolderHistory from FM settings
	$propertyName = 'FolderHistory'
	Write-Log "Clear 7zip FolderHistory from FM settings"
	Remove-RegistryPropertyAndLog -RegistryPath $registryPath -PropertyName $propertyName

	# Clear PanelPath0 from FM settings
	$propertyName = 'PanelPath0'
	Write-Log "Clear 7zip PanelPath0 from FM settings"
	Remove-RegistryPropertyAndLog -RegistryPath $registryPath -PropertyName $propertyName

	# Disable Startup for skype
	$registryPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'
	$propertyName = 'Skype for Desktop'
	Write-Log "Disable Startup for skype"
	Remove-RegistryPropertyAndLog -RegistryPath $registryPath -PropertyName $propertyName
	
	$registryPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
	$propertyName = 'Skype for Desktop'
	Remove-RegistryPropertyAndLog -RegistryPath $registryPath -PropertyName $propertyName
	
	$registryPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunNotification'
	$propertyName = 'StartupTNotiSkype for Desktop'
	Remove-RegistryPropertyAndLog -RegistryPath $registryPath -PropertyName $propertyName

	# Set wallpaper based on manufacturer
	$Manufacturers = @(
		# Keep all your existing OEM wallpaper paths here.
		"$env:systemroot\Web\Wallpaper\backgroundDefault.jpg",
		"$env:systemroot\Web\Wallpaper\Dell\BlueLava_1112000xx_inspiron_wallpaper58095_16x9_72dpi_RGB.jpg",
		"$env:systemroot\Web\Wallpaper\Dell\01.jpg",
		"$env:systemroot\Web\Wallpaper\Dell\Win7 Blue 1920x1200.jpg",
		"$env:systemroot\Web\Wallpaper\Dell\Win Blue 1920x1200.jpg",
		"$env:systemroot\Web\Wallpaper\Dell\Wallpaper_Vostro_M13.jpg",
		"$env:systemroot\Web\Wallpaper\Alienware\AW_ChromeHead_72dpi.jpg",
		"$env:systemroot\Web\Wallpaper\dell\AFX_FHD.png",
		"$env:systemroot\Web\Wallpaper\Hewlett-Packard Backgrounds\backgroundDefault.jpg",
		"$env:systemroot\Web\Wallpaper\HP Backgrounds\backgroundDefault.jpg",
		"$env:systemroot\System32\oobe\info\Wallpaper\backgroundDefault.jpg",
		"$env:systemroot\Web\Wallpaper\Lenovo\LenovoWallpaper.jpg",
		"$env:systemroot\Web\Wallpaper\Lenovo\Black Burst.jpg",
		"$env:systemroot\Web\Wallpaper\Lenovo\3.jpg",
		"$env:systemroot\ASUS\wallpapers\ASUS.jpg",
		"$env:systemroot\Web\Wallpaper\acer01.jpg",
		"$env:systemroot\Web\Wallpaper\WALLPAPER.jpg",
		"$env:systemroot\Web\Wallpaper\Surface\Surface.jpg",
		"$env:systemroot\Web\Wallpaper\MateBook\01.jpg",
		"$env:systemroot\Web\Wallpaper\MateBook\Wallpaper01.jpg"
	)

	$DefaultWallpaper = "$env:systemroot\Web\Wallpaper\Windows\img0.jpg"

	# Windows Spotlight owns the wallpaper; do not reapply it as a static image.
	# Fresh Windows 11 24H2 installs can run Spotlight with no explicit BackgroundType value,
	# so an absent value must be treated as "leave wallpaper alone" too.
	$BackgroundType = (Get-ItemProperty `
		-Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Wallpapers" `
		-Name BackgroundType `
		-ErrorAction SilentlyContinue).BackgroundType

	if ($null -eq $BackgroundType -or $BackgroundType -eq 3) {
		Write-Log "Windows Spotlight is on or wallpaper mode is unknown; wallpaper unchanged"
	}
	else {
		# Priority 1: OEM wallpaper
		$SelectedWallpaper = $null

		foreach ($manufacturer in $Manufacturers) {
			if (Test-Path $manufacturer -PathType Leaf) {
				$SelectedWallpaper = $manufacturer
				break
			}
		}

		# Priority 2: Default Windows wallpaper
		if (-not $SelectedWallpaper -and
			(Test-Path $DefaultWallpaper -PathType Leaf)) {

			$SelectedWallpaper = $DefaultWallpaper
		}

		# Apply selected wallpaper
		if ($SelectedWallpaper) {
			Set-ItemProperty -Path "HKCU:\Control Panel\Desktop" `
				-Name Wallpaper -Value $SelectedWallpaper -Force

			RUNDLL32.EXE user32.dll,UpdatePerUserSystemParameters

			Write-Log "Successfully changed wallpaper with $SelectedWallpaper"
		} else {
			Write-Log "No available wallpaper found"
		}
	}

	Clear-UnknownDevices
	
	Clear-UserCacheFiles
	Clear-GlobalWindowsCache
	Clear-DuplicateOldDrivers
	
	Write-Log "Clear all event logs"
	wevtutil el | ForEach-Object {
		try {
			wevtutil cl $_
			Write-Log "Cleared event log: $_"
		} catch {
			Write-Log "Failed to clear log $_ : $_" "Yellow"
		}
	}

	
	
	Set-SmbClientConfiguration -RequireSecuritySignature $false -Force
	Write-Log "Set-SmbClientConfiguration -RequireSecuritySignature false -Force"
	Set-SmbClientConfiguration -EnableInsecureGuestLogons $true -Force
	Write-Log "Set-SmbClientConfiguration -EnableInsecureGuestLogons true -Force"
	
	# Errors are logged but do not stop cleanup; restart happens either way.
	if ($Error.Count -gt 0) {
		Write-Log "Cleanup finished with $($Error.Count) error(s); restarting anyway. Review logged errors." "Red"
		$Error | ForEach-Object { Write-Log "Observed error (continued): $_" "Red" }
	}
	else {
		Write-Log "Cleanup complete. Restarting computer now."
	}

	Backup-AraidLogFolder

	Remove-LauncherScript

	try {
		Restart-Computer -Force -ErrorAction Stop
	} catch {
		Write-Log "Automatic restart failed: $_" "Red"
	}
	
}

function Stop-ServiceSafely {
    param(
        [Parameter(Mandatory)]
        [string]$ServiceName,

        [int]$TimeoutSeconds = 90,
        [int]$RetryCount = 3,
        [int]$RetryDelaySeconds = 5
    )

    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if (-not $svc) {
        Write-Log "Service $ServiceName not found (skipped)" "DarkGray"
        return $true
    }

    if ($svc.Status -eq 'Stopped') {
        Write-Log "Service $ServiceName already stopped" "DarkGray"
        return $true
    }

    # Stop dependent services first
    foreach ($dep in $svc.DependentServices) {
        if ($dep.Status -eq 'Running') {
            Write-Log "Stopping dependent service: $($dep.Name)"
            Stop-ServiceSafely -ServiceName $dep.Name -TimeoutSeconds 60
        }
    }

    for ($attempt = 1; $attempt -le $RetryCount; $attempt++) {
        try {
            Write-Log "Stopping $ServiceName (attempt $attempt)"
            Stop-Service -Name $ServiceName -Force -ErrorAction Stop
        } catch {
            Write-Log "Stop attempt $attempt failed for ${ServiceName}: $_" "Yellow"
        }

        Start-Sleep -Seconds $RetryDelaySeconds

        # Check status
        $currentStatus = (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue).Status
        if ($currentStatus -eq 'Stopped') {
            Write-Log "$ServiceName stopped successfully"
            return $true
        }
    }

    # Wait up to timeout
    $elapsed = 0
    while ($elapsed -lt $TimeoutSeconds) {
        $currentStatus = (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue).Status
        if ($currentStatus -eq 'Stopped') {
            Write-Log "$ServiceName fully stopped after wait"
            return $true
        }
        Start-Sleep -Seconds 2
        $elapsed += 2
    }

    Write-Log "Service $ServiceName could not be stopped safely (skipped)" "Yellow"
    return $false
}

function Ensure-ServiceStopped {
    param(
        [Parameter(Mandatory)]
        [string]$ServiceName
    )

    Stop-ServiceSafely -ServiceName $ServiceName -TimeoutSeconds 120
}

function Disable-Services {

    $services = @(
        # ---- Telemetry ----
        "DiagTrack",                 # Connected User Experiences and Telemetry
        "dmwappushservice",          # WAP Push telemetry service

        # ---- Rare Windows Features ----
        "Fax",                       # Fax service
        "RetailDemo",                # Store demo mode
        "AssignedAccessManagerSvc",  # Windows kiosk mode
        "wisvc",                     # Windows Insider service

        # ---- Security / Enterprise ----
        "RemoteRegistry",            # Remote registry editing

        # ---- Smart Card ----
        "SCardSvr",                  # Smart card authentication
        "ScDeviceEnum",              # Smart card device detection
        "SCPolicySvc",               # Smart card removal policy

        # ---- OEM / Audio Enhancements ----
        "NahimicService"             # OEM audio enhancement service
    )

    foreach ($svc in $services) {

        Write-Log "Check if $svc exists"

        $service = Get-Service -Name $svc -ErrorAction SilentlyContinue
        if (-not $service) {
            Write-Log "$svc does not exist." "DarkGray"
            continue
        }

        # Stop safely
        if ($service.Status -eq 'Running') {
            Write-Log "Stopping $svc..."
            Stop-ServiceSafely -ServiceName $svc -TimeoutSeconds 120 | Out-Null
        }

        # Disable startup
        try {
            Write-Log "Setting $svc startup to Disabled..."
            Set-Service -Name $svc -StartupType Disabled -ErrorAction Stop
        } catch {
            Write-Log "Failed to set ${svc} StartupType to Disabled: $_" "Yellow"
        }

        # Confirm actual status + start mode
        $updated = Get-Service -Name $svc -ErrorAction SilentlyContinue
        $w = Get-CimInstance Win32_Service -Filter "Name='$svc'" -ErrorAction SilentlyContinue

        $startMode = if ($w) { $w.StartMode } else { "Unknown" }
        Write-Log "Service: $svc | Status: $($updated.Status) | StartMode: $startMode"
    }
}

function kill-necessary {

    $tasks = @(
        "explorer.exe","skype.exe","discord.exe","firefox.exe",
        "chrome.exe","msedge.exe","steam.exe","winword.exe","CiscoCollabHost.exe"
    )

    foreach ($task in $tasks) {
        try {
            $killProcess = Start-Process cmd.exe -ArgumentList "/c taskkill /f /im $task" -NoNewWindow -Wait -PassThru
            if ($killProcess.ExitCode -eq 0) {
                Write-Log "Task killed: $task"
            } else {
                Write-Log "Failed to kill task ${task} (exit code $($killProcess.ExitCode))" "Yellow"
            }
        } catch {
            Write-Log "Failed to kill task ${task}: $_" "Yellow"
        }
    }

    # Order matters (least risky → most risky)
    $services = @(
        "UsoSvc",
        "bits",
        "dosvc",
        "wuauserv"
    )

    foreach ($svc in $services) {
        Stop-ServiceSafely -ServiceName $svc -TimeoutSeconds 120
    }

    Write-Log "Kill necessary process done."
}

Function Close-OfficeApps {
    $apps = @("WINWORD","MSACCESS","EXCEL","ONENOTE","OUTLOOK","POWERPNT","MSPUB")
    foreach ($app in $apps) {
        $proc = Get-Process -Name $app -ErrorAction SilentlyContinue
        if ($proc) {
            Stop-Process -Name $app -Force -ErrorAction SilentlyContinue
            Write-Log "Closed $app"
        }
    }
}

Function Set-OEMRegistry {
    $paths = @(
        "HKLM:\SOFTWARE\Microsoft\Office\16.0\Common\OEM",
        "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Office\16.0\Common\OEM"
    )
    foreach ($p in $paths) {
        if (!(Test-Path $p)) { New-Item -Path $p -Force | Out-Null }
        Set-ItemProperty -Path $p -Name OOBEMode -Value "OEMTA"
        Write-Log "Set OOBEMode at $p"
    }
}

Function Is-WindowsActivated {
    try {
        $status = Get-CimInstance -Class SoftwareLicensingProduct `
            -Filter "ApplicationId = '55c92734-d682-4d71-983e-d6ec3f16059f' AND LicenseStatus = 1 AND PartialProductKey IS NOT NULL AND LicenseIsAddon = False"
        return [bool]$status
    } catch {
        return $false
    }
}

Function Activate-Office {
    $officePaths = @(
        "$env:ProgramFiles\Microsoft Office\root\Office16"
    )

    if ($env:ProgramFiles -and ${env:ProgramFiles(x86)}) {
        $officePaths += "${env:ProgramFiles(x86)}\Microsoft Office\root\Office16"
    }

    foreach ($p in $officePaths) {
        $ospp = Join-Path $p "OSPP.VBS"
        if (Test-Path $ospp) {
            cscript.exe $ospp /act | Out-Null
            Write-Log "Triggered Office activation at $p"
        }
    }
}

Function Move-Pagefile {
    param(
        [Parameter(Mandatory)]
        [string]$Drive,
        [int]$InitialSize = 4096,
        [int]$MaximumSize = 8192
    )

    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management"

    try {
        Write-Log "Configuring pagefile on $Drive"

        Set-ItemProperty -Path $regPath -Name AutomaticManagedPagefile -Value 0 -Type DWord

        $newPagefile = @("$Drive\pagefile.sys $InitialSize $MaximumSize")

        Set-ItemProperty -Path $regPath -Name PagingFiles -Value $newPagefile -Type MultiString

        Write-Log "Pagefile set to $Drive\pagefile.sys ($InitialSize MB - $MaximumSize MB)"
        Write-Log "Reboot required for pagefile changes to take effect" "Yellow"

        return $true
    }
    catch {
        Write-Log "Failed to configure pagefile: $_" "Red"
        return $false
    }
}

Function Cleanup-OldPagefiles {
    Get-ChildItem -Path "C:\" -Filter "pagefile.sys" -Force -ErrorAction SilentlyContinue |
        ForEach-Object {
            Write-Log "Old pagefile detected: $($_.FullName) (will be removed on reboot)"
        }
}

function Move-Folder {

    $foldersToMove = @(
        @{ Source = "$env:homedrive\MSOCache"; DestinationRoot = "D:\homedrive" },
        @{ Source = "$env:SystemRoot\SoftwareDistribution"; DestinationRoot = "D:\systemroot"; Service = "wuauserv" },
        @{ Source = "$env:SystemRoot\Temp"; DestinationRoot = "D:\systemroot" },
        @{ Source = "$env:SystemRoot\LiveKernelReports"; DestinationRoot = "D:\systemroot" },
		@{ Source = "$env:ProgramData\Package Cache"; DestinationRoot = "D:\ProgramData" },
		#@{ Source = "$env:SystemRoot\Installer"; DestinationRoot = "D:\systemroot"; Service = "TrustedInstaller" } #msi installer will fail
        #@{ Source = "$env:SystemRoot\System32\winevt\Logs"; DestinationRoot = "D:\systemroot\System32\winevt\Logs"; Service = "EventLog" }, #always fail
        #@{ Source = "$env:ProgramData\Microsoft\Windows\WER"; DestinationRoot = "D:\ProgramData\Microsoft\Windows"; Service = "EventLog" } #always fail
		@{ Source = "$env:SystemRoot\Logs"; DestinationRoot = "D:\systemroot" }
    )

    $allMovesSucceeded = $true

    foreach ($folder in $foldersToMove) {
        $source = $folder.Source
        $destinationRoot = $folder.DestinationRoot
		$Service = $folder.Service
		$movedByThisRun = $false

        $folderName = [System.IO.Path]::GetFileName($source.TrimEnd('\'))
        $destination = Join-Path -Path $destinationRoot -ChildPath $folderName

        $sourceItem = Get-Item -Path $source -Force -ErrorAction SilentlyContinue
        $destinationExists = Test-Path -Path $destination
        $isExpectedJunction = $false

        if ($null -ne $sourceItem -and $sourceItem.LinkType -eq 'Junction') {
            $destinationFullPath = [System.IO.Path]::GetFullPath($destination).TrimEnd('\')
            foreach ($target in @($sourceItem.Target)) {
                if ([string]::Equals([System.IO.Path]::GetFullPath($target).TrimEnd('\'), $destinationFullPath, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $isExpectedJunction = $true
                    break
                }
            }
        }

        if ($null -eq $sourceItem) {
            if ($destinationExists) {
                Write-Log "Folder missing at $source but data exists at $destination. Manual repair required." "Red"
                $allMovesSucceeded = $false
            } else {
                Write-Log "Skipped $source (not found)" "DarkGray"
            }
            continue
        }

        if ($isExpectedJunction) {
            Write-Log "Already moved: $source -> $destination" "DarkGray"
            continue
        }

        if ($destinationExists) {
            Write-Log "Destination already exists: $destination. Left $source unchanged." "Yellow"
            $allMovesSucceeded = $false
            continue
        }

        try {
			# Stop the associated service if needed
			if (-not [string]::IsNullOrEmpty($Service)) {
				if (-not (Stop-ServiceSafely -ServiceName $Service -TimeoutSeconds 120)) {
					throw "Service $Service could not be stopped"
				}
			}

            $destinationParent = Split-Path -Path $destination -Parent
            New-Item -ItemType Directory -Path $destinationParent -Force -ErrorAction Stop | Out-Null

            Move-Item -Path $source -Destination $destination -Force -ErrorAction Stop
            $movedByThisRun = $true
            Write-Log "Moved $source to $destination"

            New-Item -ItemType Junction -Path $source -Target $destination -ErrorAction Stop | Out-Null
            Write-Log "Junction created: $source -> $destination"
        } catch {
            Write-Log "Error moving ${source}: $_" "Red"

            if ($movedByThisRun -and -not (Test-Path -Path $source) -and (Test-Path -Path $destination)) {
                try {
                    Move-Item -Path $destination -Destination $source -Force -ErrorAction Stop
                    Write-Log "Rolled back $source from $destination"
                } catch {
                    Write-Log "Rollback FAILED for ${source}. Data remains at ${destination}: $_" "Red"
                }
            } elseif ($movedByThisRun) {
                Write-Log "Rollback skipped for ${source}: unexpected state. Data remains at ${destination}" "Red"
            } elseif (Test-Path -Path $destination) {
                Write-Log "Partial destination may remain at ${destination}; source is ${source}" "Yellow"
            }

            $allMovesSucceeded = $false
        }
    }
	
	if ($allMovesSucceeded) {
		if (Test-Path "D:\") {
			if (Move-Pagefile -Drive "D:") {
				Write-Log "Pagefile configured on D:. Reboot required; cleanup restart will apply it." "Yellow"
			} else {
				Write-Log "Pagefile configuration failed. Reboot not requested." "Red"
			}
		} else {
			Write-Log "Drive D: not found. Pagefile move skipped." "Yellow"
		}
	} else {
		Write-Log "Pagefile move skipped: folder move failed." "Yellow"
	}

    if ($allMovesSucceeded) {
        Write-Log "Move folder done."
    } else {
        Write-Log "Move folder finished with errors." "Yellow"
    }
    return $allMovesSucceeded
}

Function OEMofficeActivation {
	
	Clear-Host

	Write-Log "Starting OEM Office Activation..."
	Write-Host "Please wait..."
	
	# remove if exist
	$ProvisionOffice = "$env:SystemRoot\araid\ProvisionOffice.ps1"
	if (Test-Path -Path $ProvisionOffice) {
		Write-Log "Remove ProvisionOffice.ps1"
		Remove-Path "$ProvisionOffice"
	}
	
	Try {
        Unregister-ScheduledTask -TaskName "OEMOfficeProvision" -Confirm:$false -ErrorAction SilentlyContinue
    } catch {}
	
	# Clear console history
	$ConsoleHistory = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
	Write-Log "Clear console history"
	Remove-Path "$ConsoleHistory"
	$oem = $false
	
	# Check Windows activation
    if (Is-WindowsActivated) {
        Write-Log "Windows is already activated."
		$oem = $true
    } else {
        Write-Log "Windows is not activated. Installing OEM SLP key from BIOS..."
        $OEMKey = (Get-CimInstance -ClassName SoftwareLicensingService).OA3xOriginalProductKey

        if ($OEMKey) {
            Write-Log "OEM SLP key found in BIOS (value redacted)."
            $sls = Get-CimInstance -ClassName SoftwareLicensingService
            $null = Invoke-CimMethod -InputObject $sls -MethodName InstallProductKey -Arguments @{ ProductKey = $OEMKey }
            Start-Process -FilePath "cscript.exe" -ArgumentList "/Nologo C:\Windows\System32\slmgr.vbs /ato" -Wait
            Write-Log "Windows activation attempted."
			$oem = $true
        } else {
            Write-Log "No OEM SLP key found in BIOS. Activation skipped."
			$oem = $false
        }
    }
	
	if ($oem) {
		# Activate Office
		Close-OfficeApps
		Set-OEMRegistry
		Activate-Office
		Write-Log "OEM Office Activation Completed."
	} else {
		Write-Log "Non-OEM system detected. Office activation skipped."
	}
	
	Backup-AraidLogFolder

	Remove-LauncherScript

	try {
		Write-Log "OEM activation complete. Restarting computer now."
		Restart-Computer -Force -ErrorAction Stop
	} catch {
		Write-Log "Automatic restart failed: $_" "Red"
	}
}

Clear-Host
kill-necessary

# Run long actions in a separate runspace so the form stays responsive.
function Invoke-LongAction {
    param(
        [Parameter(Mandatory)][System.Windows.Forms.Button]$Button,
        [Parameter(Mandatory)][scriptblock]$Action
    )

    if ($script:actionPs) { return }

    $Button.Enabled = $false
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor

    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault2()
    foreach ($command in Get-Command -CommandType Function | Where-Object { -not $_.ModuleName }) {
        $iss.Commands.Add([System.Management.Automation.Runspaces.SessionStateFunctionEntry]::new($command.Name, $command.Definition))
    }
    $iss.Variables.Add([System.Management.Automation.Runspaces.SessionStateVariableEntry]::new('log', $log, ''))
    $iss.Variables.Add([System.Management.Automation.Runspaces.SessionStateVariableEntry]::new('wingetChecked', $global:wingetChecked, ''))

    $ps = [powershell]::Create()
    $ps.Runspace = [runspacefactory]::CreateRunspace($iss)
    $ps.Runspace.Open()

    # Runspace Write-Host goes to its information stream; poll it on the UI thread.
    $script:actionInfoCount = 0

    [void]$ps.AddScript($Action.ToString())
    $script:actionAsync = $ps.BeginInvoke()
    $script:actionPs = $ps
    $script:actionButton = $Button

    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 100
    $script:actionTimer = $timer
    $timer.Add_Tick({
        $info = $script:actionPs.Streams.Information
        while ($script:actionInfoCount -lt $info.Count) {
            $message = [string]$info[$script:actionInfoCount].MessageData
            Write-Host $message
            $script:actionInfoCount++
        }
        if (-not $script:actionAsync.IsCompleted) { return }

        $script:actionTimer.Stop()
        $ps = $script:actionPs
        $button = $script:actionButton
        try {
            $ps.EndInvoke($script:actionAsync) | Out-Null
        } catch {
            $details = $_ | Format-List * -Force | Out-String
            Write-Log "Action failed: $details" "Red"
            [System.Windows.Forms.MessageBox]::Show(
                "Operation failed. Check the log at:`n$log`n`n$($_.Exception.Message)",
                "Script Error",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Error
            ) | Out-Null
        } finally {
            $info = $ps.Streams.Information
            while ($script:actionInfoCount -lt $info.Count) {
                $message = [string]$info[$script:actionInfoCount].MessageData
                Write-Host $message
                $script:actionInfoCount++
            }
            $button.Enabled = $true
            $form.Cursor = [System.Windows.Forms.Cursors]::Default
            $script:actionTimer.Dispose()
            $ps.Runspace.Close()
            $ps.Runspace.Dispose()
            $ps.Dispose()
            $script:actionTimer = $null
            $script:actionPs = $null
            $script:actionInfoCount = 0
            $script:actionAsync = $null
            $script:actionButton = $null
            Backup-AraidLogFolder
        }
    })
    $timer.Start()
}

# Create the form
$form = New-Object System.Windows.Forms.Form
$form.Text = "Araid Scripts"
$form.Size = New-Object System.Drawing.Size(480, 430)
$form.TopMost = $true
$form.ControlBox = $true
$form.MinimizeBox = $true
$form.MaximizeBox = $false

# Create label for install
$label1 = New-Object System.Windows.Forms.Label
$label1.Text = "Install default softwares"
$label1.Location = New-Object System.Drawing.Point(270, 40)
$label1.Size = New-Object System.Drawing.Size(190, 20)

# Create button for install
$button1 = New-Object System.Windows.Forms.Button
$button1.Text = "1. Install Package"
$button1.Location = New-Object System.Drawing.Point(50, 30)
$button1.Size = New-Object System.Drawing.Size(190, 30)
$button1.Add_Click({
	Invoke-LongAction -Button $button1 -Action { Araid-install-package }
})

# Create label for Upgrade
$label2 = New-Object System.Windows.Forms.Label
$label2.Text = "Upgrade all installed softwares"
$label2.Location = New-Object System.Drawing.Point(270, 100)
$label2.Size = New-Object System.Drawing.Size(190, 20)

# Create button for Upgrade
$button2 = New-Object System.Windows.Forms.Button
$button2.Text = "2. Upgrade Package"
$button2.Location = New-Object System.Drawing.Point(50, 90)
$button2.Size = New-Object System.Drawing.Size(190, 30)
$button2.Add_Click({
	Invoke-LongAction -Button $button2 -Action { Araid-upgrade-package }
})

# Create label for Clean and Restart
$label3 = New-Object System.Windows.Forms.Label
$label3.Text = "Full OS drive clean and reboot"
$label3.Location = New-Object System.Drawing.Point(270, 160)
$label3.Size = New-Object System.Drawing.Size(190, 20)

# Create button for Clean and Restart
$button3 = New-Object System.Windows.Forms.Button
$button3.Text = "3. Clean and Restart"
$button3.Location = New-Object System.Drawing.Point(50, 150)
$button3.Size = New-Object System.Drawing.Size(190, 30)
$button3.Add_Click({
    $result = [System.Windows.Forms.MessageBox]::Show(
        "No Ragrets?",
        "Confirmation",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Warning
    )

    if ($result -eq [System.Windows.Forms.DialogResult]::Yes) {
        Invoke-LongAction -Button $button3 -Action { Araid-CleanAndRestart }
    }
})

# Create label for Legacy Repair
$label4 = New-Object System.Windows.Forms.Label
$label4.Text = "Legacy Repair and reboot"
$label4.Location = New-Object System.Drawing.Point(270, 220)
$label4.Size = New-Object System.Drawing.Size(190, 20)

# Create button for Legacy Repair
$button4 = New-Object System.Windows.Forms.Button
$button4.Text = "Legacy Repair"
$button4.Location = New-Object System.Drawing.Point(50, 210)
$button4.Size = New-Object System.Drawing.Size(190, 30)
$button4.Add_Click({
	Invoke-LongAction -Button $button4 -Action { Araid-LegacyRepair }
})

# Create label for Move Folder
$label5 = New-Object System.Windows.Forms.Label
$label5.Text = "Move Folder to D:\"
$label5.Location = New-Object System.Drawing.Point(270, 280)
$label5.Size = New-Object System.Drawing.Size(190, 20)

# Create button for Move Folder
$button5 = New-Object System.Windows.Forms.Button
$button5.Text = "Move Folder to D:\"
$button5.Location = New-Object System.Drawing.Point(50, 270)
$button5.Size = New-Object System.Drawing.Size(190, 30)
$button5.Add_Click({
	Invoke-LongAction -Button $button5 -Action { Move-Folder }
})

# Create label for OEMofficeActivation
$label6 = New-Object System.Windows.Forms.Label
$label6.Text = "OEM office Activation"
$label6.Location = New-Object System.Drawing.Point(270, 340)
$label6.Size = New-Object System.Drawing.Size(190, 20)

# Create button for OEMofficeActivation
$button6 = New-Object System.Windows.Forms.Button
$button6.Text = "OEMofficeActivation"
$button6.Location = New-Object System.Drawing.Point(50, 330)
$button6.Size = New-Object System.Drawing.Size(190, 30)
$button6.Add_Click({
	Invoke-LongAction -Button $button6 -Action { OEMofficeActivation }
})

# Add buttons to the form
$form.Controls.Add($label1)
$form.Controls.Add($button1)
$form.Controls.Add($label2)
$form.Controls.Add($button2)
$form.Controls.Add($label3)
$form.Controls.Add($button3)
$form.Controls.Add($label4)
$form.Controls.Add($button4)
$form.Controls.Add($label5)
$form.Controls.Add($button5)
$form.Controls.Add($label6)
$form.Controls.Add($button6)

# Show the form
$form.ShowDialog()