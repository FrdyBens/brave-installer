# Requires Admin rights to properly copy to Program Files if desired, though local user install is safer for isolation.
$InstallDir = "$env:LOCALAPPDATA\Sevelr"
$ConfigDir = "$InstallDir\config"

Write-Host "Installing Sevelr into $InstallDir..."
New-Item -Path $ConfigDir -ItemType Directory -Force | Out-Null

Copy-Item "..\build\Sevelr.exe" -Destination $InstallDir -Force
Copy-Item "..\config\*.json" -Destination $ConfigDir -Force

$ShortcutPath = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Sevelr.lnk"
$WshShell = New-Object -comObject WScript.Shell
$Shortcut = $WshShell.CreateShortcut($ShortcutPath)
$Shortcut.TargetPath = "$InstallDir\Sevelr.exe"
$Shortcut.IconLocation = "$env:PROGRAMFILES\BraveSoftware\Brave-Browser\Application\brave.exe,0"
$Shortcut.Save()

Write-Host "Install Complete. You can now launch Sevelr from the Start Menu." -ForegroundColor Green