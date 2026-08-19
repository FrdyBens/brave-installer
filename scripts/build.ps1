$ProjectDir = Split-Path -Parent $MyInvocation.MyCommand.Path | Split-Path -Parent
$SrcDir = Join-Path $ProjectDir "src\Sevelr"
$OutDir = Join-Path $ProjectDir "build"

Write-Host "Building Sevelr Launcher (Self-Contained Windows x64)..." -ForegroundColor Cyan

# Ensure dotnet command exists
if (-not (Get-Command "dotnet" -ErrorAction SilentlyContinue)) {
    Write-Error ".NET SDK ('dotnet') command not found. Please install the .NET 8 SDK and restart PowerShell."
    exit 1
}

# Run dotnet publish
dotnet publish "$SrcDir\Sevelr.csproj" -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o "$OutDir"

if ($LASTEXITCODE -ne 0) {
    Write-Error "Build failed with exit code $LASTEXITCODE. See output above for errors."
    exit $LASTEXITCODE
}

Write-Host "`nBuild Complete! Executable created at $OutDir\Sevelr.exe" -ForegroundColor Green