@echo off
echo Building PEMalScan.exe...
go build -o PEMalScan.exe main.go
if %errorlevel% neq 0 (
    echo Error: Compilation failed.
    pause
    exit /b %errorlevel%
)
echo Done! You can now run PEMalScan.exe
