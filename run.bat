@echo off
cls
echo ========================================
echo Phishing Detection System - Launcher
echo ========================================
echo.

REM Check if bin directory exists
if not exist bin (
    echo Creating bin directory...
    mkdir bin
)

REM Check if lib directory exists
if not exist lib (
    echo ERROR: lib folder not found!
    echo Please create 'lib' folder and add required JAR files.
    pause
    exit /b 1
)

echo Compiling Java files...
javac -cp "lib\*" -d bin src\com\phishing\detection\*.java

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo ERROR: Compilation failed!
    echo Check that all JAR files are in lib\ folder
    pause
    exit /b 1
)

echo Compilation successful!
echo.
echo Launching application with Java module fixes...
echo.

REM Run with module access flags to fix Weka Java 17+ issues
java --add-opens java.base/java.lang=ALL-UNNAMED ^
     --add-opens java.base/java.util=ALL-UNNAMED ^
     --add-opens java.base/java.lang.reflect=ALL-UNNAMED ^
     -cp "bin;lib\*" com.phishing.detection.PhishingDetectorGUI

echo.
echo Application closed.
pause
