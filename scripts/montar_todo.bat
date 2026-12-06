@echo off
REM montar_todo.bat — Lanza el montaje completo del laboratorio desde Windows.
REM Convierte la ruta Windows (E:\...) a la ruta WSL (/mnt/e/...) y ejecuta
REM el pipeline dentro de Ubuntu. Ejecutar como Administrador.
setlocal enabledelayedexpansion

set "REPO=%~dp0.."

where wsl >nul 2>nul
if errorlevel 1 (
  echo [error] WSL no esta instalado. Instale "WSL" desde Microsoft Store.
  pause
  exit /b 1
)

REM E:\ruta\con espacios -> /mnt/e/ruta/con espacios
set "REPO_WSL=%REPO:\=/%"
set "REPO_WSL=%REPO_WSL:E:/mnt/e/%"
set "REPO_WSL=%REPO_WSL:C:/mnt/c/%"
set "REPO_WSL=%REPO_WSL:D:/mnt/d/%"

set "ARGS=%*"
if "%ARGS%"=="" set "ARGS=--demo"

echo Repositorio WSL: %REPO_WSL%
echo Ejecutando: bash scripts/montar_todo.sh %ARGS%
wsl bash -lc "cd '%REPO_WSL%' && sudo bash scripts/montar_todo.sh %ARGS%"

if errorlevel 1 (
  echo.
  echo [error] El script fallo. Revise los mensajes anteriores.
  pause
  exit /b 1
)
pause
