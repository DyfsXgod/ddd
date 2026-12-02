@echo off
chcp 65001 >nul
set PYTHONUTF8=1
set PYTHONUNBUFFERED=1
cd /d "%~dp0"
title CloudTask
echo Запуск CloudTask...
where py >nul 2>nul
if not errorlevel 1 (
    py server.py
    goto end
)
where python >nul 2>nul
if not errorlevel 1 (
    python server.py
    goto end
)
echo.
echo Python не найден.
echo Установите Python 3.10 или новее с сайта python.org
echo и при установке отметьте галочку "Add python.exe to PATH".
:end
echo.
echo Сервер остановлен.
pause
