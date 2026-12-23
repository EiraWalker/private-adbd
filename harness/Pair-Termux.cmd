@echo off
setlocal
title Termux Pairing - Keep Android Settings Open
py -3 -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>&1
if not errorlevel 1 goto use_py
python3 -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>&1
if not errorlevel 1 goto use_python3
python -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>&1
if not errorlevel 1 goto use_python
echo Python 3.11+ was not found. Install it or add it to PATH.
set "result=1"
goto done
:use_py
py -3 -X utf8 "%~dp0pair_termux_usb.py" %*
set "result=%errorlevel%"
goto done
:use_python3
python3 -X utf8 "%~dp0pair_termux_usb.py" %*
set "result=%errorlevel%"
goto done
:use_python
python -X utf8 "%~dp0pair_termux_usb.py" %*
set "result=%errorlevel%"
:done
if "%~1"=="" pause
exit /b %result%
