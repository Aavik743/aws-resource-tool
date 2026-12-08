@echo off
setlocal
set "PYTHONPATH=%~dp0;%PYTHONPATH%"
python -m aws_cli.cli %*
exit /b %errorlevel%
