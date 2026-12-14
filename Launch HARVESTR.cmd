@echo off
setlocal
pushd "%~dp0" || exit /b 1
python -B main.py --gui
set "harvestr_exit=%errorlevel%"
popd
if not "%harvestr_exit%"=="0" pause
exit /b %harvestr_exit%
