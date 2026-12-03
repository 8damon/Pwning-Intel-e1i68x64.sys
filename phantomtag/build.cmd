@echo off
setlocal
pushd "%~dp0" || exit /b 1
where cl.exe >nul 2>&1
if errorlevel 1 (
  echo Run from an x64 Developer Command Prompt. 1>&2
  popd
  exit /b 1
)
cl.exe /nologo /std:c++17 /EHsc /W4 /WX src\poc.cpp /Fe:phantomtag.exe /link Advapi32.lib
set "result=%errorlevel%"
popd
exit /b %result%
