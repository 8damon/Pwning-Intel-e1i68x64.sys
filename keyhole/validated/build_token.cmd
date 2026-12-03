@echo off
rem Run from an x64 Developer Command Prompt with the existing toolchain.
cl.exe /nologo /std:c++17 /O2 /W4 /WX /EHsc "%~dp0e1i_token_direct.cpp" /Fo:"%~dp0e1i_token_direct.obj" /Fe:"%~dp0e1i_token_direct.exe" /link advapi32.lib ws2_32.lib
exit /b %errorlevel%
