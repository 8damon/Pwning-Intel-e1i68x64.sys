@echo off
setlocal
pushd "%~dp0.." || exit /b 1
for %%D in (origami undertow keyhole misfire sleepwalk phantomtag) do (
  call "%%D\build.cmd"
  if errorlevel 1 (
    echo Build failed: %%D 1>&2
    popd
    exit /b 1
  )
)
popd
exit /b 0
