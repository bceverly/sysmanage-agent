@echo off
setlocal
rem Let the agent send its reply before it is stopped.
ping -n 11 127.0.0.1 >nul
sc stop SysManageAgent >nul 2>&1
set /a n=0
:waitstop
sc query SysManageAgent | find "STOPPED" >nul && goto install
set /a n+=1
if %n% geq 60 goto install
ping -n 3 127.0.0.1 >nul
goto waitstop
:install
set /a try=0
:again
set /a try+=1
start "" /wait msiexec /i "x.msi" /qn /norestart MSIRESTARTMANAGERCONTROL=Disable /l*v+ "/home/bceverly/dev/sysmanage-agent/msiexec.log"
set rc=%errorlevel%
echo attempt %try% exit %rc%>>"/home/bceverly/dev/sysmanage-agent/result.txt"
if %rc%==0 goto start
if %rc%==3010 goto start
if %try% geq 3 goto start
net start msiserver >nul 2>&1
ping -n 31 127.0.0.1 >nul
goto again
:start
set /a n=0
:startloop
sc start SysManageAgent >nul 2>&1
ping -n 6 127.0.0.1 >nul
sc query SysManageAgent | find "RUNNING" >nul && goto done
set /a n+=1
if %n% lss 60 goto startloop
:done
schtasks /Delete /TN SysManageAgentUpgrade /F >nul 2>&1
