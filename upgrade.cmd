@echo off
msiexec /i "x.msi" /qn /norestart /l*v "/home/runner/work/sysmanage-agent/sysmanage-agent/msiexec.log"
sc start SysManageAgent >nul 2>&1
schtasks /Delete /TN SysManageAgentUpgrade /F >nul 2>&1
