; Windows Firewall rule for OmniDesk LAN discovery and LAN-direct connections (UDP 36587/36588
; plus per-session ports), limited to the local subnet. Adding a rule needs an elevated
; installer; a per-user install without elevation skips it silently and Windows asks the user
; the first time OmniDesk listens instead.

!macro NSIS_HOOK_POSTINSTALL
  nsExec::Exec 'netsh advfirewall firewall delete rule name="OmniDesk LAN"'
  nsExec::Exec 'netsh advfirewall firewall add rule name="OmniDesk LAN" dir=in action=allow protocol=UDP remoteip=localsubnet profile=any program="$INSTDIR\omnidesk-desktop.exe" enable=yes'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::Exec 'netsh advfirewall firewall delete rule name="OmniDesk LAN"'
!macroend
