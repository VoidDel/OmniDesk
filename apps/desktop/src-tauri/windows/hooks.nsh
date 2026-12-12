; Windows Firewall rule for OmniDesk LAN discovery and LAN-direct connections (UDP 36587/36588
; plus per-session ports), limited to the local subnet. Adding a rule needs an elevated
; installer; a per-user install without elevation skips it silently and Windows asks the user
; the first time OmniDesk listens instead.

!macro NSIS_HOOK_POSTINSTALL
  nsExec::Exec 'netsh advfirewall firewall delete rule name="OmniDesk LAN"'
  nsExec::Exec 'netsh advfirewall firewall add rule name="OmniDesk LAN" dir=in action=allow protocol=UDP remoteip=localsubnet profile=any program="$INSTDIR\omnidesk-desktop.exe" enable=yes'
  ; The system service runs its own copy of the app in Program Files, so an update did not reach
  ; it: the remote-control host kept running the old version until the service was installed
  ; again by hand. Installing it again copies the new program over and restarts it, keeping its
  ; settings; that needs administrator rights, so Windows asks for them.
  nsExec::Exec 'sc.exe query OmniDeskService'
  Pop $0
  ${If} $0 == 0
    ExecShellWait "runas" "$INSTDIR\omnidesk-desktop.exe" "--install-service" SW_HIDE
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; The system service is a copy of the app in Program Files. It stays during an update (the
  ; post-install hook then refreshes it) and is removed together with the app; that needs
  ; administrator rights, so Windows asks for them.
  ${If} $UpdateMode <> 1
    nsExec::Exec 'sc.exe query OmniDeskService'
    Pop $0
    ${If} $0 == 0
      ExecShellWait "runas" "$INSTDIR\omnidesk-desktop.exe" "--uninstall-service" SW_HIDE
    ${EndIf}
  ${EndIf}
  nsExec::Exec 'netsh advfirewall firewall delete rule name="OmniDesk LAN"'
!macroend
