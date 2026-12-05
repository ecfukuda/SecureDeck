; Passos extras do instalador do SecureDeck (o instalador roda como administrador).
; O serviço de proteção é registrado como tarefa do Windows (conta SYSTEM, ao iniciar o PC).

; Fecha o SecureDeck (inclusive o que fica escondido na bandeja) antes de instalar/desinstalar,
; em vez de pedir para o usuário fechar e clicar em "Repetir".
!macro customCheckAppRunning
  nsExec::Exec 'taskkill.exe /F /T /IM SecureDeck.exe'
  Pop $0
  Sleep 1500
!macroend

; O instalador é 32 bits: "powershell.exe" seria o de 32 bits (SysWOW64), que enxerga outra pasta
; System32. Usa o PowerShell de 64 bits pelo Sysnative quando existir.
!macro SecureDeckService ACTION
  StrCpy $R9 "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
  IfFileExists $R9 +2
    StrCpy $R9 "powershell.exe"
  nsExec::ExecToLog '"$R9" -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\resources\scripts\servico.ps1" -Action ${ACTION}'
!macroend

!macro customInstall
  DetailPrint "Registrando o SecureDeck Service..."
  !insertmacro SecureDeckService install
  Pop $0
  IntCmp $0 0 +2
    MessageBox MB_OK|MB_ICONEXCLAMATION "O SecureDeck foi instalado, mas o servico de protecao nao pode ser registrado.$\r$\nDetalhes em C:\ProgramData\SecureDeck\logs\servico-install.log" /SD IDOK

  ; Atalhos com o ícone num arquivo próprio: o Windows guarda em cache o ícone de cada caminho, e o
  ; SecureDeck.exe de versões antigas tinha o ícone do Electron. Um caminho novo não tem cache velho.
  ; O AUMI (mesmo appId do app) faz a barra de tarefas usar este atalho e este ícone.
  CreateShortCut "$SMPROGRAMS\SecureDeck.lnk" "$INSTDIR\SecureDeck.exe" "" "$INSTDIR\resources\SecureDeck.ico" 0
  WinShell::SetLnkAUMI "$SMPROGRAMS\SecureDeck.lnk" "br.unip.securedeck"
  IfFileExists "$DESKTOP\SecureDeck.lnk" 0 +3
    CreateShortCut "$DESKTOP\SecureDeck.lnk" "$INSTDIR\SecureDeck.exe" "" "$INSTDIR\resources\SecureDeck.ico" 0
    WinShell::SetLnkAUMI "$DESKTOP\SecureDeck.lnk" "br.unip.securedeck"
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, p 0, p 0)'
!macroend

!macro customUnInstall
  ; Em atualizações o desinstalador antigo roda antes do novo instalador; o install seguinte
  ; reconfigura tudo. Em ambos os casos a rede volta ao normal antes de remover os arquivos.
  DetailPrint "Removendo o SecureDeck Service e restaurando a rede..."
  !insertmacro SecureDeckService uninstall
  Pop $0
!macroend
