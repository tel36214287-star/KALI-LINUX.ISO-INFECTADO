# KALI-LINUX.ISO-INFECTADO

Remoção e Análise Pós‑Download — Kali Linux (Guia Técnico para Estudantes de TI)

> Documento técnico que consolida todas as ações realizadas: detecção, análise, quarentena, remoção e verificação final. Projetado para estudantes de TI que querem entender o fluxo de resposta a incidente em um host Windows após o download/execução não controlada de um ISO do Kali com binários potencialmente maliciosos (por exemplo xmrig, mimikatz, masky, etc.).
Formato: resumo executivo → inventário de artefatos → comandos e scripts executados → coleta de evidência automatizada → recomendações operacionais e forenses.




---

1. Resumo executivo (objetivo técnico)

Foi detectado conteúdo de um ISO de Kali Linux no host (download: kali-linux-2025.3-installer-amd64.iso) e um minerador (xmrig-5.6.0.exe) em Windows.old\Users\User\AppData\Roaming. O alvo deste procedimento foi:

1. Isolar e preservar evidência (compactar antes de remover).


2. Remover a distro WSL associada (kali-linux) e os VHDX da máquina.


3. Remover atalhos/pacotes/entradas residuais no perfil do usuário e Windows.old.


4. Procurar e neutralizar persistência (Run keys, Tasks, Services).


5. Agendar remoções/movimentos que não pudessem ocorrer por arquivos bloqueados (MoveFileEx / remoção no reboot).


6. Gerar relatórios e logs para auditoria.




---

2. Ambiente & contexto técnico

SO: Windows 10 (Build 19045.x)

Ferramentas utilizadas: PowerShell (Admin), Windows Defender (Get‑MpComputerStatus, Start‑MpScan), AdwCleaner, utilitários nativos (wsl, schtasks, chkdsk, sc.exe), chamadas P/Invoke para MoveFileEx quando necessário.

Diretórios relevantes:

C:\Windows.old\Users\User\AppData\Roaming\ (artefatos antigos/restos)

C:\ProgramData\Microsoft\Windows\Virtual Hard Disks\ (VHDX do WSL)

C:\Quarantine\ (zona de quarentena local criada)


Observação: ferramentas de pentest encontradas dentro do ISO são dupla‑uso — no host Windows, fora de VM, eles são tratados como malicioso.



---

3. Artefatos encontrados (inventário principal)

C:\Windows.old\Users\User\AppData\Roaming\xmrig-5.6.0.exe — minerador (alto risco)

VHDX/AVHDX WSL: KaliLinux.vhdx, KaliLinux3.vhdx, KaliLinuxNovo.vhdx — discos WSL removidos.

Entradas WindowsApps / Appx / Packages: KaliLinux.* (stubs/links na pasta WindowsApps e Packages).

Atalhos e entradas Recent / Start Menu relacionados (kali-linux.lnk, Kali Linux.lnk).

Pacotes e binários listados no ISO: mimikatz, pypykatz, responder, masky, powersploit, masscan, aircrack-ng, patator, weevely — detectados como sinais de risco quando presentes no host.



---

4. Linha do tempo condensada das ações (comandos e resultados)

1. Reconhecimento Defender e estado

Get-MpComputerStatus
Set-MpPreference -DisableRealtimeMonitoring $false   # reativado

Resultado: Defender ativo, definições atualizadas.


2. Busca inicial e identificação (Roaming / Windows.old)

Geração de listagens com dir / Get-ChildItem e exportação para arquivos na Área de Trabalho (roaming_list.txt, windowsold_summary.csv, etc.).



3. Buscas por minerador e artefatos

Get-ChildItem -Path C:\ -Filter "xmrig*" -Recurse -Force

Resultado: xmrig-5.6.0.exe identificado em Windows.old.


4. Isolamento do ISO

Move-Item -Path "C:\Users\User\Downloads\kali-linux-2025.3-installer-amd64.iso" -Destination "C:\Quarantine\" -Force
Get-FileHash "C:\Quarantine\kali-linux-2025.3-installer-amd64.iso" -Algorithm SHA256


5. Desregistrar WSL e remover VHDX

wsl --unregister kali-linux
Remove-Item "C:\ProgramData\Microsoft\Windows\Virtual Hard Disks\KaliLinux*" -Force


6. Quarentenar/compactar artefatos detectados

Sempre compactar (Compress-Archive) antes de excluir; logs gravados em C:\Quarantine e na Área de Trabalho (quarentena_log.txt).



7. Remoção de arquivos e entradas residuais

Remove-Item "$env:USERPROFILE\AppData\Local\Packages\KaliLinux*" -Recurse -Force
Remove-Item "$env:USERPROFILE\AppData\Roaming\Microsoft\Windows\Recent\kali*" -Force
Remove-Item "$env:USERPROFILE\Desktop\Kali Linux.lnk" -Force


8. Procurar e neutralizar persistência

Run keys:

Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run
Remove-ItemProperty -Path <...> -Name "<ValueName>"

Scheduled Tasks:

schtasks /query /fo LIST /v | findstr /i "Windows.old xmrig"
schtasks /Delete /TN "<TaskName>" /F

Serviços:

Get-WmiObject -Class Win32_Service | Where-Object { $_.PathName -match 'Windows.old|xmrig' }
sc.exe delete "<ServiceName>"



9. Ações com arquivos bloqueados

Implementado P/Invoke MoveFileEx com flag MOVEFILE_DELAY_UNTIL_REBOOT para agendar movimentos/exclusões no reboot quando necessário.



10. Verificação final

Update-MpSignature
Start-MpScan -ScanType FullScan
chkdsk C: /F /R /X      # agendado para reboot conforme requerido




---

5. Logs e artefatos gerados (onde estão)

Todos os relatórios foram gravados na Área de Trabalho do usuário e em C:\Quarantine:

roaming_list.txt, roaming_executaveis.txt

found_windows_folders.csv, windowsold_summary.csv, windowsold_detalhado.csv

xmrig_found.txt, artefatos_encontrados.txt

kali_found_items.txt, kali_quarantine_log.txt

final_sweep_move_log.txt, final_sweep_errors.txt

Zips de quarentena: C:\Quarantine\KaliCleanup\*.zip, C:\Quarantine\FinalSweep\*.zip


Preserve estes arquivos — são evidência para auditoria/forense.


---

6. Script de coleta de evidência (exemplo técnico)

Abaixo segue um script collect-evidence.ps1 que cria um pacote com logs, lista de artefatos, e zips de quarentena. Rode como Administrador.

> Uso: salvar como collect-evidence.ps1 → executar powershell -ExecutionPolicy Bypass -File .\collect-evidence.ps1
O script não altera nem remove arquivos — apenas agrega e gera um ZIP final para entrega forense.



# collect-evidence.ps1
# Gera um pacote com logs e zips de quarentena para evidência
$desktop = [Environment]::GetFolderPath("Desktop")
$evidenceDir = Join-Path $desktop "evidence_package"
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$finalZip = Join-Path $desktop ("evidence_package_$timestamp.zip")

# Lista de arquivos/dirs relevantes (ajuste conforme local)
$items = @(
  "$desktop\roaming_list.txt",
  "$desktop\roaming_executaveis.txt",
  "$desktop\found_windows_folders.csv",
  "$desktop\windowsold_summary.csv",
  "$desktop\windowsold_detalhado.csv",
  "$desktop\xmrig_found.txt",
  "$desktop\artefatos_encontrados.txt",
  "$desktop\kali_found_items.txt",
  "$desktop\kali_quarantine_log.txt",
  "$desktop\final_sweep_move_log.txt",
  "$desktop\final_sweep_errors.txt",
  "C:\Quarantine"
)

# Cria pasta temporária
if (Test-Path $evidenceDir) { Remove-Item -Path $evidenceDir -Recurse -Force -ErrorAction SilentlyContinue }
New-Item -Path $evidenceDir -ItemType Directory -Force | Out-Null

# Copia itens existentes
foreach ($it in $items) {
  if (Test-Path $it) {
    try {
      $dest = Join-Path $evidenceDir (Split-Path $it -Leaf)
      Copy-Item -Path $it -Destination $dest -Recurse -Force -ErrorAction Stop
    } catch {
      "$it -> falha ao copiar: $_" | Out-File -FilePath (Join-Path $evidenceDir "copy_errors.txt") -Append
    }
  }
}

# Incluir output do Get-MpComputerStatus
Get-MpComputerStatus | Out-File -FilePath (Join-Path $evidenceDir "defender_status.txt") -Encoding UTF8

# Compacta em ZIP final
Compress-Archive -Path $evidenceDir\* -DestinationPath $finalZip -Force
Write-Host "Evidência empacotada em: $finalZip"


---

7. Notas forenses e técnicas (boas práticas para estudantes)

Preserve integridade: sempre compactar e arquivar antes de remover; mantenha cópia de leitura‑apenas se possível.

Hashes: calcule SHA256 de binários suspeitos antes de alterar (Get‑FileHash). Guarde esses hashes no relatório.

Estratégia de resposta: isolar → preservar → analisar → remover (só remover após preservação).

Ambiente de análise: faça análise dinâmica somente em ambientes isolados (VM com rede controlada).

Persistência: verifique Run keys, Scheduled Tasks, serviços, tarefas Tiempo real e drivers.

Logs de sistema: colete Event Logs úteis (Security, System, Application) para investigar execução de binários/elevação.

Reinstalação limpa: se houver evidência de compromissos profundos (backdoors, credenciais exfiltradas), preferir imagem do disco e reinstalação.



---

8. Comandos úteis de referência (resumo rápido)

# Defender status & scan
Get-MpComputerStatus
Update-MpSignature
Start-MpScan -ScanType FullScan

# WSL cleanup
wsl --list --verbose
wsl --unregister kali-linux

# VHDX removal
Remove-Item "C:\ProgramData\Microsoft\Windows\Virtual Hard Disks\KaliLinux*" -Force

# Buscar arquivos
Get-ChildItem -Path C:\ -Filter "xmrig*" -Recurse -Force
Get-ChildItem -Path $env:APPDATA -Include *.exe,*.lnk,*.ps1 -Recurse -Force

# Compactar para quarentena
Compress-Archive -Path "<caminho>" -DestinationPath "C:\Quarantine\name.zip" -Force

# Agendar CHKDSK no reboot
chkdsk C: /F /R /X


---

9. Recomendações finais (checklist operacional)

[ ] Reiniciar o sistema para aplicar ações agendadas (MoveFileEx) e executar CHKDSK.

[ ] Verificar C:\Quarantine\ e validar zips gerados; manter em armazenamento seguro.

[ ] Executar Microsoft Defender Offline + Malwarebytes Full Scan.

[ ] Trocar credenciais sensíveis (contas administrativas, senhas de e‑mail/serviços) se houve evidência de exposição.

[ ] Gerar pacote de evidência (collect-evidence.ps1) e entregá‑lo ao time de segurança/IR ou professor para análise.

[ ] Se ambiente for crítico ou com dúvidas forenses, considerar imagem de disco e análise em laboratório forense.



---

10. Recursos e leituras recomendadas (para estudantes)

Documentação Microsoft Defender / Windows Security (para cmdlets Get‑Mp*).

WSL documentation (unregistering distros, handling VHDX).

Publicações sobre ferramentas de pentest (mimikatz, responder, xmrig) — entender finalidade e sinais de uso malicioso.

Práticas de resposta a incidente (SANS, NIST SP 800‑61).



---

Apêndice: Observações importantes sobre terminologia

Neste documento chamamos xmrig e execução de minerador por seu nome técnico e tratamos as ferramentas de pentest encontradas no host como malicious/out of scope para o host — em um laboratório isolado são legítimas, mas em um host de usuário representam risco e são tratadas como comprometimento.


Fim.
