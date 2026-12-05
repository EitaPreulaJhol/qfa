# QEMU for Agents (qfa): plano do MVP

> Foco: pesquisa e desenvolvimento de **drivers e kernel** (Windows e Linux).
> Deploy: **self-hosted**, a aplicação inteira sobe via `docker compose`.
> Linguagem: **Go**.

---

## 1. O loop que o produto precisa tornar rápido

Todo o design gira em torno deste ciclo, executado por um agente:

```
editar código ──► build ──► deploy na VM ──► carregar driver/kernel ──► exercitar
     ▲                                                                     │
     │                                                                     ▼
 hipótese ◄── análise (dump, backtrace, logs) ◄── crash / comportamento observado
     │
     └──► restore do snapshot "pré-carga" (segundos, não minutos)
```

Métricas de sucesso do MVP:
- **Restore após crash < 5 s**: snapshot interno com RAM, sem reboot.
- **Do crash ao texto útil para o agente < 30 s**: bugcheck ou oops detectado, backtrace simbolizado e tudo resumido em JSON.
- **Zero cliques humanos** do `vm.create` ao primeiro breakpoint atingido.

---

## 2. Arquitetura

```
                    Agente (Claude Code, etc.)
                          │  MCP (streamable HTTP)  /  REST
┌─────────────────────────▼──────────────────────────────────────┐
│ qfa-server  (container, docker compose)                         │
│  • MCP server + REST      • Session/VM manager                  │
│  • Snapshot graph         • Event bus (crash, bp, serial)       │
│  • Audit log (SQLite)     • Symbol cache (MS symsrv/debuginfod) │
│  • Build runners (containers efêmeros p/ kernel Linux)          │
└───────┬─────────────────────────────────────────────────────────┘
        │ Docker API (via docker-socket-proxy)     │ gRPC
        ▼                                          ▼
┌─ por VM (criados dinamicamente) ──────────────────────────────┐
│  container "vm"   : qemux/qemu  ou  dockurr/windows           │
│     QEMU com ARGUMENTS extras:                                │
│       -qmp unix:/run/qfa/qmp.sock,server=on,wait=off          │
│       -gdb unix:/run/qfa/gdb.sock,server=on,wait=off          │
│       -chardev socket,path=/run/qfa/qga.sock,... (guest agent)│
│       -serial unix:/run/qfa/serial.sock,server=on,wait=off    │
│       -device pvpanic                                         │
│  container "probe": qfa-probe (sidecar, mesmo netns)          │
│     fala QMP, GDB (via gdb --interpreter=mi), QGA e serial;   │
│     normaliza tudo em eventos e ferramentas                   │
│  volume compartilhado: /run/qfa (sockets), /storage (discos)  │
└───────────────────────────────────────────────────────────────┘

┌─ Windows "toolbox VM" (uma por sessão Windows, opcional no MVP) ┐
│  Windows Server Core + EWDK + cdb/kd + qfa-winhelper.exe        │
│  • compila drivers (msbuild via EWDK)                           │
│  • atua como debugger KDNET da VM alvo (rede isolada da sessão) │
│  • qfa-winhelper expõe cdb stdin/stdout via gRPC para o probe   │
└─────────────────────────────────────────────────────────────────┘
```

### Por que um sidecar
O container do qemus fica **intocado**: só passamos `ARGUMENTS` e montamos volumes. Assim acompanhamos o upstream sem fork, e toda a inteligência fica em Go no `qfa-probe`.

### Por que uma "toolbox VM" para Windows
O WinDbg, o cdb, o kd e o WDK só rodam em Windows. Rodá-los sob Wine não é confiável. A saída clássica de dupla de VMs (debugger + alvo) resolve o debug de kernel e o build de drivers ao mesmo tempo. O `qfa-winhelper.exe` é cross-compilado em Go (`GOOS=windows`).

O gdbstub do QEMU **também** funciona com Windows, sem símbolos ricos. Ele fica disponível como caminho de baixo nível: registradores, memória física e breakpoints de hardware.

---

## 3. Fluxos específicos de kernel/driver

### Linux
| Necessidade | Solução |
|---|---|
| Iterar no kernel sem reinstalar | **Boot direto**: `-kernel bzImage -initrd ... -append "console=ttyS0 nokaslr"` via ARGUMENTS, com o bzImage num volume |
| Build | Container efêmero `qfa-build-linux` (gcc/clang, `make -j`), com cache de ccache em volume |
| Debug | gdbstub + `vmlinux` com debuginfo + `scripts/gdb` (`lx-dmesg`, `lx-lsmod`, `lx-symbols`) via gdb/MI |
| Módulos out-of-tree | Build contra os headers do kernel da imagem, push via guest agent, `insmod`/`rmmod` |
| Crash | Detecção por serial (`Oops`, `BUG:`, `Kernel panic`) + evento QMP `GUEST_PANICKED` (pvpanic) |
| Post-mortem | `dump-guest-memory` (formato kdump) → `crash` rodando no probe |
| Kernel de teste | Preset de config "debug": KASAN, lockdep, KCOV, `CONFIG_GDB_SCRIPTS`, `DEBUG_INFO_DWARF5` |

### Windows
| Necessidade | Solução |
|---|---|
| Carregar drivers não assinados | Imagem dourada com `bcdedit /set testsigning on` e certificado de teste já instalado |
| Kernel debug | KDNET (NIC e1000e na rede isolada da sessão) com o cdb na toolbox VM. Fallback: kdcom via serial |
| Build | EWDK na toolbox VM: `msbuild` disparado pelo winhelper, com o `.sys` copiado para o alvo via guest agent |
| Deploy/load | `sc create` / `sc start`, ou `pnputil` para drivers PnP, via `guest.exec` |
| Crash | Bugcheck capturado pelo KD (`!analyze -v` automático) + `GUEST_PANICKED` via pvpanic (driver do virtio-win) |
| Post-mortem | `MEMORY.DMP` analisado na toolbox; dump físico via QMP como alternativa |
| Símbolos | Cache local do `msdl.microsoft.com` servido pelo qfa-server (`_NT_SYMBOL_PATH` aponta para ele) |
| Driver Verifier | Ferramenta dedicada `win.verifier(driver, flags)`, essencial para pesquisa |

---

## 4. Snapshots

**MVP: snapshots internos** (`snapshot-save` / `snapshot-load` via QMP jobs, qcow2):
- Restore **in-place, sem reiniciar o QEMU**, que é o que torna o loop "crash → restore" rápido.
- Snapshot nomeado automático: `pre-load` antes de cada `driver.load` ou `module.load`.

**v1: forks (snapshots externos):**
- `migrate` para arquivo + overlay qcow2 com backing file. Uma nova VM sobe com `-incoming`.
- Permite testar N hipóteses em paralelo a partir do mesmo estado.

Restrição: todos os discos precisam ser qcow2 e não pode haver passthrough de dispositivo (vfio). Para este caso de uso, ok.

---

## 5. Superfície MCP (MVP)

Princípio: **toda saída tem limite de tokens** (`max_bytes`, paginação com `cursor`) e vem estruturada em JSON. Texto livre só onde ele é o próprio dado, como um log.

### Sessão e VM
| Tool | Parâmetros principais | Notas |
|---|---|---|
| `vm_create` | `image`, `profile` (cpu/ram), `kernel?` (Linux boot direto), `network` (`none`\|`session`) | Retorna `vm_id` e os endpoints |
| `vm_destroy` | `vm_id` | |
| `vm_start` | `vm_id`, `wait_for_serial?`, `wait_for_agent?` | Boot a frio de uma VM parada, a partir do disco |
| `vm_stop` | `vm_id`, `force?` | Desliga (ACPI, kill após 30 s; `force` mata na hora) e mantém o disco |
| `vm_reset` | `vm_id`, `wait_for_serial?`, `wait_for_agent?` | Botão de reset (QMP `system_reset`); retoma uma VM pausada |
| `vm_reboot` | `vm_id`, `timeout_s?`, `wait_for_serial?`, `wait_for_agent?` | Reboot ordenado via guest agent; espera o reset no QEMU |
| `vm_status` | `vm_id` | Estado do QEMU, uptime, último evento |
| `device_add` / `device_del` / `device_list` | `vm_id`, `driver`, `props?`, `disk_mib?` | Hot-plug PCIe nas root ports de reserva; `device_del` espera o guest liberar |
| `session_timeline` | `vm_id`, `format?` | Chamadas e eventos da VM em ordem (Markdown, HTML, JSON) |
| `vm_list_images` | — | Catálogo de imagens douradas |

### Estado
| Tool | Parâmetros | Notas |
|---|---|---|
| `snapshot_create` | `vm_id`, `name` | Interno, com RAM |
| `snapshot_restore` | `vm_id`, `name` | In-place |
| `snapshot_list` | `vm_id` | |

### Guest
| Tool | Parâmetros | Notas |
|---|---|---|
| `guest_exec` | `vm_id`, `cmd`, `args[]`, `timeout_s`, `max_bytes` | Via qemu-guest-agent, funciona sem rede |
| `guest_file_write` / `guest_file_read` | `vm_id`, `path`, conteúdo ou `host_path` | |
| `serial_read` | `vm_id`, `since_cursor`, `grep?`, `max_bytes` | |
| `screen_capture` | `vm_id`, `ocr: bool` | Último recurso (BSOD, UI) |

### Build e deploy
| Tool | Parâmetros | Notas |
|---|---|---|
| `build_linux_kernel` | `src_path`, `config_preset`, `make_target` | Retorna os caminhos de bzImage, vmlinux e headers |
| `build_linux_module` | `src_path`, `kernel_ref` | |
| `build_windows_driver` | `src_path`, `sln/vcxproj`, `config` | Roda na toolbox VM |
| `driver_load` / `driver_unload` | `vm_id`, `artifact`, `kind` (`kmod`\|`sys`\|`inf`) | Cria o snapshot `pre-load` automaticamente |

### Debug
| Tool | Parâmetros | Notas |
|---|---|---|
| `dbg_attach` | `vm_id`, `backend` (`gdbstub`\|`kd`), `symbols?` | |
| `dbg_command` | `vm_id`, `command`, `max_bytes` | Escape hatch: comando gdb ou cdb cru |
| `dbg_break` | `vm_id`, `location` (símbolo/endereço), `hw: bool`, `condition?` | |
| `dbg_continue` / `dbg_step` | `vm_id`, `count?` | `continue` bloqueia até evento ou `timeout_s` |
| `dbg_regs` | `vm_id`, `cpu?` | JSON |
| `dbg_read_mem` | `vm_id`, `addr`, `len`, `phys: bool`, `format` (`hex`\|`u64[]`\|`string`) | |
| `dbg_backtrace` | `vm_id`, `cpu?` | Frames simbolizados em JSON |
| `crash_analyze` | `vm_id` | Linux: `crash` (bt, log, ps). Windows: `!analyze -v`. Saída resumida e estruturada |

### Eventos
| Tool | Parâmetros | Notas |
|---|---|---|
| `events_wait` | `vm_id`, `types[]` (`panic`, `breakpoint`, `serial_match`, `exec_done`), `timeout_s` | Long-poll. Agentes lidam melhor com isso do que com stream |

Exemplo de schema (`dbg_read_mem`):
```json
{
  "name": "dbg_read_mem",
  "description": "Lê memória do guest (virtual no contexto da CPU atual, ou física). VM precisa estar parada.",
  "inputSchema": {
    "type": "object",
    "properties": {
      "vm_id":  { "type": "string" },
      "addr":   { "type": "string", "description": "Hex (0xffff...) ou símbolo (nt!KiSystemCall64)" },
      "len":    { "type": "integer", "maximum": 65536 },
      "phys":   { "type": "boolean", "default": false },
      "format": { "type": "string", "enum": ["hex", "u64[]", "string"], "default": "hex" }
    },
    "required": ["vm_id", "addr", "len"]
  }
}
```

---

## 6. Estrutura do repositório

```
qemu-fa/
├── cmd/
│   ├── qfa-server/        # control plane + MCP + REST
│   ├── qfa-probe/         # sidecar por VM
│   ├── qfa-winhelper/     # exe Windows (toolbox VM): wrapper cdb + msbuild
│   └── qfa/               # CLI para humanos (debug/inspeção)
├── internal/
│   ├── mcp/               # registro das tools (modelcontextprotocol/go-sdk)
│   ├── vmm/               # ciclo de vida das VMs (Docker API)
│   ├── runtime/           # interface Runtime (Docker hoje; libvirt/outros depois)
│   ├── qmp/               # cliente QMP (base: digitalocean/go-qemu/qmp)
│   ├── qga/               # cliente qemu-guest-agent
│   ├── gdbmi/             # driver de gdb --interpreter=mi
│   ├── kd/                # cliente gRPC do winhelper (cdb)
│   ├── serial/            # ring buffer + matchers de crash
│   ├── snapshot/          # grafo de snapshots
│   ├── events/            # bus interno
│   ├── build/             # runners de build (Linux containers, Windows toolbox)
│   ├── symbols/           # proxy/cache MS symsrv + debuginfod
│   ├── audit/             # log imutável (SQLite, modernc.org/sqlite)
│   └── policy/            # cotas, timeouts, rede
├── proto/                 # gRPC server<->probe, probe<->winhelper
├── images/
│   ├── linux-debian-dbg/  # receita da imagem dourada Linux
│   ├── windows-11-dbg/    # receita dockur + scripts (testsigning, KDNET, qga, pvpanic)
│   ├── windows-toolbox/   # Server Core + EWDK + Debugging Tools
│   └── build-linux/       # Dockerfile do container de build de kernel
├── deploy/
│   ├── docker-compose.yml
│   └── vm-template.yml    # referência do par vm+probe que o server cria
└── docs/
```

Dependências Go principais:
- `github.com/modelcontextprotocol/go-sdk`: servidor MCP
- `github.com/docker/docker/client`: Docker API
- `github.com/digitalocean/go-qemu/qmp`: QMP
- `modernc.org/sqlite`: SQLite sem cgo
- `google.golang.org/grpc`

---

## 7. docker-compose inicial

```yaml
# deploy/docker-compose.yml
services:
  qfa-server:
    image: qfa/server:dev
    build: { context: .., dockerfile: cmd/qfa-server/Dockerfile }
    ports:
      - "127.0.0.1:7700:7700"   # MCP (streamable HTTP) + REST
      - "127.0.0.1:7701:7701"   # dashboard / noVNC proxy
    environment:
      QFA_DOCKER_HOST: tcp://docker-proxy:2375
      QFA_DATA_DIR: /data
      QFA_VM_NETWORK_PREFIX: qfa-sess-
    volumes:
      - qfa-data:/data           # SQLite, audit, metadados
      - qfa-storage:/storage     # imagens base, overlays, snapshots, dumps
      - qfa-symbols:/symbols     # cache de símbolos
    depends_on: [docker-proxy]

  # Limita o que o server pode fazer com o Docker (o socket cru equivale a root no host)
  docker-proxy:
    image: tecnativa/docker-socket-proxy
    environment:
      CONTAINERS: 1
      NETWORKS: 1
      VOLUMES: 1
      IMAGES: 1
      POST: 1
      EXEC: 0
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro

volumes:
  qfa-data:
  qfa-storage:
  qfa-symbols:
```

Par que o server cria por VM (referência):

```yaml
# deploy/vm-template.yml (não é subido diretamente; documenta o que vmm cria)
services:
  vm:
    image: qemux/qemu            # ou dockurr/windows
    devices: [/dev/kvm, /dev/net/tun]
    cap_add: [NET_ADMIN]
    environment:
      BOOT: "none"               # disco já provisionado pela imagem dourada
      RAM_SIZE: "8G"
      CPU_CORES: "4"
      DISK_FMT: "qcow2"
      ARGUMENTS: >-
        -qmp unix:/run/qfa/qmp.sock,server=on,wait=off
        -gdb unix:/run/qfa/gdb.sock,server=on,wait=off
        -chardev socket,id=qga0,path=/run/qfa/qga.sock,server=on,wait=off
        -device virtio-serial -device virtserialport,chardev=qga0,name=org.qemu.guest_agent.0
        -serial unix:/run/qfa/serial.sock,server=on,wait=off
        -device pvpanic
    volumes:
      - run-qfa:/run/qfa
      - overlay:/storage         # overlay qcow2 da VM (backing = imagem dourada RO)
    networks: [session]          # rede isolada da sessão, sem egress
  probe:
    image: qfa/probe:dev
    network_mode: "service:vm"
    volumes:
      - run-qfa:/run/qfa
      - /symbols:/symbols:ro
```

---

## 8. Cronograma do MVP (~8 semanas)

| Semana | Entrega |
|---|---|
| 0–1 | **Spikes de validação** (ver §9). Sem eles, nada do resto está garantido |
| 1–2 | `qfa-probe` com QMP + QGA + serial; `qfa-server` com `vm_create/destroy/status` e Docker via proxy; audit log |
| 3 | MCP server com tools de VM, guest e snapshot; restore in-place medido (< 5 s) |
| 4 | **Linux completo**: build container, boot direto, gdb/MI com `lx-*`, detecção de oops/panic, `crash_analyze` |
| 5–6 | **Windows**: imagem dourada (testsigning, qga, pvpanic), toolbox VM, winhelper (cdb via gRPC), KDNET, `!analyze -v` |
| 7 | Build de drivers Windows via EWDK; `driver_load` com snapshot automático; Driver Verifier |
| 8 | Hardening (cotas, timeouts, rede `none` por padrão), CLI `qfa`, docs; demo ponta a ponta com o Claude Code |

---

## 9. Riscos e spikes (semana 0–1)

1. **ARGUMENTS do qemus**: confirmar que os args extras são anexados sem conflito com os que a imagem já gera (rede, serial, monitor). Ver se é preciso desligar algo dela (ex.: o serial/monitor padrão) via env.
2. **Disco com backing file**: confirmar que o qemus aceita um `data.qcow2` em `/storage` que seja overlay com backing file em outro volume montado RO.
3. **`snapshot-load` in-place** com a topologia de devices do qemus (virtio-net, tun): medir o tempo e checar se a rede volta depois.
4. **KDNET em QEMU**: validar o NIC e1000e (82574L, `8086:10D3`) na versão do Windows alvo. Checklist:
   - **NIC dedicada ao debug**: um segundo `-device e1000e` na rede isolada da sessão, junto com a toolbox VM. A NIC de uso normal continua virtio-net.
   - Rodar `kdnet.exe` no guest para confirmar o suporte, depois `kdnet.exe <ip-toolbox> 50000` para gerar a chave.
   - Conferir `bcdedit /dbgsettings`: o `busparams` precisa apontar para o b.d.f da NIC de debug, não para a virtio.
   - **Secure Boot desligado** (OVMF sem secboot). Com Secure Boot ligado, o `bcdedit /debug on` é ignorado.
   - Testar com VBS/HVCI desligados primeiro.
   - Firewall da toolbox liberando UDP 50000.
   - É normal o e1000e sumir do Gerenciador de Dispositivos (vira "Microsoft Kernel Debug Network Adapter").

   Fallback: **kdcom via serial**, ligando o `-serial` do alvo (socket server) ao COM da toolbox VM (socket client) por um socket compartilhado. É lento em leituras grandes de memória, mas sempre funciona. Último recurso: o gdbstub cru.
5. **Licenciamento**: as ISOs do Windows e do EWDK são baixadas pelo usuário (o dockur já baixa ISOs de avaliação). O qfa não redistribui nada.
6. **Socket do Docker**: mesmo com o proxy, o server cria containers com `/dev/kvm` e `NET_ADMIN`. Documentar que o host é dedicado ao qfa.

### Resultados dos testes de validação (2026-12-02, qemus v7.50 / QEMU 11.1.0, host KVM)

| # | Resultado | Detalhes |
|---|---|---|
| 1 | ✅ | O qemus já tem `QMP`, `QGA` e `SERIAL` como env vars. Só `-gdb`, `-device pvpanic` e `-action panic=pause` vão em `ARGUMENTS`. `-cpu` em `ARGUMENTS` é ignorado: use `CPU_MODEL`/`CPU_FLAGS` |
| 2 | ✅ | Overlay qcow2 em `/storage/data.qcow2`, com backing `/base/<img>.qcow2` (RO), funciona. Criar com `qemu-img create -u`. O qemus redimensiona para `DISK_SIZE`, e o backing é preservado |
| 3 | ✅ | `snapshot-save` em 4,0 s e `snapshot-load` em 2,0 s (2 GB de RAM). Rede e disco ok depois do restore, inclusive a partir do estado `guest-panicked`. **Exige** `CPU_MODEL=host` + `CPU_FLAGS=-invtsc` (o padrão do qemus, `migratable=no,+invtsc`, bloqueia o savevm) e passar `devices` só com os qcow2 (o pflash das UEFI vars é raw e não aceita snapshot; ele fica fora do rollback) |
| 4 | ⏳ | KDNET: pendente, depende da imagem Windows |
| — | ✅ | pvpanic + `-action panic=pause`: o panic gera `GUEST_PANICKED`, e a VM fica pausada para inspeção em vez de desligar |
| — | ⚠️ | Paths de socket unix > 108 bytes falham (`EINVAL`). Resolvido em `internal/unixsock`, via `/proc/self/fd/<dirfd>/` |

### Desvios do plano no MVP
- **Sem sidecar por enquanto**: o `qfa-server` fala direto com os sockets das VMs (diretório compartilhado em `QFA_ROOT/vms/<id>/run`). O `qfa-probe` volta quando entrarem gdb/MI e KD, que precisam de processos por VM.
- **`QFA_ROOT` montado no mesmo caminho absoluto** dentro do server e do host, o que evita traduzir paths ao criar containers de VM.
- **Audit em JSONL** (`QFA_ROOT/audit.jsonl`) em vez de SQLite. O `modernc.org/sqlite` atual exige Go 1.26.

### Marco 2 (2026-12-02): imagem Linux de debug + boot direto + builds
Validado de ponta a ponta via MCP:
- **`debian12-dbg`** gerada pelo próprio qfa (VM com `nat` → `prepare.sh` → `image_create_from_vm`): 1m15s de apt + 5,5s para desligar e achatar o disco.
- **`build_linux_kernel`** (Linux 6.12, defconfig + kvm_guest + baseline de debug, 12 jobs): 290 s. É assíncrono (`build_status` com `wait_s`) e incremental por árvore.
- **Boot direto** do kernel customizado sobre o disco da imagem: 8 s até o shell com autologin. O `-append` vai via `-readconfig` (`[machine] kernel/append`), porque o qemus quebra `ARGUMENTS` nos espaços.
- **Ciclo de driver**: `build_linux_module` → `guest_file_push` → snapshot → `insmod` com NULL deref → eventos `oops` com `serial_cursor` → `serial_read` mostra o oops com `RIP: qfa_hello_init+0x2a` → `snapshot_restore` em 1,1 s → carga limpa.
- **Pegadinha:** o `qemu-guest-agent` do Debian é unit estática disparada pelo udev. Instalado depois do boot, só sobe no boot seguinte (ou com `systemctl start`).

### Marco 3 (2026-12-02): debug com gdb
- **Arquitetura:** o gdb (MI3) roda como processo filho do `qfa-server`, um por VM, em vez do sidecar `qfa-probe`. A conexão com o gdbstub é `target remote | qfa-server unixpipe <sock>`: o gdb 16 não aceita `unix::` e o subcomando trata paths longos. O sidecar só volta se houver necessidade de isolamento por VM.
- **Ferramentas:** `dbg_attach/detach/command/break/continue/interrupt/backtrace/registers/eval` e `mem_read` (QMP `memsave`/`pmemsave`, sem gdb, aceita `símbolo+offset` via System.map).
- **Pegadinha 1, `lx-symbols` (6.12):** só mapeia `.text/.data/.rodata/.bss/.text.hot/.text.unlikely`, então funções `__init` ficam em endereço errado. O `qfa_gdb.py` usa todas as seções de `mod->sect_attrs`.
- **Pegadinha 2, gdb + `.ko` (ET_REL):** com `.text` vazio, o gdb confunde seções de mesmo offset e põe variáveis no lugar errado (`boom` lia `0x90909090`). Solução: copiar o `.ko` com `objcopy --change-section-address` para os endereços reais e carregar com `add-symbol-file -o 0`. Reproduz com gdb puro, fora do qfa.
- **Pegadinha 3:** o gdb não desenrola através de `asm_exc_*` (sem CFI). O `dbg_backtrace` lê `regs->ip` nos handlers e acrescenta o frame "interrupted" (ex.: `qfa_hello_init+42 qfa_hello.c:15`).
- **Validado:** breakpoint pendente em `module_init` → hit no endereço `.init.text` certo; `next` linha a linha; `boom == 1`; `$lx_current().comm == "insmod"`; `oops_begin` capturado com o frame da falha; snapshot_restore desanexa o gdb automaticamente.
- **Limitação:** o servidor não monta os workspaces, então o gdb mostra arquivo:linha mas não o texto do fonte. O agente já tem o fonte localmente.

### Marco 4 (2026-12-02): Windows + kd via kdcom
- **Imagem `windows-11-dbg`:** `images/windows-11-dbg/build.sh` usa o `dockurr/windows` com `VERSION=11e` (Enterprise eval) e o `oem/install.bat`. O script instala virtio + QEMU-GA, as Debugging Tools (`winsdksetup /features OptionId.WindowsDesktopDebuggers`) e configura testsigning, `debugport:2`, dump de kernel sem AutoReboot e o Windows Update desligado. Instalação desatendida em ~17 min, incluindo o download; imagem de 13,5 GB.
- **Execução:** as VMs Windows rodam no mesmo `qemux/qemu` (`BOOT_MODE=windows`, disco scsi). O `hv_passthrough` automático bloqueia o savevm, então uso `HV=N` + uma lista explícita de enlightenments migráveis. Boot até o guest agent em ~40 s. Snapshot de 6 GB de RAM: ~27–68 s para salvar, 15–17 s para restaurar.
- **Topologia do kd:** o alvo tem COM2 → `kd.sock`; a VM debugger tem COM3 → `kdhost.sock`, porque o próprio kernel dela fica com o COM2. O qfa-server faz a ponte entre os dois sockets. O `kd.exe` roda sob o `qfa-winhelper.exe` (Go, embutido no servidor e enviado via QGA), que liga o stdin/stdout do kd a uma porta virtio-serial. Pipe sem ConPTY funcionou: o prompt `N: kd>` não fica preso em buffer.
- **Pegadinha 1, break-in:** com o alvo rodando, o kdcom só procura o byte `b`, e o `kd -b` manda pacotes de reset que ele ignora. O qfa injeta o `b` direto no link. Reenviar a cada 500 ms deixava `b`s no buffer do kdcom, e o alvo quebrava de novo logo após o `g`. Agora reenvio só enquanto o alvo não responde nada.
- **Pegadinha 2:** o `snapshot_restore` do alvo dessincroniza a sessão kdcom, então o qfa derruba o kd automaticamente no restore (create com kd anexado é ok).
- **Pegadinha 3:** um kd/winhelper que sobra de antes de um restart do servidor segura o COM3 e o `.exe`. O `kd_attach` mata os dois antes de enviar o helper.
- **Validado:** attach → `running`; `kd_break`; `bp nt!NtCreateUserProcess` disparou pelo `qemu-ga.exe`; `k`, `lm` e `!process` com símbolos do servidor MS. Bugcheck real via NotMyFault (`myfault.sys`, D1): evento `crash/bugcheck` com o código em <1 s. `!analyze -v` correto (`AV_myfault!nmf_fault_irql`).
- **Limite medido:** o link kdcom faz ~10 KB/s (115200 baud). O `!analyze -v` transfere ~9 MB e leva **~15 min mesmo com o cache de símbolos quente**. Breakpoints, stacks e comandos pontuais são instantâneos.
- **Próximos passos para a velocidade:** (a) KDNET (o teste de e1000e planejado); (b) análise post-mortem: `dump-guest-memory` no formato `win-dmp` pelo QMP, depois `kd -z` na VM debugger, sem passar pelo link serial; (c) cache de símbolos persistente fora da VM debugger descartável.
- **Ainda não feito:** build de driver próprio (EWDK ou mingw + osslsigncode com test-signing) e o teste do KDNET.

### Marco 5 (2026-12-02): KDNET com e1000e funcionando
- **Causa das falhas antigas:** com as enlightenments Hyper-V (hv-*), o Windows se vê dentro do Hyper-V e o KDNET usa o debugger sintético do hypervisor. O `kdnet.exe` lista `busparams=VM`. O QEMU só oferece esse canal via `hv-syndbg`, que não usamos. Mesmo com `busparams 0.6.0` fixado, a e1000e continuou com o driver normal (NetBIOS saindo dela, visto no sniffer) e o kd nunca conectou. **Sem hv-*, o KDNET assume a e1000e** (ela aparece com status Error no Windows, o comportamento esperado) e conecta na hora.
- **Topologia:** toda VM Windows tem uma `e1000e` em `-netdev stream` (socket unix `kdnet.sock`), com MAC derivado do id. O qfa-server faz a ponte entre os dois sockets. É um enlace L2 privado: a VM debugger usa 169.254.10.1/16 estático + regra de firewall UDP 50000; o alvo usa `dhcp no` e se autoconfigura com 169.254.x.x.
- **Break-in:** pela rede quem pede o break é o kd, via Ctrl+C. O `qfa-winhelper` cria um console oculto (`AllocConsole`) e transforma o byte 0x03 vindo do host em `GenerateConsoleCtrlEvent(CTRL_C_EVENT)`, ignorando o evento ele mesmo. Break em ~4 s.
- **Ferramentas:** `vm_create no_hyperv`, `kd_configure {com|net}` (bcdedit + reboot; recusa `net` se a VM tiver hv-*; o busparams é tirado do `kdnet.exe`) e `kd_attach transport=net`.
- **Medido (mesmo crash do NotMyFault):** `!analyze -v` cai de 895 s (kdcom) para 90 s com o cache de símbolos frio e 66 s com ele quente; attach em 10 s. Custo: o alvo sem enlightenments fica mais lento, o que é aceitável para o alvo de debug.
- **Corrigido de brinde:** `guest-exec` sem argumentos (`"arg": null`) era rejeitado pelo QGA.
- **Pendente:** testar o `hv-syndbg` (poderia manter as enlightenments); análise por dump (`win-dmp`); cache de símbolos persistente; build de driver próprio.

### Marco 6 (2026-12-02): drivers Windows compilados no Linux + hv-syndbg
- **`build_windows_driver`:** imagem `qfa/build-windows` (llvm-mingw: clang 23 + lld + headers DDK do mingw-w64, mais osslsigncode), rodando sem rede. Compila os `.c` da raiz do diretório e gera `.sys` assinado com certificado de teste (persistente em `build/win-signing`) e **PDB** (`-gcodeview`), que o kd lê. Build em ~1 s.
  - **Pegadinha 1:** código x64 é todo RIP-relative, então o lld omite o `.reloc`, e o kernel recusa a imagem com ERROR_INVALID_ADDRESS (487). O build linka um objeto com um ponteiro absoluto (`__qfa_reloc_anchor`), que força uma entrada DIR64.
  - **Pegadinha 2:** faltam algumas definições novas nos headers do mingw-w64 (ex.: `RTL_QUERY_REGISTRY_TYPECHECK`).
  - **Pegadinha 3:** o kd dá ao módulo o nome do arquivo. Versionar o *arquivo* quebra `bu nome!DriverEntry`, então `win_driver_load` versiona o *diretório* (`C:\qfa\drv\<build>\<nome>.sys`), porque o Windows trava o arquivo de um driver carregado.
  - Em test mode, o certificado autoassinado é aceito sem instalar em store nenhum.
- **`win_driver_load`:** copia o `.sys`, para a instância carregada, faz `sc create`/`sc config`, grava os params como REG_DWORD na chave do serviço e roda `sc start`. **`kd_attach driver_builds`:** copia os PDBs para a VM debugger e os coloca no symbol path.
- **Validado:** `bu qfa_hello_win!DriverEntry` disparou no `sc start`; `dv /t` mostrou `drv` (`\Driver\qfa_hello_win`), `reg` (a chave do serviço) e `p`; `dx boom` tipado; função inline reconhecida. Bugcheck 0x7E em `DriverEntry+0xba`, que o PDB mapeia para a linha 39 (`*p = 42`). Restore do snapshot em 4,4 s.
- **hv-syndbg:** o QEMU 11.1 envia o KDNET do guest (pacotes "MDBG") como UDP para `host_ip:port` *dentro do container da VM*. O qfa sobe um sidecar (`NetworkMode: container:<vm>`, mesma imagem qemux, binário estático do próprio qfa-server copiado para o run dir) rodando `qfa-server syndbg-relay` (UDP ↔ socket unix). O qfa-server traduz os datagramas para Ethernet/IPv4/UDP com ARP, de um IP sintético 169.254.10.2, no link e1000e da VM debugger. Para o kd é um alvo KDNET comum.
  - Resultado: break em 0,3 s; `!analyze -v` em 60 s (vs 66 s do KDNET via e1000e e 895 s do kdcom); mantém as enlightenments.
  - **Mas:** o QEMU marca o `hv-syndbg` como *non-migratable*, o que bloqueia snapshots. Por isso ele é opt-in (`vm_create hv_syndbg`) e a recomendação continua sendo `no_hyperv` + `net`.
- **Lição:** nunca rodar o kd com stdin em EOF (arquivo vazio, NUL): ele gira a 100% de CPU e mata o guest agent por starvation. Sob o winhelper (pipe) ele fica em ~19%.
- **Pendente:** ~~análise por dump~~ e ~~cache de símbolos persistente~~ (Marco 7); drivers com WDF/KMDF (o mingw-w64 não traz os headers do WDF).

### Marco 7 (2026-12-03): análise de crash dump + cache de símbolos persistente
- **Devices novos em toda VM Windows:** `vmcoreinfo` e uma segunda porta virtio-serial `org.qfa.files.0` (`run/files.sock`). Os snapshots continuam funcionando (save 29 s numa VM de 4 GB).
- **`kd_dump`:** QMP `dump-guest-memory` com `format: win-dmp`. O driver fwcfg (já incluso nos guest tools do virtio-win: `FE_fwcfg_driver`) entrega ao QEMU, via vmcoreinfo, o cabeçalho de crash dump; o QEMU preenche o bugcheck a partir de `KiBugCheckData`. O qfa-winhelper busca o dump pela porta de arquivos e roda `kd -z`. A sessão é do alvo (`kd_command`/`kd_detach`, com `transport: dump`), mas não toca nele: o restore de snapshot não a derruba.
  - Validado: NotMyFault `crash 0x01` sem debugger anexado → evento `guest_panicked` → `kd_dump` → `!analyze -v` com `AV_myfault!nmf_fault_irql` (0xD1), num alvo **com** as enlightenments Hyper-V e uma VM debugger **sem rede**.
  - Tempos (alvo de 4 GB): dump em 1,1 s; cópia de 4 GiB em 66–75 s; `!analyze -v` em 32 s a frio e 7 s com o cache quente.
- **Protocolo de arquivos (`internal/winfiles`):** requisição/resposta sobre a porta, em registros de dados, zeros ou deflate. Um dump de 4 GB tem ~25% de páginas zeradas, e o resto comprime para ~43%. A compressão no host (paralela) só baixou a cópia de 75 para 66 s, então o gargalo está no guest (descompressão/escrita em disco). **Pendente:** evitar a cópia, por exemplo entregando o dump como disco à VM debugger.
- **Cache de símbolos (`internal/symcache`):** proxy com cache em `$QFA_ROOT/symcache` (layout de symbol store, chave em minúsculas, 404 lembrado por 10 min, um fetch por arquivo de cada vez). O qfa-winhelper expõe um servidor HTTP em 127.0.0.1 (`@SYMSRV@` no symbol path) que encaminha pela porta de arquivos. Validado: a VM debugger destruída e recriada, com o servidor reiniciado, deu 15 hits e 0 fetches. Com isso, a VM debugger não precisa mais de `network: nat`.
- **Refactor:** `KDAttach` foi dividido em `kdVMs`, `kdPrepare` e `kdStart`, compartilhados com `KDDump`.

### Marco 8 (2026-12-03): dump como disco, PDBs dos builds no cache, KMDF
- **Dump como disco:** o `ntfscp` levou 8 min para pôr 4 GiB num NTFS, então o qfa gera um **exFAT** próprio (`internal/exfat`: MBR, boot region com checksum, FAT, bitmap, tabela upcase, raiz com um arquivo contíguo). O dump é copiado para o offset de dados com `copy_file_range` e o disco vai para a VM debugger por hot-plug (`blockdev-add` read-only + `scsi-hd` no controlador `qfascsi`, criado vazio em toda VM Windows). O Windows monta sozinho e o kd lê só o que precisa.
  - Tempos: imagem em 2–6 s, mount em ~2,5 s; kd no prompt em **10–15 s** (antes 66–75 s). O fallback é a cópia pela porta de arquivos.
  - **Pegadinha 1:** `Get-Volume`/`Update-HostStorageCache` passam pelo provedor WMI de storage, que levou até 197 s depois de um unplug. O qfa usa `[IO.DriveInfo]`; `Set-Disk -IsOffline $false` roda uma vez só, se o disco não aparecer em 5 s.
  - **Pegadinha 2:** depois de restarts do qfa-server, o Windows manteve `qfa-winhelper.exe` travado sem nenhum processo visível. A instalação cai para `C:\qfa\helper\<ts>\qfa-winhelper.exe` (mesmo nome de imagem, então o `taskkill /im` continua funcionando). As portas virtio-serial seguiram utilizáveis.
  - O `fsck.exfat` reclama da tabela upcase (calcula checksum 0), mas o checksum gravado confere, e o Windows monta normalmente.
- **PDBs no cache:** o build chama `OnSuccess`, que lê o registro CodeView (RSDS) do `.sys` e publica `<pdb>/<GUID><age>/<pdb>` e `<sys>/<TimeDateStamp><SizeOfImage>/<sys>`. Builds antigos são publicados na subida. Validado: `!analyze -v` de um dump do `qfa_hello_win` deu `FAULTING_SOURCE_LINE_NUMBER: 39` sem `driver_builds`.
- **KMDF (`build_windows_driver kmdf=1.15..1.33`):** headers públicos do Windows-Driver-Frameworks (MIT, commit fixado), com symlinks de caixa (`WdfQueryInterface.h` etc.) e o enum `WDF_REQUEST_TYPE` movido para antes do primeiro uso (o clang rejeita uma função inline com parâmetro de enum incompleto). Compilados com `-fms-extensions`.
  - O stub próprio (`images/build-windows/wdf/qfa_kmdf_stub.c`) substitui o `WdfDriverEntry.lib`. `FxDriverEntry` chama `WdfVersionBind` (bind info v1; v2 a partir da 1.25, com `WdfStructures`, `WdfFunctionCount` e `WdfClientVersionHigherThanFramework`), depois o `DriverEntry` do usuário, e faz `WdfVersionUnbind` no unload (se `DisplaceDriverUnload`). Import lib do `wdfldr.sys` via `dlltool`.
  - Validado com 1.15 e 1.33: load e unload limpos (`sc start`/`sc stop`), `Boom=1` lido pela WDF (`Parameters`) → `AV_qfa_kmdf!DriverEntry` na linha do `*p = 42`, pilha `DriverEntry ← FxDriverEntry ← nt!PnpCallDriverEntry`; `!wdfkd.wdfldr` lista `qfa_kmdf.sys v1.33` sobre o framework v1.35.
  - **Pendente:** ~~drivers PnP~~ (Marco 9); class extensions e UMDF (ver Marco 9).

### Marco 9 (2026-12-03): pendências do Marco 8
- **exFAT × fsck:** o `fsck.exfat` reclamava porque o `boot_calc_checksum` do exfatprogs recebe o tamanho como `unsigned short`, e a tabela upcase descomprimida (131072 bytes) vira 0. Era bug da ferramenta, não da imagem. Mesmo assim, a tabela agora é gravada **comprimida** (corridas de identidade como `0xFFFF, n`, que o spec permite e o próprio Windows usa): 3,8 KB, `fsck.exfat` "clean" e mount normal no Windows.
- **KMDF PnP sem INF (`win_driver_load pnp=true`):** o subcomando `qfa-winhelper devnode` (SetupAPI: `SetupDiCreateDeviceInfo` + `DIF_REGISTERDEVICE`, `SPDRP_SERVICE` = o serviço, `ConfigFlags` = 0, `CM_Setup_DevNode(RESET)`) cria um device root-enumerated `Root\<nome>`. O PnP sobe o serviço como function driver. A recarga faz `DIF_REMOVE` (o que descarrega o driver), copia a nova versão e recria o device. No alvo, o helper vai como `C:\qfa\qfa-pnp.exe`.
  - Validado com `examples/windows/qfa_kmdf_pnp` (KMDF 1.33, device com fila de IOCTL e interface):
    - load e reload com "Started";
    - `Boom=2` deu bucket `AV_qfa_kmdf_pnp!qfaEvtD0Entry`, com pilha `Wdf01000!FxPkgPnp::PowerD0Starting` → `FxPnpDeviceD0Entry::InvokeClient` → `qfaEvtD0Entry`;
    - `Boom=1` deu `AV_qfa_kmdf_pnp!qfaEvtDeviceAdd`, com pilha `nt!PnpCallAddDevice` → `Wdf01000!FxDriver::AddDevice` → `qfaEvtDeviceAdd`.
  - Por que sem INF: um pacote PnP precisa de um catálogo `.cat` assinado e confiável, e não há ferramenta Linux que gere catálogos. Para o ciclo de debug, o devnode com `Service` exercita os mesmos caminhos (AddDevice, PnP, energia).
- **Não implementado, por falta de material público:**
  - class extensions (`WdfVersionBindClass`): os headers de SpbCx, UcmCx, SerCx etc. só vêm com o WDK; o repositório Windows-Driver-Frameworks não traz nenhum;
  - UMDF 2: o repositório traz os headers (2.15–2.33) e o lado do framework, mas não o stub do cliente (`FxDriverEntryUm`, o contrato com o `Wudfx02000.dll`); além disso, drivers UMDF só se instalam por INF (refletor `WUDFRd` + chaves `WUDF\Services`).

### Marco 10 (2026-12-03): análise forense, determinismo e regressão
- **`linux_dump`:** dump ELF via QMP, analisado com crash 9.0.3 (gdb 16.2; o 8.0.6 do Debian não lê o DWARF5 do 6.12) e drgn. Devolve a linha da falha (RIP do último oops → `gdb info line`) e a pilha da task que falhou (com `panic_on_oops`).
- **Driver Verifier (`win_driver_load verifier=`):** forma persistente (`/flags F /driver x.sys` + reboot detectado pelo evento `reset`). O `kd_dump` agora devolve `bugcheck_stack`, a pilha da CPU que chamou `KeBugCheck`, porque o win-dmp do QEMU abre na CPU 0.
- **`vm_fork`:** congela a camada de topo do disco (`blockdev-backup sync=top`) e o estado (migração `mapped-ram` para arquivo). Os clones usam overlay + `-incoming`.
  - Os clones mantêm o MAC da origem: o serial PCIe do e1000e deriva dele.
  - A pausa é proporcional à RAM e ao disco: 345 s num SSD SATA de 17 MB/s com 4 GB.
- **`make e2e`:** cenários `TestLinux` (fork, gdb, dump, Volatility), `TestWindows` (WDM, Verifier, INF, KMDF PnP, Volatility), `TestCoverage` (`QFA_E2E_FUZZ_KERNEL`) e `TestReplay` (`QFA_E2E_RR=1`, ~30 min: grava o crash, replay até a falha, `reverse-stepi` e `reverse-continue` até `qfa_hello_init`). Esperas de crash usam `after_seq` e o tipo `kernel_panic`, porque o evento `oops` chega antes do RIP.
- **Pacotes de driver:** cada build gera um INF (o da fonte, ou um gerado para `Root\<nome>`) e um `.cat` feito em Go (`internal/wincat`, formato v2 do inf2cat), assinado pelo osslsigncode. `win_driver_load inf=true` confia no certificado (Root + TrustedPublisher) e instala via `UpdateDriverForPlugAndPlayDevices`; o serviço roda do DriverStore. Lições:
  - os membros do catálogo precisam estar **ordenados pela tag**, porque o Windows faz busca binária. Fora de ordem, dá `0xE000024B` ("hash not present");
  - o certificado de assinatura não pode ser de CA, senão dá `TRUST_E_BASIC_CONSTRAINTS`.
- **`mem_analyze`:** Volatility 3 (2.28.2) sobre os dumps. No Windows, os símbolos vêm do servidor da MS, com cache em `data/volatility`. No Linux, o ISF é gerado do vmlinux com dwarf2json (cerca de 34 s, cache no build).
- **Record/replay (`vm_create record=true`, `vm_replay`):** TCG + icount + `blkreplay` + `rrsnapshot=init`, com a linha de comando do QEMU montada pelo próprio qfa. Lições:
  - só os chardevs declarados com `-serial` são gravados. Um `-chardev` comum faz o replay divergir (numa `virtserialport`, logo nas primeiras ~20 mil instruções; numa UART, no primeiro tráfego do agente);
  - a entrada gravada chega à UART em rajadas, nos checkpoints, sem controle de fluxo: a FIFO de 16 bytes estoura e passam uns 80 B/s. Por isso o QGA usa o 5º `-serial` (`serial4`, que o q35 não liga a uma UART) numa `virtserialport`, gravada e com controle de fluxo, e o serviço do guest sobe sozinho;
  - uma `virtserialport` arma um timer de clock virtual ao *carregar* estado. Com `rrsnapshot` na gravação (que *salva* o snapshot) e no replay (que o *carrega*), o timer só existe no replay, que trava em icount 20349. Solução: um QEMU pausado salva `init` antes, e a gravação começa com `-loadvm init`, simétrica ao replay;
  - o backend do agente é um par de FIFOs (`pipe:`), não um socket: conectar e desconectar abre e fecha a porta virtio para o guest, e o QEMU não grava esses eventos (o replay travava no boot, em ~5,6 G instruções, quando o driver virtio_console subia);
  - a execução reversa só parte de snapshots com icount, e um `savevm` fora do modo rr grava icount `--` (o `reverse-stepi` para na hora com `signal 0`). Por isso o replay salva `rrstart` na instrução 0 (sobrescrever `init` dispara um assert do QEMU 11.1 em `bdrv_snapshot_delete`);
  - o console continua numa UART, então o qfa digita nele em blocos de 4 bytes a cada 150 ms;
  - o QEMU recusa SMP;
  - no replay, a saída do agente vai para um arquivo: um socket sem cliente seguraria a saída e o replay travaria.
- **Diretório de objetos por árvore + config:** antes era um por árvore, e um build `fuzz` reconfigurava o diretório do `kasan`. Módulos compilados depois "contra o kasan" saíam com KCOV, e o `insmod` falhava com `Unknown symbol __sanitizer_cov_trace_pc`. Agora há um diretório por config, e o `build_linux_module` recusa se o `.config` do diretório não bater com o do build.
- **Cobertura (`cov_run`, preset `fuzz`):** KCOV por tarefa via `qfa-kcov` (C estático: fork, `KCOV_ENABLE` no filho, exec), simbolizado com addr2line contra o vmlinux e os `.ko` (seções de `/sys/module`).

- **Interface web (`/ui/`, mesma porta):** lista de VMs com estado e uso (Docker stats), display ao vivo via noVNC, console serial e eventos por SSE, ações (pause/resume/reset/destroy) e o feed ao vivo das chamadas MCP (`internal/activity`, alimentado pelo wrapper das ferramentas). Lições:
  - o `server.sh` do qemux sobrescreve `WSS_SOCKET`, então o qfa desliga o display do qemux (`DISPLAY=disabled`, a VGA fica) e põe o próprio `-vnc unix:…/vnc.sock,websocket=unix:…/vnc-ws.sock` no diretório `run`;
  - o WebSocket do VNC do QEMU fala RFB em frames binários, e o noVNC conecta direto: o servidor só faz proxy do upgrade (`httputil.ReverseProxy` com dial no socket unix);
  - proteção: só aceita `Host` loopback ou listado em `QFA_UI_HOSTS` (contra DNS rebinding), exige Origin igual em ações e upgrades, e aceita o token por cookie HttpOnly/SameSite=Strict.
- **Injeção de falhas (`fault_inject`, preset `faults`):** debugfs `failslab`/`fail_page_alloc`/`fail_usercopy`/`fail_function`, escopo por `task-filter` + `make-it-fail`, módulo pelo filtro de stack trace. Lições:
  - `probability` é sempre a última escrita, depois dos filtros. Antes disso, toda alocação do sistema podia falhar, inclusive as escritas do próprio script (uma VM ficou com o journald falhando); um `trap EXIT` desliga a injeção em qualquer saída;
  - desde o 6.11 o slab e o page allocator só consultam a injeção com `probability > 0` (static key): o `fail-nth` sozinho não injeta nada. O sweep usa `task-filter Y` + `probability 100` (nenhuma tarefa marcada, então nada mais falha);
  - falhas de alocações `__GFP_NOWARN` não aparecem no dmesg. O sweep lê o `fail-nth` de volta na mesma tarefa (0 = injetado);
  - o `dash` não faz aritmética com endereços acima de 2^63 (`Illegal number: 0xffffffffa0000000`): o fim do módulo é somado nos 32 bits de baixo.
- **ftrace (`trace_run`):** com `funcgraph-proc` as colunas mudam; o resumo em awk pega a duração e a função nos dois últimos campos separados por `|`, e tira o sufixo `[módulo]`.
- **Hot-plug (`device_add`):** 4 `pcie-root-port` no slot 0x1c de toda VM nova; o guest Linux precisa de `CONFIG_HOTPLUG_PCI_ACPI` (o q35 do QEMU entrega o hot-plug à ACPI: o `_OSC` nega o nativo, e só `CONFIG_HOTPLUG_PCI_PCIE` não basta) — o defconfig + kvm_guest.config não tem; entrou no baseline. Discos ganham um qcow2 próprio via `blockdev-add`; `DEVICE_DELETED` vira evento e o `device_del` espera por ele.
- **`mem_diff` e `net_capture`:** leitura via `memsave`/`pmemsave`; entre snapshots, o estado atual vai para um snapshot temporário e volta no fim. A captura é um `filter-dump` no netdev (`object-add`/`object-del`), com decodificador pcap próprio (`internal/pcap`).
- **Linha do tempo (`session_timeline`, botão Timeline na UI):** chamadas do audit log (por `vm_id`, mais o `vm_create` pelo nome e horário) + eventos da VM, em Markdown, HTML autocontido (CSP sem scripts) ou JSON.

### Marco 11 (2026-12-04): pronto para uso contínuo
- **Limites (`QFA_MAX_VMS`, `QFA_MAX_RAM_MIB`, `QFA_MAX_CPUS`, `QFA_MAX_BUILDS`, `QFA_MIN_FREE_GIB`):** RAM e vCPUs contam as VMs com QMP vivo mais reservas das que estão sendo criadas ou iniciadas, tomadas sob o lock do Manager (dois `vm_create` simultâneos não passam juntos). O `vm_fork`/`repro_run` checa todos os clones antes de pausar a origem. Snapshots, estado de fork e dumps pedem espaço igual à RAM da VM. Builds acima do limite ficam `queued`.
- **TTL:** `expires_at` e `pinned` no `vm.json`; um janitor por minuto para a VM expirada (evento `expired`) e a destrói depois da carência. VMs antigas não têm TTL. `vm_start` recusa VM expirada até um `vm_ttl`.
- **`gc`:** apaga builds e bisects antigos e os diretórios de objetos órfãos; mantém o que VMs usam, os kernels de módulos mantidos e o build mais recente de cada árvore + config. Diretórios de VM sem VM só são reportados (a remoção fica com a seção Leftovers da UI). Roda a cada 6 h e quando o disco cai abaixo de 2x o piso.
- **Eventos persistentes:** `vms/<id>/events.jsonl`, compactado ao passar de 4x 1000 linhas; a sequência continua após reinício. O audit log roda em 64 MiB (3 arquivos).
- **Rede `isolated`:** entrypoint da VM troca para um script que instala `QFA_ISOLATE` em OUTPUT e FORWARD (só na interface de saída do contêiner, para não quebrar DHCP/DNS do dnsmasq do qemux na bridge do guest) e faz `exec /run/entry.sh`. Lições:
  - o resolver do Docker é o do host (aqui, um IP da LAN): DNS para ele passa só na porta 53;
  - `REJECT` padrão vira "Connection refused" no guest, indistinguível de porta fechada; com `icmp-admin-prohibited` o guest vê "No route to host".
- **Operação:** `/healthz` com checks (Docker, imagem da VM, `QFA_ROOT` gravável, piso de disco) e `qfa-server healthcheck` como HEALTHCHECK do compose; `make check`/`make hooks`; CI em `.github/workflows/ci.yml`.

### Marco 12 (2026-12-04): profiles e Secure Kernel
- **Profiles (`internal/profile`):** setups padronizados embutidos (`linux-module`, `linux-fault`, `linux-net`, `windows-driver`, `windows-kernel-debug`, `securekernel`, `bisect`), sobrescritos ou estendidos por `$QFA_ROOT/profiles/*.json`. `vm_create profile=` monta tudo (kernel mais novo do preset, VM depuradora em paralelo, kd, VBS, snapshot `clean`) e devolve o playbook; falha no meio destrói o que criou. `vm_profiles`, recurso `qfa://guide` (convenções) e um prompt MCP por profile. `Meta.Profile` aparece na UI e no timeline.
- **VBS (`vbs=true`, `win_vbs`):** o qemux põe `VMX=N` para Windows ("crash após update recente"); `VMX=Y` expõe o VT-x (host-passthrough funcionou aqui, sem modelo de CPU nomeado). Lições:
  - sem VT-x, o Device Guard lista `AvailableSecurityProperties` sem o 1 (suporte a hipervisor);
  - `RequirePlatformSecurityFeatures=1` exige Secure Boot: o VBS fica em 1 ("configurado, não rodando"). Sem o valor, roda (status 2, processo `Secure System`);
  - kdcom continua funcionando com o hipervisor do Windows ativo.
- **Secure Kernel (`win_securekernel`):** com `bootdebug on` e o kd conectado no boot, o winload imprime `SecureKernel virtual image base = 0x… Image size = 0x…`; o callback de linhas do console do kd guarda a base (evento `securekernel`, invalidada por um `reset`). O timestamp vem do PE do `securekernel.exe` no guest (a memória VTL1 é ilegível do NT), e `.reload /f securekernel.exe=base,size,ts` baixa o PDB certo. Breakpoint de hardware do gdbstub do QEMU em `IumInvokeSecureService` parou em VTL1. Snapshot de VM com VBS funciona.

---

## 10. Fora do escopo do MVP
- Forks paralelos (snapshot externo + `-incoming`): **v1**
- Record/replay determinístico (TCG + icount): **v2**, como "modo forense"
- Multi-node / scheduler: só se houver demanda (self-hosted single-node atende)
- Volatility e análise forense de memória: **v1**
