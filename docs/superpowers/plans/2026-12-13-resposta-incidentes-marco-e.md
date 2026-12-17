# Resposta a incidentes — Marco (e): modo misto (contenção automática)

**Spec:** [2026-11-26-resposta-a-incidentes-design.md](../specs/2026-11-26-resposta-a-incidentes-design.md), seções 1 e 2 e a linha **Marco (e)**.
**Base:** branch `feat/integracao-resposta-incidentes` (PR #29: marcos b + c.2 + d).

## Decidido com o dono (2026-12-13)

- **Consulta de hash automática:** na varredura (inclusive em segundo plano), todo achado `HIGH`/`CRITICAL` tem o SHA-256 consultado na hora (só o hash sai da máquina). Há uma caixa para desligar na aba Monitoramento (`ScheduleConfig.consulta_hash_auto`, ligada por padrão).

## Gatilhos (os únicos que agem sozinhos)

| Gatilho | Condição | Trava |
|---|---|---|
| `hash_malicioso` | `AnalysisResult.verdict == "malicioso"` | CIRCL com `status == "achou"` **nunca** dispara (mesmo com outra fonte dizendo malicioso) |
| `yara_familia` | alerta `yara.*` `CRITICAL` cujo `meta` tem `family` (texto não vazio) **e** `auto_contain = true` | `Reverse_Shell_Patterns` e as demais regras de técnica não têm `family`, então nunca disparam |
| `pacote_malicioso` | achado `projeto.dep.malicioso` (OSV `MAL-*`) | só encerra processos cujo executável está dentro da pasta do projeto |

Todo o resto (CVE/KEV, heurísticas, classificador de IA, achados gerais de projeto) continua no fluxo guiado.

## O que a contenção automática faz

- **Arquivo** (`hash_malicioso`, `yara_familia`): encerra os processos ligados ao arquivo (caminho ou hash, com a conferência de SHA-256 de `sha_para_encerrar`) → quarentena. Se a quarentena falhar e a Proteção avançada responder, bloqueia a rede do executável (regra `Mandacaru-<hex>`, reversível).
- **Projeto** (`pacote_malicioso`): encerra os processos que rodam de dentro da pasta do projeto. Nada é apagado nem movido.
- Toda ação vai pela fachada `Resposta` com `modo="automatica"`, então fica no incidente antes de agir e o painel mostra **Desfazer** no que é reversível.
- Cada incidente automático guarda o gatilho em `achados[i]["gatilho"]`.
- Depois de agir: aviso na bandeja (*"Mandacaru conteve uma ameaça"*). O clique abre o painel naquele incidente.
- O mesmo SHA-256 (ou o mesmo projeto) não é contido duas vezes na mesma sessão.

## Arquivos

- `src/mandacaru/detectors/static.py`: copia `family` e `auto_contain` do `meta` para `Alert.evidence`.
- `windows/src/mandacaru_win/incident_auto.py` (novo, sem Qt): gatilhos e as duas rotinas de contenção.
- `windows/src/mandacaru_win/worker.py`: `FnThread`, que roda a contenção fora da thread da interface.
- `windows/src/mandacaru_win/schedule.py`: campo `consulta_hash_auto`.
- `windows/src/mandacaru_win/app.py`: fila de consultas automáticas de hash, disparo dos 3 gatilhos, bandeja, caixa de configuração.
- Testes: `windows/tests/test_incident_auto.py`, mais casos em `tests/` (static) e nos testes do app.

## Regras de família

`src/mandacaru/rules/yara/familias.yar` traz as duas primeiras, só para ELF:

- `Mirai_Tabela_Credenciais`: 4 dos 6 pares de senha do `scanner.c` original, já com o XOR 0x22.
- `Gafgyt_Comandos_CnC`: 2 de `LOLNOGTFO`, `KILLATTK`, `GETLOCALIP`.

O ambiente isolado com o corpus não existe mais, então a taxa de acerto em amostras reais fica sem conferência
(decisão do dono, 2026-12-14). O que importa para a contenção automática é o falso positivo, e isso não precisa de
malware: `test_regras_de_familia_nao_acertam_binarios_do_sistema` varre na CI de Linux os ELF de `/usr/bin`,
`/usr/sbin` e `/usr/lib/x86_64-linux-gnu` e falha se uma regra de família bater em qualquer um. Quando houver corpus
de novo, `python -m tools.treino.validar_regras --corpus <corpus>` lista os acertos por família e sai com 1 se uma
regra com `auto_contain` pegar um legítimo. Famílias de Windows (PE, PowerShell) ficam para quando o corpus tiver amostras de Windows: hoje o
`baixar.py` só traz `elf, sh, py, pl, js, php`.

## Fora deste marco

- Validação manual do dono no Windows real (obrigatória antes do merge).
