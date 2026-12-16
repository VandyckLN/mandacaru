# Base de alertas para a API e o MCP de triagem

Primeira etapa da proposta "Mandacaru: como os alertas funcionam hoje e proposta de API e MCP": a camada de
dados. A API (`mandacaru-api`) e o MCP vêm depois e leem daqui.

## O que entra

- **ID por alerta.** `Alert` ganha `id` (ULID, 26 caracteres, ordena pelo tempo) e `fingerprint` (SHA-256 de
  regra + alvo: o `sha256` do arquivo, senão o `exe`, senão o `path`). Quem dá é `engine.publish`, chamado por
  `Engine.emit` e pelos alertas que não passam pelo motor (aviso do classificador, scan de CVEs). Repetido
  dentro do dedup de 30 s não ganha ID, porque não sai.
- **`alerts.jsonl`** ganha as chaves `id` e `fingerprint`. Nenhuma chave antiga muda.
- **Socket** continua no contrato v1, sem mudança. O `id` no socket fica para o v2, junto com a API.
- **Banco** `/var/lib/mandacaru/alerts/alerts.db` (SQLite, `[alerts] db` no config; `""` desliga), gravado pelo
  `store_sink`. Falha no banco vira aviso: a detecção continua.
- **Vereditos** `positivo`, `falso_positivo`, `reaberto`, com escopo `este_alerta` ou `regra_hash`, motivo,
  quem (`por`, `uid`), canal (`cli`, `api`, `mcp`, `sistema`), se foi humano, e quando. O estado do alerta é o
  último veredito (`novo` sem nenhum).
- **DecisionLog** ganha as ações `positivo`, `falso_positivo`, `reabrir`. O veredito é gravado no log antes do
  banco: sem a linha no log, não vale.
- **Ponto de extensão para SIEM:** `mandacaru/export/` define o registro (alerta e veredito, versão 1, sem a
  evidência completa), `export_sink` para o motor e `verdict_exporter` para `AlertStore(on_veredito=...)`.
  Nenhum exportador concreto ainda; falha de export nunca derruba detecção nem desfaz veredito.

## Segurança do banco

Os alertas descrevem malware, então tudo que vem do arquivo analisado é tratado como hostil.

| Risco | Como fica |
|---|---|
| Guardar ou executar o malware | Só metadados. Valores `bytes` da evidência viram `<bytes omitidos: N>`; texto é cortado em 4 KiB, listas e dicionários em 100 itens, profundidade 4, evidência inteira em 64 KiB (passou disso, fica só sha256, path, exe e pid). |
| Injeção de SQL por nome de arquivo, resumo ou strings | Só consultas parametrizadas; nomes de coluna vêm de constantes. Teste com `'); DROP TABLE alertas; --` no caminho. |
| Texto hostil na tela ou no agente | O banco guarda o dado bruto (surrogates viram U+FFFD). Quem mostra escapa com `projeto.achado.exibivel` e, no MCP, marca como não confiável. |
| Outro usuário lendo ou trocando o banco | Pasta própria `0700 root:root` (criada pelo `ExecStartPre` do serviço), arquivo `0600`. Recusa pasta ou arquivo com permissão de grupo/outros, dono diferente, symlink, hard link e banco dentro da quarentena. |
| Esquema ou extensão maliciosa | `enable_load_extension(False)`, `trusted_schema=OFF`, `cell_size_check=ON`, `quick_check` (corrompido = recusa; no monitor roda numa thread depois da partida, para não atrasar a detecção, e desliga o banco se achar problema). |
| Encher o disco com milhares de alertas | O banco para de gravar alertas novos em 256 MiB (`MAX_BANCO`), avisa uma vez e segue aceitando vereditos; os alertas continuam no `alerts.jsonl`, que gira. |
| Dado apagado que fica no disco | `secure_delete=ON`. |
| Rede | SQLite não abre rede e o módulo não importa nada de rede. O acesso de fora será só pela API em socket Unix com `SO_PEERCRED`. |
| Agente comprometido marcando falso positivo (evasão) | Falso positivo em HIGH/CRITICAL e todo escopo `regra_hash` exigem humano. Falso positivo exige motivo. Veredito nunca solta quarentena nem entra na lista de confiança. |
| Adulterar a auditoria | Alertas e vereditos são append-only (gatilhos recusam UPDATE e DELETE). Cada veredito guarda o hash do anterior e o hash do alerta que julgou. `AlertStore.verificar(log)` acusa veredito alterado, veredito do meio apagado, alerta alterado depois do veredito e, cruzando com o `decisions.jsonl`, vereditos cortados do fim. Se o banco falhar depois de a linha ir para o log, uma linha `veredito_cancelado` anula a anterior, e a falha não vira falso alarme (queda do processo entre os dois ainda vira). |

## Avaliado e deixado de fora

- **Criptografia em repouso.** SQLCipher seria uma dependência nativa nova, e a chave teria de ficar na mesma
  máquina, legível pelo mesmo root que já lê o banco: protege pouco contra quem tem root e nada contra o próprio
  serviço comprometido. O que protege de verdade o disco roubado é criptografia de disco (LUKS). Fica para
  avaliar de novo se o banco passar a sair da máquina (backup, export).
- **Integridade contra root.** Root pode reescrever o banco inteiro e o log juntos. A cadeia acusa alteração
  parcial; ancorar o hash da cabeça fora da máquina (SIEM, assinatura periódica) fica para a etapa do export.
- **Retenção.** O banco não apaga alertas (o JSONL gira toda semana); ao chegar em 256 MiB, só para de gravar
  alertas novos. Limpeza de alertas antigos sem veredito entra com a API.
- **Socket v2, API, MCP, comando de CLI para marcar e verificar, e exportadores concretos (syslog, ECS,
  webhook)**: próximas etapas.
- **Windows.** O app ainda guarda achados só na memória; o mesmo banco serve lá quando o formato único das duas
  listas de confiança for decidido.
