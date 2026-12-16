# API interna para modelos de IA — design

## Intenção

O usuário pediu "uma API interna para consulta e comunicação com modelo de IA, para a gente e outros modelos
usarem, ativada por variáveis". O critério dele para o desenho: o mais seguro e o mais simples possível.

Dois sentidos:

1. **O modelo consulta o Mandacaru.** O Claude (Claude Code, Claude Desktop) e outros clientes de IA (Gemini CLI,
   Codex CLI, ChatGPT Desktop, clientes do Ollama) perguntam ao Mandacaru por alertas e quarentena, ou pedem uma
   varredura.
2. **O Mandacaru fala com um modelo.** `mandacaru ia perguntar "pergunta"` manda a pergunta, e se você pedir os últimos
   alertas, a um provedor de IA escolhido por variável de ambiente.

## Abordagens consideradas

| Abordagem | Prós | Contras |
|---|---|---|
| **Servidor MCP por stdio** (escolhida para o sentido 1) | Nenhuma porta aberta: o cliente de IA roda `mandacaru ia mcp` como processo filho, e só o mesmo usuário fala com ele. Dispensa token, TLS e CORS. Claude, Gemini CLI, Codex e outros já falam MCP. | Só serve clientes que falam MCP. |
| Servidor HTTP em localhost | Qualquer coisa que faça HTTP consegue usar. | Abre uma porta: qualquer processo da máquina, e qualquer página do navegador por DNS rebinding, alcança a API. Precisaria de token, de checar o `Host` e de guardar o token em algum lugar. É mais código e mais superfície de ataque para o mesmo resultado. |
| SDK `mcp` oficial | Protocolo completo. | Dependência nova e pesada para três ferramentas. O protocolo por stdio é JSON-RPC em linhas, e a biblioteca padrão resolve. |

Para o sentido 2, **um cliente único no formato de chat da OpenAI** (`/chat/completions`) cobre todos os provedores
pedidos: OpenAI, Gemini (endpoint `…/v1beta/openai`), Claude (camada de compatibilidade da Anthropic em
`https://api.anthropic.com/v1`) e modelos locais (Ollama `http://localhost:11434/v1`, LM Studio). Um cliente para
cada provedor seria quatro vezes mais código e daria o mesmo resultado.

## Desenho

### `mandacaru ia mcp` (o modelo consulta o Mandacaru)

- Só sobe com `MANDACARU_MCP=1`. Sem a variável, sai com erro e explica como ligar.
- Usa stdin/stdout com JSON-RPC 2.0, uma mensagem por linha (transporte stdio do MCP). Atende `initialize`,
  `tools/list`, `tools/call` e `ping`, e ignora notificações. Qualquer outro método recebe o erro `-32601`.
- Ferramentas, todas só de leitura:
  - `alertas(n=50, severidade_minima="LOW")`: últimos `n` alertas (no máximo 200) do arquivo JSON Lines
    configurado em `[alerts] json`. Sem arquivo configurado, a resposta diz isso.
  - `quarentena()`: casos da quarentena (id, sha256, regra, severidade, resumo, estado, data e veredito da análise,
    se houver).
  - `varrer(caminho)`: roda o mesmo scanner do `mandacaru scan` num arquivo ou pasta e devolve no máximo 200 alertas.
    Não isola nada e não grava nada.
- Os alertas saem nos mesmos campos do contrato do socket (`alert_line`): sem `evidence`, que traz linha de comando
  e PIDs.
- Entrada inválida (tipo errado, `n` fora da faixa, caminho inexistente) vira um resultado com `isError`, nunca
  derruba o servidor.
- Nunca escreve nada em stdout além do protocolo. Avisos vão para stderr.

### `mandacaru ia perguntar PERGUNTA [--alertas N]` (o Mandacaru fala com um modelo)

- Variáveis:
  - `MANDACARU_IA_URL`: base do endpoint compatível com OpenAI. Sem ela, o comando está desligado e explica como
    ligar.
  - `MANDACARU_IA_MODELO`: nome do modelo (obrigatório).
  - `MANDACARU_IA_CHAVE`: chave de API, opcional (o Ollama local não usa). Vai só no cabeçalho `Authorization`.
- Segurança:
  - Exige `https://`, a não ser que o host seja `localhost`, `127.0.0.1` ou `::1`. Assim a chave e os alertas
    nunca passam em texto aberto pela rede.
  - Não segue redirecionamento: um 3xx é erro, e a chave não vai parar em outro host.
  - A chave nunca aparece em mensagem de erro, log ou saída.
  - Resposta limitada a 1 MB e timeout de 120 s.
- Sem `--alertas`, só a pergunta sai da máquina. Com `--alertas N` (no máximo 200), seguem também os N últimos
  alertas no mesmo formato sem `evidence`. O resumo do alerta pode ter caminho de arquivo, e o `PRIVACY.md` diz
  isso.
- Imprime só o texto da resposta do modelo.

## Privacidade

O `PRIVACY.md` ganha uma linha para o `mandacaru ia perguntar` (destino: o endpoint que você configurar; o que sai: a pergunta
e, com `--alertas`, regra, severidade e resumo dos alertas) e uma nota de que o `mandacaru ia mcp` não acessa a rede,
mas o cliente de IA que o chama manda as respostas para o modelo que ele usa.

## Fora do escopo

- Base de alertas em SQLite (PR #38, ainda aberto): a API lê o JSON Lines que já existe e não depende dela.
- Ações que mudam estado pelo MCP (restaurar ou apagar da quarentena, confiar em hash): isso exige aprovação humana
  e continua só na CLI e no app.
- Consulta de reputação pela rede (`analisar`) dentro do MCP: deixaria o modelo disparar acessos à rede.
- Dados do app Windows (`history.jsonl`): o app tem outro formato e outra pasta. Pode entrar depois como mais uma
  ferramenta.
- Servidor HTTP: só se aparecer um cliente que não fale MCP.

## Testes

- `mcp`: recusa sem a variável; `initialize`, `tools/list` e cada ferramenta por uma conversa em memória (as linhas
  entram por um `StringIO`); entrada inválida vira `isError`; método desconhecido devolve `-32601`; `varrer` acha a
  amostra EICAR; a `evidence` nunca aparece.
- `ia`: desligado sem URL; recusa `http://` fora de localhost; corpo da requisição no formato da OpenAI; `--alertas`
  inclui os alertas sem `evidence`; erro HTTP não mostra a chave; redirecionamento é erro. HTTP falso injetado, como
  em `analysis.py`.
