# Política de privacidade

O Mandacaru roda na sua máquina. O autor do projeto não tem servidor, não recebe dados de quem usa o programa e não coleta estatísticas de uso. Nenhum arquivo, caminho, nome de usuário, nome da máquina ou endereço IP interno é enviado ao autor.

O programa só fala com a internet nos casos abaixo, sempre direto com o serviço de terceiros indicado:

| Quando | Para onde | O que sai da máquina |
|---|---|---|
| Consulta de reputação de um arquivo (pedida por você ou, se você deixar ligado, automática para achados graves) | CIRCL hashlookup, Team Cymru (por DNS), MalwareBazaar e VirusTotal (estes dois só com a sua chave de API) | Só o hash SHA-256 do arquivo |
| Envio de um arquivo ao VirusTotal | VirusTotal | O próprio arquivo, só depois de você confirmar na tela, e com a sua chave de API |
| Verificação de vulnerabilidades de um projeto | OSV.dev | Nome e versão dos pacotes listados no projeto |
| Lista de falhas exploradas | CISA (catálogo KEV) | Nada além do download público |
| Tela de atualizações do Windows | NVD (NIST) | Nome e versão de programas instalados, para procurar CVEs |
| Procura de nova versão do Mandacaru | API do GitHub | Nada além do pedido público da última versão |
| Telemetria (desligada por padrão) | Um MISP seu e o Mandacaru Threat Hub, se você configurar | Hash, tamanho, tipo e regras que detectaram cada arquivo em quarentena, só depois da sua aprovação item a item |

Cada serviço tem a própria política de privacidade. As chaves de API ficam só na sua máquina.

Desinstalar o Mandacaru remove o programa; os dados locais (configuração, quarentena e alertas) ficam em `%LOCALAPPDATA%\Mandacaru` no Windows e em `/var/lib/mandacaru` no Linux, e você pode apagá-los.

---

## Privacy policy (English)

Mandacaru runs on your machine. The project author runs no server, receives no data from users and collects no usage statistics. No file, path, user name, host name or internal IP address is sent to the author.

The program only connects to the internet in the cases listed in the table above, always directly to the third-party service named there: hash reputation lookups (only the SHA-256 leaves the machine), uploading a file to VirusTotal (only after you confirm, with your own API key), dependency vulnerability checks on OSV.dev (package names and versions), the public CISA KEV catalog, NVD lookups for installed Windows programs (program names and versions), the GitHub API for update checks, and opt-in telemetry to your own MISP or the Mandacaru Threat Hub (only after you approve each item).
