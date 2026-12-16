# Assinatura de código pela SignPath Foundation

O repositório já tem o que a SignPath pede: licença GPL-3.0, [política de assinatura](../CODE_SIGNING_POLICY.md), [política de privacidade](../PRIVACY.md), metadados de produto e versão nos binários e os passos de assinatura em [`.github/workflows/windows.yml`](../.github/workflows/windows.yml). Enquanto a configuração abaixo não existir, a CI continua gerando o instalador sem assinatura, como antes.

## 1. Pedir

1. Ligue a verificação em duas etapas no GitHub, se ainda não estiver ligada.
2. Preencha o formulário de pedido indicado em <https://signpath.org>, com:
   - repositório: `https://github.com/VandyckLN/mandacaru`;
   - página da política de assinatura: `https://github.com/VandyckLN/mandacaru/blob/main/CODE_SIGNING_POLICY.md`;
   - o que será assinado: `Mandacaru.exe` e `Mandacaru-<versão>-setup.exe`, gerados pelo GitHub Actions.
3. Espere o e-mail de aprovação. Eles podem pedir ajustes.

## 2. Configurar na SignPath (depois de aprovado)

1. Entre no painel da SignPath e ligue a verificação em duas etapas lá também.
2. No projeto `mandacaru`, ligue o repositório pelo conector do GitHub Actions ("Trusted Build System").
3. Crie duas artifact configurations com estes nomes curtos (slugs) e cole o conteúdo de cada arquivo:
   - `mandacaru-exe`: [`.signpath/artifact-configurations/mandacaru-exe.xml`](../.signpath/artifact-configurations/mandacaru-exe.xml)
   - `instalador`: [`.signpath/artifact-configurations/instalador.xml`](../.signpath/artifact-configurations/instalador.xml)
4. Anote o slug da signing policy de release (normalmente `release-signing`) e deixe você mesmo como aprovador.
5. Crie um usuário de CI e gere um token de API para ele, com permissão de enviar pedidos nesse projeto.

## 3. Configurar no GitHub

Em **Settings → Secrets and variables → Actions** do repositório:

- aba **Secrets**: `SIGNPATH_API_TOKEN` = o token do passo 2.5;
- aba **Variables**:
  - `SIGNPATH_ORGANIZATION_ID` = o ID da organização (aparece na URL do painel da SignPath);
  - `SIGNPATH_PROJECT_SLUG` = `mandacaru`, ou o slug que eles criarem;
  - `SIGNPATH_SIGNING_POLICY_SLUG` = `release-signing`, ou o do passo 2.4.

## 4. Primeira versão assinada

1. Crie a tag de versão como sempre (`vX.Y.Z`).
2. A CI pede duas assinaturas: primeiro do `Mandacaru.exe`, depois do instalador. Cada uma espera até 1 hora pela sua aprovação no painel da SignPath (chega um e-mail).
3. Baixe o instalador do release e confira em Propriedades → Assinaturas Digitais: deve aparecer "SignPath Foundation".
4. Instale numa máquina com o Controle Inteligente de Aplicativos ligado. Depois, desinstale pelo Windows: o desinstalador ainda não é assinado, e se ele for barrado, isso é o próximo ajuste.
