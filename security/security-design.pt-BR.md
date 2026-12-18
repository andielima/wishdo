# WishDo: Documento de Segurança (Security Design)

[English version](security-design.md)

| | |
|---|---|
| **Autora** | Andie Lima |
| **Versão** | 0.4 (rascunho) |
| **Última atualização** | 18/12/2026 |
| **Escopo** | Contas, sincronização e listas compartilhadas (versão 1) |

## Sumário

1. [Objetivo e escopo](#1-objetivo-e-escopo)
2. [Inventário e classificação de dados](#2-inventário-e-classificação-de-dados)
3. [Modelo de controle de acesso](#3-modelo-de-controle-de-acesso)
4. [Convites e links de compartilhamento](#4-convites-e-links-de-compartilhamento)
5. [Modelo de ameaças STRIDE](#5-modelo-de-ameaças-stride)
6. [Casos de teste de controle de acesso](#6-casos-de-teste-de-controle-de-acesso)
7. [Referências](#7-referências)

---

## 1. Objetivo e escopo

Hoje o WishDo guarda as listas apenas no aparelho (localStorage). A versão 1 adiciona login, sincronização entre dispositivos e listas compartilhadas, o que leva os dados para um servidor e cria novos riscos.

Este documento define as decisões de segurança **antes da implementação** (security by design), para que as regras de acesso sejam projetadas, documentadas e testáveis desde o início.

**Fora do escopo desta versão:** anúncios (AdMob), compras no app e recursos Premium.

---

## 2. Inventário e classificação de dados

### 2.1 Níveis de classificação

| Nível | Definição |
|---|---|
| **Alto** | Identifica a pessoa ou concede acesso. Vazamento causa dano direto. |
| **Médio** | Conteúdo pessoal que pode revelar hábitos, planos ou relações. |

Todo dado coletado foi avaliado pelo critério de **necessidade** (minimização, LGPD art. 6º, III).

### 2.2 Inventário

| Entidade | Atributos | Nível | Justificativa |
|---|---|---|---|
| Usuária (`user`) | e-mail, nome, provedor de login, data de criação, foto de perfil (opcional) | Alto | Dado pessoal identificável |
| Lista (`list`) | título, seção, ícone, tema, fixada, visibilidade (pública/privada), dona | Médio | Títulos podem revelar saúde, planos ou rotina |
| Item (`item`) | texto, nota, concluído, data de conclusão, posição | Médio | Mesmo motivo das listas |
| Participante (`member`) | usuária, lista, papel | Médio | Revela relações entre pessoas |
| Convite (`invite`) | hash do token, lista, papel, validade, uso | Alto | Concede acesso, equivale a uma credencial |

**Planejado para versões futuras (Premium):** lembretes e estatísticas. Serão classificados quando forem especificados.

### 2.3 Controles para a foto de perfil

- Envio opcional; sem foto, é exibido um avatar com a inicial do nome.
- Remoção de metadados EXIF (localização GPS, modelo do aparelho, data) antes do armazenamento.
- Aceite apenas de formatos de imagem, com tamanho máximo definido (validação de upload).
- Visível apenas para participantes de listas em comum.
- Exclusão definitiva junto com a conta.

### 2.4 Tokens de convite

O banco armazena apenas o **hash** do token, nunca o token em si. Em caso de vazamento do banco, os convites ativos não podem ser usados. Detalhes na seção 4.

---

## 3. Modelo de controle de acesso

O modelo segue o **princípio do menor privilégio**: cada participante recebe somente as permissões necessárias para sua função.

### 3.1 Papéis

| Papel | Descrição |
|---|---|
| **Dona** (`owner`) | Criadora da lista. Controle total. |
| **Editora** (`editor`) | Vê, marca, adiciona, edita e exclui itens. |
| **Pode marcar** (`checker`) | Vê e marca itens. Exige conta e aprovação da dona. |
| **Visitante** (`viewer`) | Somente leitura. Em listas públicas, dispensa conta. |

### 3.2 Matriz de permissões

| Ação | Dona | Editora | Pode marcar | Visitante |
|---|:-:|:-:|:-:|:-:|
| Ver a lista | ✓ | ✓ | ✓ | ✓ |
| Marcar ou desmarcar itens | ✓ | ✓ | ✓ | ✗ |
| Adicionar, editar ou excluir itens e notas | ✓ | ✓ | ✗ | ✗ |
| Desmarcar tudo / limpar concluídos | ✓ | ✓ | ✗ | ✗ |
| Alterar nome, ícone ou tema da lista | ✓ | ✗ | ✗ | ✗ |
| Convidar participantes | ✓ | ✗ | ✗ | ✗ |
| Alterar papel ou remover participantes | ✓ | ✗ | ✗ | ✗ |
| Alterar visibilidade (pública/privada) | ✓ | ✗ | ✗ | ✗ |
| Gerar novo link (invalida o anterior) | ✓ | ✗ | ✗ | ✗ |
| Excluir a lista | ✓ | ✗ | ✗ | ✗ |
| Sair da lista | ✗ | ✓ | ✓ | ✓ |

### 3.3 Visibilidade

- **Privada (padrão):** acesso somente para participantes autenticados que aceitaram um convite. Toda lista nova é criada como privada (privacidade por padrão, LGPD art. 46).
- **Pública:** qualquer pessoa com o link tem papel de visitante. Para marcar itens, é necessário ter conta e aprovação da dona.
- Ao tornar uma lista pública, o app exibe um aviso explícito: *"qualquer pessoa com o link poderá ver esta lista"*.

### 3.4 Decisões de projeto

| ID | Decisão | Justificativa |
|---|---|---|
| DEC-01 | Permissões dependem apenas do papel; o plano (Free/Premium) limita apenas quantidades. | Misturar cobrança e autorização aumenta a complexidade das regras e o risco de falhas. Permite que uma pessoa Free edite a lista de uma pessoa Premium. |
| DEC-02 | Ninguém é adicionado a uma lista sem aceitar o convite. | Evita inclusão forçada em listas ofensivas ou de spam e garante consentimento. |
| DEC-03 | Somente a dona convida participantes. | A dona mantém controle sobre quem tem acesso. |
| DEC-04 | Convites são feitos por link, sem busca por e-mail. | Impede a enumeração de usuários (descobrir quem tem conta a partir de um e-mail). |
| DEC-05 | Toda autorização é verificada no servidor (Row Level Security). | O app pode ser modificado pelo atacante. Mitiga A01: Broken Access Control (OWASP Top 10). |
| DEC-12 | Sucessão de dona: quando a dona sai da lista ou exclui a conta, a posse passa para a editora mais antiga; sem editoras, para quem "pode marcar" mais antigo. Se restarem apenas visitantes (ou ninguém), a lista é excluída. A dona também pode transferir a posse manualmente, por uma opção discreta no menu da lista. | Evita que listas compartilhadas sejam apagadas com a conta de uma pessoa. Visitantes nunca herdam a posse, pois isso daria controle total a quem não tinha permissão de alterar nada (elevação de privilégio). |

---

## 4. Convites e links de compartilhamento

### 4.1 Fluxo do convite (lista privada)

1. A dona gera um convite e escolhe o papel: editora, pode marcar ou visitante.
2. O servidor gera um token aleatório com gerador criptograficamente seguro (mínimo de 32 bytes) e armazena apenas o hash SHA-256, o papel, a lista e a validade.
3. A dona envia o link (`/convite#<token>`). O token fica após o `#` (fragmento), que o navegador não envia ao servidor nem a outros sites, evitando que apareça em logs ou no cabeçalho Referer.
4. A pessoa abre o link. Se não estiver logada, faz login primeiro.
5. O app envia o token ao servidor, que confere hash, validade, uso e revogação. Se válido, cria a participação com o papel **registrado no convite** e marca o convite como usado.

### 4.2 Lista pública

- A lista pública tem um link de visualização próprio, separado dos convites.
- Quem abre o link recebe o papel de visitante.
- Uma pessoa logada pode pedir para marcar itens; o pedido só vale após aprovação da dona.
- A dona pode gerar um novo link a qualquer momento, invalidando o anterior.

### 4.3 Decisões de projeto

| ID | Decisão | Justificativa |
|---|---|---|
| DEC-06 | Convites expiram em 3 dias. | Links esquecidos em conversas antigas deixam de funcionar. |
| DEC-07 | Convites de lista privada são de uso único. | Um link encaminhado a terceiros não dá acesso a mais ninguém. |
| DEC-08 | O papel é definido pelo convite no servidor. | Quem recebe não consegue se promover alterando o link ou a requisição. |
| DEC-09 | A dona pode revogar convites não usados. | Corrige envios para a pessoa errada. |
| DEC-10 | A remoção de participante tem efeito imediato. | O acesso é negado na próxima requisição, mesmo com o app aberto. |
| DEC-11 | Tentativas de aceitar convite têm limite de taxa. | Dificulta ataques de força bruta contra tokens. |

---

## 5. Modelo de ameaças STRIDE

| Categoria | Ameaça | Exemplo no WishDo | Mitigação |
|---|---|---|---|
| **S**poofing (falsificação de identidade) | Alguém se passa por outra usuária | Sessão roubada; login com senha vazada | Login com Google e Apple (OAuth); e-mail verificado; sessões com expiração |
| **T**ampering (adulteração) | Alteração de dados sem permissão | Visitante marca itens; vandalismo em lista pública | RLS por papel (DEC-05); marcar em lista pública exige aprovação |
| **R**epudiation (repúdio) | Negar uma ação realizada | "Não fui eu que apaguei o item" | Registrar quem e quando criou ou alterou cada item (`created_by`, `updated_by`, `updated_at`) |
| **I**nformation disclosure (vazamento) | Acesso a dados de terceiros | IDOR; link vazado; GPS na foto; token em logs | RLS; uso único e validade; remoção de EXIF; hash do token; token no fragmento `#` |
| **D**enial of service (negação de serviço) | Esgotar recursos | Criar milhares de itens ou convites; upload gigante | Limites de taxa e de tamanho; limites de quantidade por plano |
| **E**levation of privilege (elevação de privilégio) | Ganhar mais permissão do que tem | Editora altera o próprio papel para dona; XSS em item compartilhado | Só a dona altera papéis (RLS); texto de itens exibido sempre como texto, nunca como HTML; Content Security Policy |

### 5.1 Atenção: XSS armazenado

Hoje, o texto de um item só aparece para quem o escreveu. Com listas compartilhadas, um item escrito por uma pessoa é exibido no aparelho de outra. Se o texto contiver código (ex.: `<img src=x onerror=...>`) e o app o inserir como HTML, o código roda no aparelho da outra pessoa e pode roubar a sessão dela (**XSS armazenado**).

**Controles:** inserir conteúdo com `textContent` (nunca `innerHTML`) e configurar uma Content Security Policy que bloqueie scripts inline.

---

## 6. Casos de teste de controle de acesso

Cada ✗ da matriz de permissões e cada decisão sobre convites gera um caso de teste. Os testes devem ser executados também por requisição direta à API, sem passar pela interface do app. 

| ID | Papel | Tentativa | Resultado esperado |
|---|---|---|---|
| AC-01 | Visitante | Marcar um item | Negado |
| AC-02 | Pode marcar | Adicionar um item | Negado |
| AC-03 | Editora | Convidar um participante | Negado |
| AC-04 | Editora | Excluir a lista | Negado |
| AC-05 | Qualquer usuária | Acessar uma lista alterando o ID na requisição (IDOR) | Negado |
| AC-06 | Participante removida | Acessar a lista após a remoção | Negado |
| AC-07 | Sem conta | Acessar uma lista privada pelo link | Negado |
| INV-01 | Qualquer usuária | Usar um convite expirado | Negado |
| INV-02 | Qualquer usuária | Usar um convite já usado | Negado |
| INV-03 | Qualquer usuária | Usar um convite revogado | Negado |
| INV-04 | Convidada | Alterar o papel na requisição de aceite | Papel do convite mantido |
| INV-05 | Qualquer usuária | Testar muitos tokens em sequência | Bloqueado pelo limite de taxa |
| OWN-01 | Dona | Sair de uma lista que tem editora | Editora mais antiga vira dona |
| OWN-02 | Dona | Sair de uma lista que só tem visitantes | Lista excluída; nenhum visitante vira dono |
| OWN-03 | Qualquer participante | Alterar o próprio papel para `owner` | Negado |
| XSS-01 | Editora | Salvar `<img src=x onerror=alert(1)>` como item | Exibido como texto, sem executar |

---

## 7. Referências

- OWASP Top 10 (2021): A01 Broken Access Control, A03 Injection (XSS)
- Microsoft: STRIDE threat model
- OWASP MASVS (Mobile Application Security Verification Standard)
- Lei Geral de Proteção de Dados (Lei nº 13.709/2018), arts. 6º e 46
- Supabase: Row Level Security
