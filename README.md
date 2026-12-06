# CareerTrack

![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=flat) ![Flask 3.1](https://img.shields.io/badge/Flask-3.1-555555?style=flat) ![PostgreSQL 16+](https://img.shields.io/badge/PostgreSQL-16%2B-4169E1?style=flat) [![MIT](https://img.shields.io/badge/License-MIT-6941C6?style=flat)](LICENSE)

**Versão inicial: v2.0.0-rc.1**

**Acesse:** [CareerTrack online](https://careertrack-matheuscybersec.onrender.com) — demonstração acadêmica em Render Free/Supabase Free. O primeiro acesso após inatividade pode levar cerca de um minuto. Utilize registros fictícios durante a avaliação.

Organize candidaturas profissionais, acompanhe oportunidades e visualize indicadores sem misturar dados entre contas. Projeto de portfólio e estudo acadêmico com Flask e PostgreSQL.

![Candidaturas com registros fictícios](docs/images/applications-light.png)

## Funcionalidades

- Login GitHub via Supabase Auth, sessões protegidas e dados privados por conta.
- Cadastro rápido, edição, duplicatas com confirmação, arquivamento e exclusão.
- Status, marcos históricos e timeline, com controle de versão contra sobrescritas.
- Pesquisa, filtros combinados, paginação, próximas ações e pendências vencidas.
- Metas, preferências, dashboard e análises com denominadores explícitos.
- CSV protegido contra Formula Injection, portabilidade JSON e solicitação de exclusão.
- Temas claro/escuro/sistema, sidebar recolhível e layout responsivo.

![Dashboard com dados sintéticos](docs/images/dashboard-dark.png)

As capturas são de Chromium real, com fixtures sintéticas. Não representam registros pessoais ou indicadores reais de uma conta de produção.

## Stack e arquitetura

Python 3.12+, Flask/Jinja2, HTML/CSS/JavaScript local, SQLAlchemy/Alembic, PostgreSQL e psycopg. Supabase Auth com OAuth GitHub/PKCE, JWT ES256/JWKS e cryptography para sessões/backups. Sem React ou dependência de CDN. QA: pytest, coverage, Playwright/axe e LibreOffice Calc.

Monólito modular: controllers → services → repository/OwnerScope → PostgreSQL com RLS. Sessões e credenciais de domínio usam papéis SQL separados. Consulte [arquitetura](docs/architecture.md), [métricas](docs/metrics.md) e [modelo de dados](docs/data-model.md).

## Instalação

Requisitos: Linux x86_64 compatível com os binários de teste do pgserver, Python 3.12+, Node 24 e acesso ao registry de pacotes. LibreOffice Calc e bibliotecas do Chromium são necessários para a suíte completa.

Na raiz do clone:

```bash
bash scripts/setup_local.sh
```

O script cria `.venv-v2`, instala versões fixadas, ferramentas Node e Chromium em `private/playwright`. Se npm estiver ausente, usa bootstrap local com integridade verificada. Em Linux mínimo, instale também dependências do navegador com `npx playwright install-deps chromium`. A instalação não cria cloud nem importa dados pessoais. Locks foram validados em Linux/Python 3.12; não são promessa de compatibilidade universal.

## Configuração e execução local

```bash
cp -n .env.example .env
chmod 600 .env
```

Edite apenas o `.env` ignorado: use seu próprio projeto Supabase Auth e chave **publishable**, issuer/JWKS correspondentes, algoritmo ES256 e callback `http://127.0.0.1:5000/auth/callback`. No Supabase configure o provedor GitHub e a allowlist desse callback; o Client Secret do GitHub fica no provedor, não no Flask. Não envie segredos a issues ou logs.

Gere os segredos locais sem imprimi-los, após copiar o exemplo:

```bash
.venv-v2/bin/python - <<'PYKEY'
from pathlib import Path
from secrets import token_urlsafe
from cryptography.fernet import Fernet
p = Path('.env')
s = p.read_text()
s = s.replace('REPLACE_WITH_RANDOM_SECRET_AT_LEAST_32_CHARACTERS', token_urlsafe(48))
s = s.replace('REPLACE_WITH_LOCALLY_GENERATED_FERNET_KEY', Fernet.generate_key().decode())
p.write_text(s)
p.chmod(0o600)
PYKEY
.venv-v2/bin/python scripts/run_auth_local.py start
```

Abra **http://127.0.0.1:5000** e faça pessoalmente o login. O runner substitui URLs de domínio/sessão por seu PostgreSQL **local**, prepara papéis/migrações/grants e preserva o armazenamento privado entre reinícios. Não precisa de senha do PostgreSQL remoto, service role ou JWT shared secret. O primeiro login depende da configuração do seu provedor; a suíte automatizada funciona com Auth simulado.

Em outro terminal, na mesma pasta:

```bash
.venv-v2/bin/python scripts/run_auth_local.py status
.venv-v2/bin/python scripts/run_auth_local.py stop
```

`start` fica em primeiro plano; Ctrl+C também encerra. Não iniciar segunda instância na mesma porta. Chaves e dados mínimos ficam em `.env`/`private`, ignorados. O socket Unix é temporário por limite de tamanho do PostgreSQL; a instalação e PGDATA são locais permanentes. **Este runner de homologação não é servidor de produção.**

## Testes

**Homologação local: 364 testes aprovados**, sem falhas ou skips. Cobertura Python da baseline homologada: **89,97% combinada**, **92,44% das linhas** e **81,83% dos ramos**. Esses resultados vêm de QA local: PostgreSQL descartável real, dados sintéticos, provedor Auth simulado e jornadas Chromium/Calc. A cópia pública também passou nos 364 testes. Não são status de CI no GitHub, certificação ou resultados de produção.

```bash
.venv-v2/bin/python -m coverage run -m pytest -q
.venv-v2/bin/python -m coverage report
.venv-v2/bin/python -m ruff check src tests scripts migrations wsgi.py gunicorn.conf.py
.venv-v2/bin/python -m ruff format --check src tests scripts migrations wsgi.py gunicorn.conf.py
```

Os testes criam PostgreSQL descartável com papéis reais e dados sintéticos. Provedor Auth/JWKS são doubles explícitos; nenhum teste exige dados pessoais ou acesso SQL remoto. Os testes integrados usam navegador real e o ensaio de CSV usa Calc real. Ausência de ferramentas deve ser corrigida, não mascarada com skips. Artefatos novos ficam apenas em `.test-artifacts`, não nas imagens públicas. Ver [testes e limites](docs/testing.md).

## Migrações

As seis revisões Alembic versionadas são imutáveis. O runner faz a preparação local; para um PostgreSQL de desenvolvimento próprio, siga [migrações e papéis](docs/migrations.md). Credencial de migração é offline e separada do web. Não execute revisões remotamente sem revisão, backup e autorização. Nenhum banco ou dump acompanha o código.

## Segurança e privacidade

OwnerScope/RLS, identidade transacional verificada, papéis restritos, CSRF/origem, cookies HttpOnly/SameSite, sessões cifradas, CSP sem scripts inline e controle de versão. CSV não exporta tokens ou campos de proveniência. Contexto SQL não protege credencial/servidor integralmente comprometidos; JWT externo pode continuar válido após logout, mas sessão local revogada é negada.

Notas/salários não possuem cifragem de campo; não há promessa de banco/disco integralmente cifrado. Exclusão local bloqueia a conta e remove negócio; identidade externa pode permanecer pendente de operação administrativa. Não teste apagando sua conta real. [Segurança](docs/security.md), [privacidade](docs/privacy.md) e [recuperação sintética](docs/recovery.md) detalham limites. Não há certificação jurídica, de acessibilidade ou prontidão irrestrita de produção.

## Roadmap

- Implementado: núcleo de candidaturas, indicadores, temas, isolamento e testes locais.
- Escopo funcional congelado para a entrega acadêmica; avaliação humana e verificação operacional da hospedagem seguem documentadas.
- Hospedagem acadêmica disponível no endereço acima; não há importação de dados pessoais ou novas integrações nesta entrega.

A hospedagem usa WSGI/Gunicorn, PostgreSQL com TLS e sessões persistidas no banco. Deploys são manuais. Health checks, login/logout pessoal, CRUD, dashboard, filtros, CSV e persistência após reinicialização foram verificados com registros fictícios. O teste pela interface com duas contas reais permanece pendente; o isolamento SQL A/B foi homologado separadamente. Consulte [operações](docs/operations.md). A documentação acadêmica descreve o que foi realmente construído, sem inventar avaliações: [contexto acadêmico](docs/academic.md).

## Licença

[MIT](LICENSE). Componentes de terceiros mantêm suas licenças próprias; veja [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES.md).
