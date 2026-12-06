# Operações e preparação de hospedagem

Desenvolvimento local usa o runner privado do README. Não executar servidor Flask de desenvolvimento na Internet. Implantação acadêmica usa o procedimento abaixo; a URL só será registrada após verificação efetiva.

Preparação futura: wsgi:app exige CAREERTRACK_ENV=production/AUTH_ENABLED=1 e configuração protegida. Gunicorn27, sem preload/access query logs; cookie Secure/HSTS somente HTTPS. Build de produção: instalar requirements-production.txt e pacote local. Não instalar ferramentas QA/pgserver no web hospedado. Antes de iniciar produção, resolver todas as pendências abaixo.

- URL final e callback HTTPS exato no Supabase, issuer/audience/JWKS/ES256/PKCE preservados.
- Segredos/chaves estáveis por ambiente, fora do Git e de logs, sem migrator/admin no web.
- PostgreSQL suportado, roles restritos, TLS verify-full+CA, revisão de direct/session pooler e limite de conexões. Nenhuma SQL remota executada por este repositório.
- Ingress/proxy trust explícito para HTTPS; não usar wildcard de forwarded IPs sem garantia de ingresso único. Revisar logs da plataforma para não armazenar query do callback.
- Backup cifrado externo/ledger/restore e rollback ensaiados antes de migração; CLI atual continua sintética, sem desativar suas guardas.
- Cotas e faturamento verificados antes de contratar host. Render/Supabase Free são candidatos condicionais; não constituem garantia de disponibilidade/custo ou backup.
- CI proposta em .github/workflows usa permissões mínimas e actions fixadas; não exige secrets remotos e testa DB descartável. Rever quotas/ativação antes do primeiro push. A execução inicial da distribuição pública foi verificada no GitHub; evidências locais e CI não substituem homologação hospedada.
- Testes pós-deploy: live/ready/TLS/cookies, login/logout pessoal, A/B/RLS, versão/CRUD, indicadores/exportação, restart/cold start/logs e limites com dados sintéticos. Sem apagar conta real.

Endpoints: /health/live não expõe dados; /health/ready valida conexão e roles. Falha deve bloquear tráfego; readiness local não prova acesso TLS remoto. Rollback de código compatível primeiro; não usar downgrade destrutivo de ledger/sessões. Publicação e implantação são decisões separadas.

## Implantação acadêmica no Render Free

Use apenas Web Service Free, sem disco, sem banco Render, sem cartão/add-ons. Confirme também plano/cotas do workspace e ausência de cobrança automática. Ao exceder cotas sem método de pagamento, o Render pode suspender o serviço/build. O Free dorme após inatividade e não oferece SLA; abra a aplicação antes da avaliação.

- Repositório sanitizado, branch `main`; Python pela `.python-version` (último patch3.12).
- Build: `pip install -r requirements-production.txt && pip install . --no-deps`.
- Start: `gunicorn -c gunicorn.conf.py --access-logfile /dev/null --access-logformat '%(m)s %(s)s' wsgi:app`.
- Health check: `/health/ready`; desativar auto deploy durante homologação.
- `CAREERTRACK_ENV=production`, `CAREERTRACK_AUTH_ENABLED=1`.
- URLs distintas runtime/session no Session Pooler5432, com usuário de papel e sufixo do projeto; `sslmode=verify-full` e `sslrootcert=/etc/secrets/supabase-ca.crt`.
- CA como Secret File `supabase-ca.crt`. Não enviar postgres/migrator/importer/backup/restore/privacy, chave de backup ou configuração administrativa ao web.
- Secret key e Fernet novos, estáveis entre releases, somente no ambiente privado Render; issuer/JWKS/audience/ES256/publishable do próprio projeto Auth.
- Callback exato `https://HOST_CONFIRMADO/auth/callback`; adicionar redirect no Supabase preservando `http://127.0.0.1:5000/auth/callback`. Não mudar GitHub Client Secret/signing keys.
- `CAREERTRACK_PROXY_IPS` deve refletir o ingress confiável. Render não expõe diretamente a porta do processo à Internet. Se usar wildcard em um serviço acessível somente por esse ingress, registrar essa condição e testar HTTPS/headers; não aplicar a servidores expostos diretamente.
- Access logs Gunicorn permanecem desligados; revisar também logs da plataforma antes de OAuth. Nunca copiar URLs de callback, tokens/cookies ou variáveis privadas a relatórios.

Após deploy, verificar live/ready, HTTP→HTTPS, cookies Secure/HttpOnly/SameSite, CSP/CSRF, login/logout pessoal, CRUD/filtros/dashboard/CSV, isolamento A/B e persistência após restart. Apenas registros fictícios; nunca criar um bypass de autenticação para testar produção. Se indisponibilidade/segredo/custo surgir, interromper e manter diagnóstico sanitizado.

Fontes: [Render Free](https://render.com/docs/free), [TLS](https://render.com/docs/tls), [segredos](https://render.com/docs/configure-environment-variables), [porta privada do processo](https://render.com/docs/web-services#port-binding). Backup/restore17 com massa sintética foi homologado separadamente; a CLI deste repositório mantém suas guardas locais. Operação de backup real, custódia externa/retention/RPO/RTO continuam responsabilidades do operador.

## Estado da demonstração — 06/12/2026

URL efetiva: https://careertrack-matheuscybersec.onrender.com. Web Service Free, Virginia, workspace Hobby sem cartão e sem cobranças pendentes na criação. `/health/live` e `/health/ready` retornaram200, HTTP redirecionou301 a HTTPS, HSTS/CSP/nosniff/no-store presentes; origem externa/sem CSRF recusada403, rota privada anônima401. Cookie de início OAuth com Secure/HttpOnly/SameSite=Lax. Header X-Forwarded-Proto forjado não removeu HSTS no ingresso HTTPS.

Callback público exato configurado, preservando o callback local. Login pessoal GitHub e logout, CRUD/status/timeline, pesquisa e filtro positivo/negativo, dashboard com contagens conhecidas, CSV (uma linha sintética/31colunas), arquivamento/exclusão e persistência de sessão/dados após restart e novo deploy passaram. A fixture foi removida e a rota privada recusou acesso após logout. Duas contas reais pela interface não foram testadas por indisponibilidade da segunda conta; o isolamento SQL A/B permanece comprovado na etapa anterior. Evidências locais anteriores de364testes/89,97% continuam tendo escopo local;8testes pertinentes foram executados na adaptação da distribuição, sem repetir suíte/benchmarks/recuperação.

Access logs do host foram identificados na homologação e fechados explicitamente via arquivo/comando Gunicorn. O formato defensivo inclui somente método/status, sem URL/query/cookies/headers. Um restart pode reutilizar o comando do deploy anterior: para aplicar mudança de Start Command, realizar novo deploy e conferir o comando efetivo nos logs.

A correção de logging foi implantada e conferida no comando efetivo do processo: descarte em `/dev/null` e formato sem URL/query/headers. A regressão direcionada do Gunicorn passou. Nos logs visíveis do deploy corrigido, após as jornadas, não foram encontradas linhas brutas de requests ou padrões de authorization code/cookie/URL de banco. Isso não substitui auditoria integral dos logs do provedor. Nenhuma suíte completa, benchmark ou recuperação foi repetida. O Free tem cold start e limites; esta demonstração acadêmica não promete SLA.
