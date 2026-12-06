# Operações e preparação de hospedagem

Desenvolvimento local usa o runner privado do README. Não executar servidor Flask de desenvolvimento na Internet. Sem deploy automático ou URL pública nesta distribuição.

Preparação futura: wsgi:app exige CAREERTRACK_ENV=production/AUTH_ENABLED=1 e configuração protegida. Gunicorn27, sem preload/access query logs; cookie Secure/HSTS somente HTTPS. Build de produção: instalar requirements-production.txt e pacote local. Não instalar ferramentas QA/pgserver no web hospedado. Antes de iniciar produção, resolver todas as pendências abaixo.

- URL final e callback HTTPS exato no Supabase, issuer/audience/JWKS/ES256/PKCE preservados.
- Segredos/chaves estáveis por ambiente, fora do Git e de logs, sem migrator/admin no web.
- PostgreSQL suportado, roles restritos, TLS verify-full+CA, revisão de direct/session pooler e limite de conexões. Nenhuma SQL remota executada por este repositório.
- Ingress/proxy trust explícito para HTTPS; não usar wildcard de forwarded IPs sem garantia de ingresso único. Revisar logs da plataforma para não armazenar query do callback.
- Backup cifrado externo/ledger/restore e rollback ensaiados antes de migração; CLI atual continua sintética, sem desativar suas guardas.
- Cotas e faturamento verificados antes de contratar host. Render/Supabase Free são candidatos condicionais; não constituem garantia de disponibilidade/custo ou backup.
- CI proposta em .github/workflows usa permissões mínimas e actions fixadas; não exige secrets remotos e testa DB descartável. Rever quotas/ativação antes do primeiro push. Não foi executada no GitHub nesta preparação.
- Testes pós-deploy: live/ready/TLS/cookies, login/logout pessoal, A/B/RLS, versão/CRUD, indicadores/exportação, restart/cold start/logs e limites com dados sintéticos. Sem apagar conta real.

Endpoints: /health/live não expõe dados; /health/ready valida conexão e roles. Falha deve bloquear tráfego; readiness local não prova acesso TLS remoto. Rollback de código compatível primeiro; não usar downgrade destrutivo de ledger/sessões. Publicação e implantação são decisões separadas.
