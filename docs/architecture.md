# Arquitetura

Monólito modular Flask/Jinja2. Controllers auth_web/application_web/campaign_web recebem a requisição; ApplicationService/CampaignService/PrivacyService executam regras. ApplicationRepository e OwnerScope delimitam modelos/owner. Database fornece transações SQLAlchemy; PostgreSQL aplica constraints e RLS/FORCE. Templates e JavaScript local não escolhem proprietário.

```mermaid
flowchart LR
  Browser[Navegador] --> Web[Flask / controllers]
  Web --> Services[Serviços de negócio]
  Services --> Owner[Authorization / OwnerScope]
  Owner --> Domain[(PostgreSQL: domínio + RLS)]
  Web --> Sessions[Store de sessões]
  Sessions --> Security[(Schema security / ct_session)]
  Web --> Auth[Supabase Auth / GitHub OAuth]
```

Identidade: JWT ES256/JWKS validado → subject estável → perfil/vínculo/preferências idempotentes. Cada transação de domínio estabelece contexto local verificado; commit/rollback o limpam. Perfis inativos/ledger de exclusão negam requests e reprovisionamento. Sessão opaca em cookie, tokens cifrados no servidor.

Atualizações exigem versão; status/marcos/eventos são atômicos. Duplicatas por casefold/espaços são alertas com confirmação, não unicidade proibitiva. Contratação não inventa oferta/entrevista anterior. Dashboard usa coorte por data da candidatura e N elegível para tempos, sem inferir datas de marcos antigos.

Não há API externa, Kanban, provedor adicional, cache global de métricas ou frontend SPA. Interfaces usam os mesmos serviços testados. [Modelo](data-model.md), [segurança](security.md), [métricas](metrics.md).
