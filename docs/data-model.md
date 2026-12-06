# Modelo de dados

| Schema/tabela | Papel funcional | Integridade |
| --- | --- | --- |
| careertrack.app_users | Perfil próprio, estado e nome opcional | UUID estável, active/blocked/deletion_pending |
| careertrack.identity_bindings | Vínculo issuer/subject verificado | PK/FK de perfil, unicidade externa, identidade imutável |
| careertrack.applications | Dados da candidatura, versão, marcos e ação | Owner obrigatório, domínios/salários/tamanhos validados |
| careertrack.application_events | Eventos com data efetiva e de registro distintas | FK composta candidatura+owner, cascata |
| careertrack.user_preferences | Meta/fuso/idioma | Perfil próprio, meta1–10000 |
| careertrack.deletion_requests | Ledger mínimo contra ressurreição | Sem FK de perfil; pending/external_confirmed |
| careertrack_security.login_transactions | PKCE/one-use | Handle hash, payload cifrado, expiração |
| careertrack_security.server_sessions | Sessões locais | SID hash, payload cifrado, idle/absoluta/revogação |
| careertrack_security.auth_rate_limits | Contadores temporais | Chave HMAC e janela; sem IP em claro |

Seis tabelas de domínio com ENABLE/FORCE RLS; armazenamento técnico separado por ct_session, sem acesso ao domínio. Owner/identidade/datas de criação não são transferíveis por edição. Opcional ausente permanece NULL; flags históricas independentes não criam entrevistas fictícias.

DDL canônico em migrations/versions/0001–0006. Não alterar revisões retroativamente; criar nova revisão para mudanças futuras. O repositório não contém registros, exportações, dumps ou schema do provedor remoto. [Migrações e roles](migrations.md).
