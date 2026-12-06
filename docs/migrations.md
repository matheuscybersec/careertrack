# Migrações e papéis

Para o ambiente local do README, run_auth_local.py prepara PostgreSQL privado, roles, Alembic head e grant_roles. Não precisa de SQL remoto. A suíte repete o processo em clusters descartáveis; não usar arquivo pessoal em testes.

Revisões canônicas:0001fundação,0002integridade legada,0003identidade,0004sessões,0005RLS/FORCE,0006ledger. Não editar revisões existentes. Um PostgreSQL próprio exige operador preparar roles e ownership antes de0005; policies referenciam esses nomes. Nunca dar owner/BYPASS ao runtime para contornar erro.

| Papel | Capacidade |
| --- | --- |
| ct_migrator | Owner offline de schema/migrações/grants |
| ct_runtime | DML próprio sob RLS; perfil/vínculo/ledger com grants de colunas mínimos |
| ct_session | Somente tabelas técnicas de segurança, sem domínio |
| ct_importer | Importação sintética administrativa, sem sessões/exclusão |
| ct_backup | SELECT offline de domínio, sem tokens |
| ct_restore | DML offline de domínio no destino, sem DDL/tokens |
| ct_privacy_admin | Confirmação restrita de ledger e remoção de perfil pendente |

Após configurar uma URL LOCAL própria de migração no processo offline:

```bash
.venv-v2/bin/python -m alembic upgrade head
```

Operador deve reaplicar careertrack.roles.grant_roles usando sua conexão de manutenção. Não colocar URL de migração no web. Confirmar head0006, ENABLE/FORCE nas seis tabelas e grants reais. PostgreSQL não comprova JWT: identidade verificada vem do back-end, nunca de campo owner no browser.

Downgrades com vínculos/sessões/ledger podem ser recusados para preservar dados. Preferir rollback de código compatível; DB recovery exige backup e ledger mais recente. Nenhum comando deste guia autoriza migração remota ou pessoal. [Operações](operations.md), [recuperação](recovery.md).

## PostgreSQL gerenciado

Alembic aceita `CAREERTRACK_ALEMBIC_VERSION_SCHEMA=careertrack_meta` no processo offline; o padrão local continua `public`. O schema de metadata deve existir e pertencer ao migrator. Reaplicar `grant_roles(connection, version_schema="careertrack_meta")`. O web não recebe essa credencial nem executa migrações ao iniciar. Revisões0001–0006 permanecem inalteradas; não repetir migrações já aplicadas.

Em ambientes gerenciados, executar REVOKEs como proprietário dos schemas privados; não conceder BYPASSRLS/admin aos consumidores para contornar incompatibilidades. Revogar schema/tabelas/sequências/funções de PUBLIC e papéis de APIs automáticas, sem alterar os schemas gerenciados do provedor.

Funções futuras exigem CREATE e REVOKE explícito de EXECUTE de PUBLIC/papéis indevidos na MESMA transação, antes do COMMIT. REVOKE de default ACL por schema não elimina o default global de EXECUTE. Conceder execução apenas à capacidade aprovada e validar ACL; não alterar defaults globais silenciosamente nem editar revisões anteriores.
