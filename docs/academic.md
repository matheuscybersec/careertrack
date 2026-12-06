# Contexto acadêmico e portfólio

CareerTrack é um estudo de evolução de um tracker pessoal para aplicação web modular com isolamento por usuário. O material público demonstra requisitos, arquitetura, modelo, regras, interface e testes; não inclui o banco pessoal, documentos privados, prompts ou histórico de trabalho.

Rastreabilidade resumida:

| Requisito | Implementação | Verificação |
| --- | --- | --- |
| Identidade e isolamento | auth_provider/sessions/authorization, RLS e roles | authentication, identity, rls, privacy |
| CRUD/duplicatas/histórico | applications/application_web e UI | applications, workspace |
| Preferências/filtros/indicadores | campaign/campaign_web | campaign e jornadas browser |
| Exportação e privacidade | CSV/PrivacyService/ledger | campaign, privacy, Calc real |
| Integridade e recuperação | Alembic/constraints/MultiFernet | foundation, revision_history, recovery |
| Qualidade visual e operação | tokens/temas/sidebar/WSGI/config | Playwright, axe, readiness |

Não inventar avaliações externas, laudo, certificação de acessibilidade ou aceite institucional. Material teórico e entregas formais dependem do responsável acadêmico. Resultados de testes locais não equivalem a homologação em hospedagem pública. [Testes](testing.md) e [segurança](security.md) separam evidência automatizada de limitações operacionais.
