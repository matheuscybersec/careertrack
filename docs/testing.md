# Testes e limites

Suíte pytest com PostgreSQL real descartável/roles restritos, JWT criptográfico e provedor externo simulado. Não usa Supabase SQL remoto nem banco pessoal. Testes de dados são sintéticos; browser recebe cookie de fixture somente no processo isolado. Nenhum verificador falso é instalado no app de desenvolvimento/produção.

Jornadas Playwright: login visual/logout, CRUD, duplicatas, conflitos preservando entrada, marcos/timeline, arquivo, filtros/paginação, metas, exportações/privacidade, claro/escuro/sistema e sidebar/mobile. Axe avalia regras automáticas, sem declaração de conformidade. LibreOffice Calc headless valida CSV de ataque em XLSX sem células de fórmula; não é prova para todas as planilhas.

QA usa coverage, Ruff e scanners de dependências; o teste de escala mede100/1000/5000registros, paginação/duplicatas/indicadores/CSV e concorrência A/B. Medidas são do ambiente local e não SLA. Protocols/caminhos de erro/configuração externa têm lacunas; não excluir artificialmente para elevar percentuais.

Comandos no README. Requisitos completos incluem Node/Chromium/dependências Linux e LibreOffice; não converter ausência em skips silenciosos. Para usar instalações de navegador QA existentes, CAREERTRACK_PLAYWRIGHT_MODULE e PLAYWRIGHT_BROWSERS_PATH permitem caminhos do seu ambiente, sem valores pessoais versionados. Artefatos padrão em .test-artifacts, ignorados; CAREERTRACK_TEST_ARTIFACTS deve apontar pasta nova, nunca documentação histórica.

A validação da cópia pública é registrada no pacote de revisão de publicação externo; não se distribuem logs internos ou dumps de execução. Casos de indisponibilidade/rotação do provedor são simulados. Restauração é real apenas em DB descartável. Produção/TLS remoto/carga sustentada/leitor de tela continuam validações próprias, sem alegação de certificação.
