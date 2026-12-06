# Privacidade — descrição técnica preliminar

Dados de negócio: empresa/cargo/status/marcos/datas, links e campos opcionais como notas/salário/contatos em texto livre; preferências/meta; nome opcional e vínculo técnico mínimo. Não há senha própria, CPF, currículo/anexos ou e-mail de negócio copiado pelo app. Evite informações sensíveis ou desnecessárias de terceiros.

Dados são privados por conta. Portabilidade JSON própria omite tokens/vínculos/fingerprints e inclui eventos. Arquivar preserva, excluir candidatura remove eventos em cascata. Solicitação de exclusão exige confirmação e login recente de até5min; apaga dados ativos, limpa nome/preferências, bloqueia domínio/reprovisionamento e revoga sessões locais.

Identidade no Supabase é operação separada, pendente de conclusão administrativa. Nenhuma API Admin é chamada automaticamente. Confirmação offline restrita registra apenas atestado mínimo após operador verificar exclusão externa; o atestado não é prova remota independente. Não teste com sua conta real. Se store de sessão falhar, ledger/pending já bloqueia o domínio e operador deve repetir a revogação.

Sessões idle30min/absoluta8h e login10min; limpeza oportunista não equivale a job com SLA. Política preliminar: logs sanitizados7d, backups até30d, ledger de recuperação recente24h e tombstone mínimo até expirar backups anteriores. Operador precisa implementar/revisar a rotina; prazos não são automaticamente garantidos.

GitHub/Supabase tratam autenticação conforme seus próprios termos. Esta documentação não declara conformidade jurídica integral. Antes de uso público com terceiros, definir controlador/canal, base de tratamento, fornecedores/transferências, retenção e processo de atendimento; nenhuma identidade ou contato pessoal é publicado aqui.
