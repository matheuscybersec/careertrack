# Indicadores e denominadores

Universo: candidaturas da conta autenticada após filtros; data inclusiva filtra application_date. Dimensões combinam AND; múltiplos valores na mesma dimensão combinam OR. Análises incluem arquivadas por padrão e mostram essa escolha; lista operacional as exclui por padrão.

| Indicador | Definição |
| --- | --- |
| Ativos | Candidatado/Sem resposta/Em análise/Teste/RH/técnica/final/Oferta |
| Encerrados | Rejeitado/Desisti/Contratado; Banco de talentos separado |
| Resposta / teste / oferta | Respectivo marco verdadeiro dividido pelo total do universo |
| Entrevista | OR entre RH/técnica/final, uma contagem por candidatura, dividido pelo total |
| Contratação | Status Contratado dividido pelo total, sem inferir outros marcos |
| Resposta por plataforma | Respostas do grupo / candidaturas da mesma plataforma no universo |
| Meta | Total selecionado / meta própria; percentual pode exceder100%, barra limita100% |
| Ritmo | Total / max(1, dias inclusivos observados /7) |
| Estimativa | ceil(max(0,meta-total)/ritmo); sem ritmo: indisponível; atingida:0 |

Início observado é o filtro explícito ou a primeira candidatura; fim é o filtro limitado a hoje ou hoje, no fuso da conta. Projeção é aritmética, não previsão de contratação. O funil mostra marcos independentes e taxas sobre o total, não conversões consecutivas. Sem registros, percentuais0 e estados vazios.

Tempos médios: primeiro evento efetivo confiável de resposta/entrevista por candidatura menos a data da candidatura, em dias civis no fuso configurado. N elegível exibido separadamente. Não usar recorded_at como data efetiva; excluir ausentes, futuros, anteriores à candidatura e correções/import markers. Marcos sem data não entram na média. Distribuições por semana ISO/mês mostram períodos com registros.

Pendência vencida exige próxima ação com texto e prazo anterior a hoje, em candidatura não arquivada. Prazo hoje ou ação sem data não estão vencidos. Atividade usa created_at real e eventos registrados, sem fabricar passado. Agregações/CSV em memória têm limites de escala; não são promessa de SLA.
