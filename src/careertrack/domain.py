"""Controlled domains shared by validation and the physical model."""

STATUSES = (
    "Candidatado",
    "Sem resposta",
    "Em análise",
    "Teste",
    "Entrevista RH",
    "Entrevista técnica",
    "Entrevista final",
    "Banco de talentos",
    "Rejeitado",
    "Desisti",
    "Oferta",
    "Contratado",
)
# Compatibility field: mixes career stage, operational tier and leadership labels.
# Categories stay documented; no automatic conversion between these concepts.
LEVELS = (
    "Estágio",
    "Trainee",
    "Assistente",
    "Júnior",
    "Pleno",
    "Sênior",
    "Especialista",
    "Coordenação",
    "Gerência",
    "N1",
    "N2",
    "N3",
    "Outro",
)
CLASSIFICATIONS = ("A", "B", "C")
WORK_MODES = ("Presencial", "Híbrido", "Remoto")
EMPLOYMENT_TYPES = ("Estágio", "CLT", "PJ", "Temporário", "Outro")
EVENT_TYPES = (
    "status_change",
    "milestone_correction",
    "import_marker",
    "response",
    "test",
    "hr",
    "technical",
    "final",
    "offer",
)
SALARY_PERIODS = ("hora", "mês", "ano")
