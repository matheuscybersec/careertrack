# Recuperação sintética cifrada

scripts/encrypted_recovery.py implementa backup data-only PostgreSQL com pg_dump real e MultiFernet, snapshot consistente, sem dump puro persistido. Chaves externas ao Git/backup; arquivo0600 em diretório0700, tamanho SQL limitado a16MiB. Backup lógico expira30d, ledger24h; operador ainda precisa remover arquivos vencidos.

Somente bancos sintéticos locais por socket Unix, nomes careertrack_test ou careertrack_synthetic; banco de Auth/pessoal e remoto são deliberadamente recusados. Não renomear dados pessoais para contornar a guarda. Não inclui sessões/tokens. Restore exige destino vazio com head0006 e schema/roles/policies/funções/ACL/constraints/triggers/índices compatíveis.

```bash
.venv-v2/bin/python -m pytest -q tests/test_recovery.py
```

O ensaio prepara dois DBs descartáveis, chaves e dados sintéticos; verifica campos/contagens/relações/RLS/grants, chave errada/corrupção/schema/rollback. Nenhuma credencial real necessária. Para operação manual sintética, CLI lê variáveis do processo, não dotenv:

```bash
.venv-v2/bin/python scripts/encrypted_recovery.py backup --artifact PRIVATE_ARTIFACT_DIR/source.ctbackup --confirm-synthetic
.venv-v2/bin/python scripts/encrypted_recovery.py ledger --artifact PRIVATE_ARTIFACT_DIR/latest.ctledger --confirm-synthetic
.venv-v2/bin/python scripts/encrypted_recovery.py restore --artifact PRIVATE_ARTIFACT_DIR/source.ctbackup --ledger PRIVATE_ARTIFACT_DIR/latest.ctledger --confirm-synthetic
```

Configure URLs ct_backup/ct_restore/ct_session do mesmo destino na restauração e CAREERTRACK_BACKUP_KEY_FILE de arquivo privado com1–3chaves Fernet (nova primeiro), conforme placeholders. Gere chaves localmente sem stdout e preserve cópia privada separada. Não substituir chaves por exemplos. CLI não sobrescreve arquivo.

Restauração valida artefatos antes de escrever, invalida sessões do destino antes do domínio, restaura numa transação e reaplica ledger mais recente para não ressuscitar exclusões. Falha reverte domínio e mantém sessões invalidadas. Seleção do ledger absolutamente mais recente depende do operador, sem âncora externa. Fonte de dump/operador/chaves precisam ser confiáveis; cifragem não torna SQL hostil seguro. Sem PITR, cron, RPO/RTO de produção ou backup remoto automático.
