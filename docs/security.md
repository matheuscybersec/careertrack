# Segurança e limitações

- OAuth GitHub por Supabase Auth com PKCE e transações de login one-use. Clientes isolados por operação, sem autenticação global compartilhada.
- JWT somente ES256/P-256: assinatura, issuer/audience/tempos/subject e claims necessárias; JWKS com cache/rotação controlados, sem fallback HS256.
- SID aleatório/hash no banco; tokens MultiFernet no servidor, chaves externas ao DB/Git, prazos idle/absoluta e locks de refresh.
- Cookies HttpOnly/SameSite; Secure em produção. CSRF/origem nas escritas, CSP sem inline/eval/CDN, encoding/textContent e allowlists.
- Authorization/OwnerScope e RLS/FORCE restringem recursos por identidade verificada; versão evita sobrescritas e constraints preservam relações.
- Papéis runtime/session separados de migrator/importer/backup/restore/privacy_admin. Runtime sem SUPERUSER/BYPASSRLS/ownership/admin/membership; nenhum token em dados de negócio.
- CSV textual neutraliza prefixos perigosos após espaços/controles, incluindo Unicode; quoting não substitui essa defesa. Números/datas tipados preservados.

## Limites explícitos

GUC transacional é configurável por SQL arbitrário: credencial SQL/servidor comprometido pode forjar owner. RLS não substitui prevenção de injeção, menor privilégio ou proteção do processo/SO. Owner/migrator/admin offline são confiáveis. Perfil/ledger são revalidados, inclusive após revogação.

JWT externo pode continuar criptograficamente válido após logout; SID local revogado não autoriza a app. Revogação remota do refresh e logout GitHub são operações distintas; não há promessa de confirmação independente de signout remoto. Testes de outage/rotação são controlados, não indisponibilidade provocada no provedor.

Notas/salários não possuem cifragem de coluna e disco/host não foram certificados cifrados. Chaves de sessão/backup ficam fora de dados e artefatos. Python não garante limpeza da RAM. Não armazenar dados pessoais desnecessários. O runner trust/socket privado é local, não autenticação de produção entre usuários hostis do SO.

Reportes: não publicar segredo, token, cookie, callback ou dados de conta em issues. Em exposição real, revogar/rotacionar pelo canal privado do responsável. A ausência de achado em scanner não é certificação. Não existe canal privado de segurança hospedado configurado por esta distribuição.
