# OIDC para SuiteCRM

Extensão independente para SuiteCRM 8.10.2, baseada no módulo Akaunting OIDC da LibreCode. Usa o firewall Symfony, AbstractAuthenticator, SelfValidatingPassport e os eventos nativos do CRM. Não altera o core, usuários, ACLs ou registros.

A prévia implementa múltiplos provedores, descoberta OIDC, Code + PKCE, verificação de assinatura e claims, associação explícita issuer/sub a ID nativo, filtros de grupo, ACR/max_age, expiração/revogação, Back-Channel Logout, logout remoto opcional, segredos em arquivos protegidos, auditoria e administração por CLI. Datas de segurança são timestamps Unix, evitando ambiguidades de timezone. O acesso legado tem um guard registrado por LogicHooks, cuja cobertura real precisa ser homologada.

Instale inicialmente em laboratório conforme [guia de instalação](installation.md), mantendo o pacote no Composer e somente a configuração em extensions/LibreCodeOidc/config. Configure o arquivo externo do provedor, segredos e origens confiáveis. Registre as rotas, instale as cinco tabelas, compile o hook legado. Faça o diagnóstico e associe uma conta nativa existente pelo ID, nunca pelo e-mail. Use /oidc ou /oidc/login/nextcloud para o piloto. O formulário Angular padrão e as permissões continuam intactos.

A prévia não tem JIT, sincronização automática de grupos/papéis, interface gráfica de administração ou botão integrado ao formulário Angular. Usuários com TOTP local habilitado são negados pelo OIDC até a validação desse fluxo; não há bypass de MFA. Não desligue o SAML existente nem implante esta versão sem revisão independente e homologação de sessão/rotas legadas, banco real, logout e API/MCP. Veja [modelo de segurança](security.md).

Rollback: desabilite o recurso no arquivo de configuração e preserve as tabelas/guard até a invalidação de todas as sessões federadas, sem apagar dados do CRM.
