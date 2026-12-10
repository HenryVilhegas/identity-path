# Identity Path · Gestão de Identidade e Acesso

App de estudo de **gestão de identidade e acesso (IAM)** para quem vem de defesa cibernética: Active Directory, Microsoft Entra ID, protocolos, identidade híbrida, AWS e outras nuvens, PAM/governança e Zero Trust. Cada assunto tem a visão **🔴 atacante** e **🔵 defensor**.

## Como abrir
Dê dois cliques em `iniciar.bat` e acesse `http://localhost:8020` (requer Python).
Abrir o `index.html` direto (file://) não funciona: o navegador bloqueia o carregamento dos dados.

## Módulos
- **0 · Plano e Mapa**: como usar o app, ordem de estudo em 8 semanas, certificações (SC-900, SC-300, AZ-802, AWS Security) e carreira.
- **1 · Fundamentos**: AAA, fatores, menor privilégio, SoD, DAC/MAC/RBAC/ABAC, ciclo de vida (JML), diretórios e IdPs.
- **2 · Autenticação**: hashes e ataques a senha, MFA do mais fraco ao mais forte, MFA fatigue, AiTM, passkeys/FIDO2, Windows Hello, PKI, sessões e roubo de token.
- **3 · Protocolos**: Kerberos, NTLM (e o desligamento pela Microsoft), LDAP signing/channel binding, SAML 2.0, OAuth 2.0, OIDC e JWT.
- **4 · Active Directory**: floresta/domínio/OU, DCs e FSMO, AGDLP, grupos privilegiados, GPO, gMSA, Windows LAPS, trusts.
- **5 · Ataque e defesa no AD**: kill chain, roubo de credenciais, Kerberoasting, Golden/Silver Ticket, DCSync, ACLs, AD CS, tiering/PAW, Event IDs e Defender for Identity.
- **6 · Microsoft Entra ID**: tenant, papéis e Azure RBAC, Conditional Access, Identity Protection, apps e managed identities, logs (códigos de erro, KQL), B2B.
- **7 · Identidade híbrida**: Entra Connect Sync × Cloud Sync, PHS/PTA/federação, dispositivos joined/hybrid/registered, segurança da ponte AD ↔ nuvem.
- **8 · AWS e outras nuvens**: AWS IAM para quem vem do AD, IAM Identity Center + Entra ID (SAML + SCIM), avaliação de políticas, Azure × AWS × Google Cloud, identidades de workload (OIDC).
- **9 · PAM e governança**: PAM corporativo, Entra PIM, IGA (access packages, lifecycle workflows), revisões de acesso, SoD, cofres de segredos.
- **10 · Zero Trust**: princípios, Intune e conformidade, ZTNA no lugar da VPN, plano de adoção.
- **11 · Segurança Microsoft (SC-900)**: responsabilidade compartilhada, defesa em profundidade, criptografia e GRC; NSG, Azure Firewall, WAF, DDoS Protection, Bastion e Key Vault; Defender for Cloud (CSPM e CWP); Sentinel (SIEM e SOAR); Defender XDR e o portal do Defender.
- **12 · Compliance com Purview (SC-900)**: Service Trust Portal e privacidade, Compliance Manager e compliance score, classificação, sensitivity labels, DLP, retenção e records, insider risk, eDiscovery e Audit.
- **🧪 Laboratórios**: 12 roteiros (montar o lab, criar domínio, AGDLP, GPOs, LAPS, eventos, Entra, Conditional Access, Cloud Sync, SSO com AWS, Kerberos × NTLM ao vivo, limpeza).

## 🕹️ Simuladores
- **Conditional Access**: monte políticas, teste logins (usuário, app, país, cliente legado, dispositivo, risco) e cumpra 4 desafios.
- **Fluxos de protocolo**: Kerberos, NTLM, OIDC (authorization code + PKCE) e SAML passo a passo, com o que viaja, onde o atacante mira e qual evento fica no log.
- **Decodificador de JWT**: lê header e payload localmente e mostra as checagens que uma API deve fazer (alg, exp, aud, iss).
- **Permissão efetiva**: AGDLP + NTFS + compartilhamento no AD, e a lógica de avaliação de políticas da AWS.

## 🎓 Simulado SC-900
Na tela 0 · Plano: 50 questões em 45 minutos no peso oficial da prova (Conceitos 12,5%, Entra 27,5%, Segurança 37,5%, Compliance 22,5%), com nota estimada de 100 a 1000.

## Números
- 238 questões (todas as alternativas erradas explicam por que estão erradas), 193 flashcards, 86 ferramentas explicadas na 🧰 Caixa de ferramentas, 38 desafios de terminal (PowerShell AD, Microsoft Graph, Entra Connect, AWS CLI), 27 cenários práticos (incluindo caça em logs).
- Cobertura da SC-900 conferida item a item com os skills measured oficiais (21/10/2026): cerca de 97%.

## Fontes e atualidade (dez/2026)
Conteúdo conferido com a documentação da Microsoft (Microsoft Learn, Tech Community), AWS e NIST. Destaques recentes incluídos: aposentadoria dos módulos AzureAD/MSOnline (2025), desligamento do RC4 no Kerberos (CVE-2026-20833, fases em 2026), bloqueio do NTLMv1 e roteiro para desligar o NTLM, NIST SP 800-63B rev. 4, SC-300 ativa e AZ-800/801 substituídas pela AZ-802.

Material de estudo não oficial. Técnicas de ataque são explicadas em nível conceitual, com foco em detecção e prevenção; use ferramentas de avaliação só em ambientes seus ou com autorização.
