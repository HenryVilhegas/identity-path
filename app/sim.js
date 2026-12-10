// ===== 🕹️ Simuladores =====
// 1) Conditional Access  2) Fluxos de protocolo  3) Decodificador de JWT  4) Permissão efetiva (AD e AWS)
// Tudo roda localmente no navegador. Usa globals de app.js: showView.

const $s = (id) => document.getElementById(id);
const escS = (t) => String(t).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function openSim(tab = "ca") {
  showView("sim");
  document.querySelectorAll(".sim-tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  document.querySelectorAll(".sim-panel").forEach((p) => (p.hidden = p.id !== `sim-${tab}`));
  if (tab === "ca") caRender();
  if (tab === "flow") flowRender();
  if (tab === "jwt") jwtRender();
  if (tab === "perm") permRender();
  window.scrollTo({ top: 0 });
}

// =====================================================================
// 1) Simulador de Conditional Access
// =====================================================================
const CA_USERS = {
  ana: { label: "Ana (Financeiro)", roles: [], groups: ["Todos", "Financeiro"], methods: ["senha", "push"] },
  adm: { label: "adm-ti (Global Admin)", roles: ["admin"], groups: ["Todos", "Admins"], methods: ["senha", "push", "passkey"] },
  guest: { label: "Convidado (consultor)", roles: [], groups: ["Todos", "Convidados"], methods: ["senha", "sms"] },
  bg: { label: "breakglass01", roles: ["admin"], groups: ["Todos", "Admins", "BreakGlass"], methods: ["senha", "passkey"] },
};
const CA_OPTS = {
  users: [["Todos", "Todos os usuários"], ["Admins", "Papéis de administrador"], ["Convidados", "Convidados"], ["Financeiro", "Grupo Financeiro"]],
  apps: [["all", "Todos os apps"], ["o365", "Office 365"], ["azure", "Portal do Azure / Entra"], ["aws", "AWS (Identity Center)"]],
  loc: [["any", "Qualquer local"], ["foraBR", "Fora do Brasil"], ["naoConfiavel", "Fora dos locais confiáveis"]],
  client: [["any", "Qualquer cliente"], ["legacy", "Autenticação legada (IMAP/POP/SMTP)"], ["device", "Device code flow"]],
  device: [["any", "Qualquer dispositivo"], ["nc", "Dispositivo NÃO compliant"]],
  risk: [["any", "Qualquer risco"], ["medio", "Risco de entrada médio ou alto"], ["alto", "Risco de entrada alto"]],
  grant: [["block", "Bloquear"], ["mfa", "Exigir MFA (qualquer)"], ["pr", "Exigir MFA resistente a phishing"], ["comp", "Exigir dispositivo compliant"]],
};
const CA_PRESET = () => [
  { name: "CA01 - Bloquear autenticação legada", state: "report", users: "Todos", exBG: true, app: "all", loc: "any", client: "legacy", device: "any", risk: "any", grant: "block" },
  { name: "CA02 - MFA para todos", state: "report", users: "Todos", exBG: true, app: "all", loc: "any", client: "any", device: "any", risk: "any", grant: "mfa" },
  { name: "CA03 - Office 365 só em dispositivo compliant", state: "report", users: "Todos", exBG: true, app: "o365", loc: "any", client: "any", device: "any", risk: "any", grant: "comp" },
];
const ca = { policies: null, sc: { user: "ana", app: "o365", country: "BR", trusted: true, client: "browser", compliant: true, risk: "none" }, challenge: null };

function caApplies(p, sc) {
  const u = CA_USERS[sc.user];
  if (p.exBG && sc.user === "bg") return [false, "a break-glass está excluída"];
  if (!u.groups.includes(p.users)) return [false, `usuário fora de "${p.users}"`];
  if (p.app !== "all" && p.app !== sc.app) return [false, "outro app"];
  if (p.loc === "foraBR" && sc.country === "BR") return [false, "login no Brasil"];
  if (p.loc === "naoConfiavel" && sc.trusted) return [false, "local confiável"];
  if (p.client === "legacy" && sc.client !== "legacy") return [false, "não é autenticação legada"];
  if (p.client === "device" && sc.client !== "device") return [false, "não é device code"];
  if (p.device === "nc" && sc.compliant) return [false, "dispositivo é compliant"];
  if (p.risk === "medio" && !["medio", "alto"].includes(sc.risk)) return [false, "risco abaixo de médio"];
  if (p.risk === "alto" && sc.risk !== "alto") return [false, "risco não é alto"];
  return [true, ""];
}
function caEvaluate(policies, sc) {
  const u = CA_USERS[sc.user];
  const lines = [];
  let blocked = false; const req = new Set(); const reportOnly = [];
  for (const p of policies) {
    if (p.state === "off") { lines.push({ p, txt: "desligada", cls: "off" }); continue; }
    const [ok, why] = caApplies(p, sc);
    if (!ok) { lines.push({ p, txt: `não se aplica (${why})`, cls: "skip" }); continue; }
    if (p.state === "report") { reportOnly.push(p); lines.push({ p, txt: `report-only: teria aplicado "${CA_OPTS.grant.find((g) => g[0] === p.grant)[1]}" (só registrado no log)`, cls: "report" }); continue; }
    if (p.grant === "block") blocked = true; else req.add(p.grant);
    lines.push({ p, txt: `aplicada → ${CA_OPTS.grant.find((g) => g[0] === p.grant)[1]}`, cls: "hit" });
  }
  let result, cls, detail;
  if (sc.client === "legacy" && !blocked) {
    // Legado não consegue fazer MFA nem provar dispositivo.
    if (req.size) { result = "Bloqueado"; cls = "bad"; detail = "Autenticação legada não consegue cumprir MFA nem conformidade de dispositivo, então a exigência vira bloqueio."; }
    else { result = "Liberado só com senha"; cls = "warn"; detail = "Perigo: protocolo legado entrou só com senha (alvo clássico de password spray). Crie uma política que bloqueie autenticação legada."; }
  } else if (blocked) { result = "Bloqueado"; cls = "bad"; detail = "Pelo menos uma política aplicada bloqueia. Bloqueio sempre vence."; }
  else {
    const miss = [];
    if (req.has("pr") && !u.methods.includes("passkey")) miss.push("o usuário não tem método resistente a phishing (passkey/FIDO2)");
    if (req.has("comp") && !sc.compliant) miss.push("o dispositivo não é compliant");
    if (miss.length) { result = "Bloqueado"; cls = "bad"; detail = "Requisitos não atendidos: " + miss.join("; ") + "."; }
    else if (!req.size) { result = "Liberado sem MFA"; cls = sc.risk !== "none" ? "warn" : "warn"; detail = "Nenhuma política exigiu controles. Só a senha protegeu esse acesso."; }
    else {
      const parts = [];
      if (req.has("pr")) parts.push("MFA resistente a phishing (passkey)");
      else if (req.has("mfa")) parts.push(`MFA (${u.methods.includes("passkey") ? "passkey" : u.methods.includes("push") ? "Authenticator" : "SMS"})`);
      if (req.has("comp")) parts.push("dispositivo compliant ✔");
      result = "Liberado com " + parts.join(" + "); cls = "ok"; detail = "Todas as exigências das políticas aplicadas foram somadas e atendidas.";
    }
  }
  return { result, cls, detail, lines, reportOnly };
}
const CA_CHALLENGES = [
  { title: "1. MFA para todos e nada de legado", goal: "As políticas de exemplo estão em report-only. Faça a Ana precisar de MFA no navegador e ser barrada por IMAP/POP/SMTP básico.",
    cases: [{ sc: { user: "ana", app: "o365", country: "BR", trusted: true, client: "legacy", compliant: true, risk: "none" }, want: "bad" },
            { sc: { user: "ana", app: "o365", country: "BR", trusted: true, client: "browser", compliant: true, risk: "none" }, want: "ok" }] },
  { title: "2. Admins só com passkey", goal: "adm-ti só entra com MFA resistente a phishing; Ana continua entrando com o Authenticator.",
    cases: [{ sc: { user: "adm", app: "azure", country: "BR", trusted: true, client: "browser", compliant: true, risk: "none" }, want: "ok", must: "resistente" },
            { sc: { user: "ana", app: "o365", country: "BR", trusted: true, client: "browser", compliant: true, risk: "none" }, want: "ok" }] },
  { title: "3. Nada de e-mail em computador de hotel", goal: "Office 365 só de dispositivo compliant; o notebook corporativo continua funcionando.",
    cases: [{ sc: { user: "ana", app: "o365", country: "PT", trusted: false, client: "browser", compliant: false, risk: "none" }, want: "bad" },
            { sc: { user: "ana", app: "o365", country: "BR", trusted: true, client: "browser", compliant: true, risk: "none" }, want: "ok" }] },
  { title: "4. Não se tranque para fora", goal: "Com uma política de bloqueio fora do Brasil, a break-glass ainda precisa entrar de qualquer lugar.",
    cases: [{ sc: { user: "ana", app: "o365", country: "RU", trusted: false, client: "browser", compliant: true, risk: "none" }, want: "bad" },
            { sc: { user: "bg", app: "azure", country: "RU", trusted: false, client: "browser", compliant: false, risk: "none" }, want: "ok|warn" }] },
];
function caSel(name, opts, val, idx) {
  return `<select data-p="${idx}" data-k="${name}" aria-label="${name}">` + opts.map(([v, l]) => `<option value="${v}"${v === val ? " selected" : ""}>${l}</option>`).join("") + `</select>`;
}
function caRender() {
  if (!ca.policies) ca.policies = CA_PRESET();
  const el = $s("sim-ca");
  const sc = ca.sc;
  const ev = caEvaluate(ca.policies, sc);
  el.innerHTML = `
  <p class="muted">Monte políticas "SE... ENTÃO..." e teste logins. Tudo que você aprendeu no módulo 6, sem risco de se trancar para fora.</p>
  <div class="sim-grid">
   <section class="sim-card"><h3>📜 Políticas</h3>
    ${ca.policies.map((p, i) => `<details class="ca-pol"${i === ca.open ? " open" : ""} data-i="${i}"><summary><span class="ca-state ${p.state}">${{ on: "Ligada", report: "Report-only", off: "Desligada" }[p.state]}</span> ${escS(p.name)}</summary>
      <div class="ca-form">
       <label>Nome <input data-p="${i}" data-k="name" value="${escS(p.name)}"></label>
       <label>Estado ${caSel("state", [["on", "Ligada"], ["report", "Report-only"], ["off", "Desligada"]], p.state, i)}</label>
       <label>SE usuários ${caSel("users", CA_OPTS.users, p.users, i)}</label>
       <label class="chk"><input type="checkbox" data-p="${i}" data-k="exBG"${p.exBG ? " checked" : ""}> excluir break-glass</label>
       <label>E app ${caSel("app", CA_OPTS.apps, p.app, i)}</label>
       <label>E local ${caSel("loc", CA_OPTS.loc, p.loc, i)}</label>
       <label>E cliente ${caSel("client", CA_OPTS.client, p.client, i)}</label>
       <label>E dispositivo ${caSel("device", CA_OPTS.device, p.device, i)}</label>
       <label>E risco ${caSel("risk", CA_OPTS.risk, p.risk, i)}</label>
       <label><b>ENTÃO</b> ${caSel("grant", CA_OPTS.grant, p.grant, i)}</label>
       <button class="btn small" data-del="${i}">Remover política</button>
      </div></details>`).join("")}
    <div class="sim-actions"><button class="btn small" id="caAdd">+ Nova política</button><button class="btn small" id="caReset">Restaurar exemplo</button></div>
   </section>
   <section class="sim-card"><h3>🧪 Teste um login</h3>
    <div class="ca-form">
     <label>Quem ${`<select id="scUser">${Object.entries(CA_USERS).map(([k, u]) => `<option value="${k}"${k === sc.user ? " selected" : ""}>${u.label}</option>`).join("")}</select>`}</label>
     <label>App <select id="scApp">${CA_OPTS.apps.slice(1).map(([v, l]) => `<option value="${v}"${v === sc.app ? " selected" : ""}>${l}</option>`).join("")}</select></label>
     <label>País <select id="scCountry">${[["BR", "Brasil"], ["PT", "Portugal (viagem)"], ["RU", "Rússia"]].map(([v, l]) => `<option value="${v}"${v === sc.country ? " selected" : ""}>${l}</option>`).join("")}</select></label>
     <label class="chk"><input type="checkbox" id="scTrusted"${sc.trusted ? " checked" : ""}> está num local confiável (escritório)</label>
     <label>Cliente <select id="scClient">${[["browser", "Navegador / app moderno"], ["legacy", "Autenticação legada (IMAP)"], ["device", "Device code flow"]].map(([v, l]) => `<option value="${v}"${v === sc.client ? " selected" : ""}>${l}</option>`).join("")}</select></label>
     <label class="chk"><input type="checkbox" id="scComp"${sc.compliant ? " checked" : ""}> dispositivo compliant (Intune)</label>
     <label>Risco do login <select id="scRisk">${[["none", "Nenhum"], ["medio", "Médio"], ["alto", "Alto"]].map(([v, l]) => `<option value="${v}"${v === sc.risk ? " selected" : ""}>${l}</option>`).join("")}</select></label>
    </div>
    <p class="muted small">Métodos de ${escS(CA_USERS[sc.user].label)}: ${CA_USERS[sc.user].methods.join(", ")}.</p>
    <div class="ca-result ${ev.cls}" role="status"><b>${escS(ev.result)}</b><p>${escS(ev.detail)}</p></div>
    <h4>Avaliação política por política</h4>
    <ul class="ca-lines">${ev.lines.map((l) => `<li class="${l.cls}"><b>${escS(l.p.name)}</b>: ${escS(l.txt)}</li>`).join("")}</ul>
   </section>
  </div>
  <section class="sim-card"><h3>🎯 Desafios</h3><p class="muted">Ajuste as políticas para cumprir o objetivo e clique em Verificar.</p>
   <div class="ca-ch">${CA_CHALLENGES.map((c, i) => `<div class="ca-chal"><b>${c.title}</b><p>${c.goal}</p><button class="btn small" data-ch="${i}">Verificar</button><span class="ca-chres" id="chres${i}"></span></div>`).join("")}</div>
  </section>`;
  // eventos
  el.querySelectorAll("[data-p]").forEach((inp) => {
    const ev2 = inp.tagName === "INPUT" && inp.type !== "checkbox" ? "change" : "change";
    inp.addEventListener(ev2, () => {
      const p = ca.policies[+inp.dataset.p];
      p[inp.dataset.k] = inp.type === "checkbox" ? inp.checked : inp.value;
      ca.open = +inp.dataset.p; caRender();
    });
  });
  el.querySelectorAll("[data-del]").forEach((b) => (b.onclick = () => { ca.policies.splice(+b.dataset.del, 1); ca.open = null; caRender(); }));
  $s("caAdd").onclick = () => { ca.policies.push({ name: `CA0${ca.policies.length + 1} - Nova política`, state: "report", users: "Todos", exBG: true, app: "all", loc: "any", client: "any", device: "any", risk: "any", grant: "mfa" }); ca.open = ca.policies.length - 1; caRender(); };
  $s("caReset").onclick = () => { ca.policies = CA_PRESET(); ca.open = null; caRender(); };
  const bind = (id, k, chk) => ($s(id).onchange = (e) => { ca.sc[k] = chk ? e.target.checked : e.target.value; caRender(); });
  bind("scUser", "user"); bind("scApp", "app"); bind("scCountry", "country"); bind("scTrusted", "trusted", true); bind("scClient", "client"); bind("scComp", "compliant", true); bind("scRisk", "risk");
  el.querySelectorAll("[data-ch]").forEach((b) => (b.onclick = () => {
    const c = CA_CHALLENGES[+b.dataset.ch];
    const fails = c.cases.filter((cs) => {
      const r = caEvaluate(ca.policies, cs.sc);
      return !cs.want.split("|").includes(r.cls) || (cs.must && !r.result.includes(cs.must));
    });
    const out = $s(`chres${b.dataset.ch}`);
    out.textContent = fails.length ? ` ❌ Ainda não: ${fails.length} de ${c.cases.length} cenários com resultado errado. Use o painel de teste para ver por quê.` : " ✅ Desafio cumprido!";
    out.className = "ca-chres " + (fails.length ? "bad" : "ok");
  }));
}

// =====================================================================
// 2) Fluxos de protocolo (diagrama de sequência passo a passo)
// =====================================================================
const FLOWS = {
  kerberos: { title: "Kerberos (logon e acesso a um serviço)", actors: ["Cliente (Ana)", "KDC no DC (AS/TGS)", "Serviço (SQL)"],
    steps: [
      { f: 0, t: 1, m: "AS-REQ", d: "Ana pede um TGT. Manda um timestamp cifrado com a chave derivada da senha (pré-autenticação).", v: "Nome do usuário + timestamp cifrado. A senha não viaja.", r: "Se a conta não exige pré-autenticação, o atacante pede isso por ela (AS-REP roasting).", e: "4768 (ou 4771 se a pré-autenticação falhar)" },
      { f: 1, t: 0, m: "AS-REP (TGT)", d: "O KDC confere o timestamp e devolve o TGT (cifrado com a chave do krbtgt) + uma chave de sessão.", v: "TGT (Ana não consegue abrir) + chave de sessão cifrada para ela.", r: "Com o hash do krbtgt, o atacante forja TGTs (Golden Ticket).", e: "4768" },
      { f: 0, t: 1, m: "TGS-REQ", d: "Ana apresenta o TGT e pede um ticket para o SPN MSSQLSvc/sql01.", v: "TGT + autenticador + SPN desejado.", r: "Qualquer usuário pode pedir ticket de qualquer SPN (base do Kerberoasting).", e: "4769" },
      { f: 1, t: 0, m: "TGS-REP (ticket do serviço)", d: "O KDC devolve o ticket do serviço, cifrado com a chave da conta do serviço, com o PAC (grupos da Ana).", v: "Ticket de serviço + nova chave de sessão.", r: "Se a conta do serviço tem senha fraca, o ticket é quebrado offline.", e: "4769 (veja o tipo de cifra: 0x17 = RC4)" },
      { f: 0, t: 2, m: "AP-REQ", d: "Ana entrega o ticket ao SQL. O serviço decifra com a própria chave e lê o PAC para autorizar.", v: "Ticket de serviço + autenticador.", r: "Com a chave da conta do serviço, o atacante forja esse ticket (Silver Ticket) sem falar com o DC.", e: "4624 tipo 3 no servidor" },
      { f: 2, t: 0, m: "AP-REP (opcional)", d: "O serviço prova a própria identidade (autenticação mútua).", v: "Resposta cifrada com a chave de sessão.", r: "—", e: "—" },
    ] },
  ntlm: { title: "NTLM (desafio e resposta)", actors: ["Cliente", "Servidor", "DC"],
    steps: [
      { f: 0, t: 1, m: "NEGOTIATE", d: "O cliente diz que quer autenticar com NTLM (por exemplo, acesso por IP).", v: "Capacidades suportadas.", r: "Um atacante no meio pode ser o 'servidor' (relay/captura via LLMNR).", e: "—" },
      { f: 1, t: 0, m: "CHALLENGE", d: "O servidor manda um número aleatório (desafio).", v: "Desafio de 8 bytes.", r: "—", e: "—" },
      { f: 0, t: 1, m: "AUTHENTICATE", d: "O cliente calcula a resposta usando o NT hash da senha e o desafio.", v: "Usuário + resposta NetNTLMv2.", r: "Resposta capturada pode ser quebrada offline ou repassada (relay) a outro servidor sem assinatura.", e: "—" },
      { f: 1, t: 2, m: "Validação", d: "O servidor pede ao DC para validar a resposta (o servidor não tem o hash).", v: "Desafio + resposta.", r: "O servidor não é autenticado para o cliente: relay é possível.", e: "4776 no DC" },
      { f: 2, t: 1, m: "OK", d: "O DC confirma e o servidor libera o acesso.", v: "Resultado + informações do usuário.", r: "Pass-the-Hash: quem tem o NT hash gera respostas válidas.", e: "4624 tipo 3 (Authentication Package: NTLM)" },
    ] },
  oidc: { title: "OIDC: authorization code + PKCE", actors: ["Usuário/navegador", "App (client)", "IdP (Entra/Okta)", "API"],
    steps: [
      { f: 0, t: 1, m: "Clica em 'Entrar'", d: "O app gera code_verifier (aleatório) e code_challenge (hash dele).", v: "—", r: "—", e: "—" },
      { f: 1, t: 0, m: "Redirect /authorize", d: "O app manda o navegador ao IdP com client_id, redirect_uri, scope (openid profile ...), state e code_challenge.", v: "Parâmetros na URL (sem segredo).", r: "redirect_uri mal validado permite roubar o código.", e: "—" },
      { f: 0, t: 2, m: "Login + MFA + consentimento", d: "O usuário se autentica no IdP (com Conditional Access) e aprova as permissões, se for a primeira vez.", v: "Credenciais vão só para o IdP.", r: "Consent phishing: app malicioso pede permissões demais.", e: "Sign-in log do Entra" },
      { f: 2, t: 1, m: "code (via redirect)", d: "O IdP devolve um authorization code de uso único para o redirect_uri do app.", v: "code + state.", r: "Sem PKCE, um code interceptado poderia ser trocado por tokens.", e: "—" },
      { f: 1, t: 2, m: "POST /token (code + code_verifier)", d: "O app troca o code pelo par de tokens, provando com o verifier que foi ele quem começou.", v: "code + code_verifier (+ credencial do app, se confidencial).", r: "—", e: "—" },
      { f: 2, t: 1, m: "ID token + access token + refresh token", d: "ID token diz quem é o usuário (para o app). Access token é para a API. Refresh token renova.", v: "JWTs assinados.", r: "Roubo do refresh token dá acesso prolongado.", e: "—" },
      { f: 1, t: 3, m: "GET /dados (Bearer access token)", d: "A API valida assinatura, iss, aud, exp e escopos antes de responder.", v: "Authorization: Bearer eyJ...", r: "API que não valida 'aud' aceita token de outro app.", e: "Logs da API" },
    ] },
  saml: { title: "SAML 2.0 (SP-initiated)", actors: ["Navegador", "App (SP)", "IdP"],
    steps: [
      { f: 0, t: 1, m: "Acessa o app", d: "O usuário abre o app (SP) sem sessão.", v: "—", r: "—", e: "—" },
      { f: 1, t: 0, m: "Redirect com AuthnRequest", d: "O SP manda o navegador ao IdP com um pedido de autenticação.", v: "AuthnRequest (Base64) + RelayState.", r: "—", e: "—" },
      { f: 0, t: 2, m: "Login + MFA no IdP", d: "O usuário se autentica no IdP (com as políticas do IdP).", v: "Credenciais só no IdP.", r: "—", e: "Sign-in log do IdP" },
      { f: 2, t: 0, m: "SAMLResponse (assertion assinada)", d: "O IdP gera a assertion com NameID e atributos, assinada com o certificado do IdP, e o navegador faz POST ao ACS do SP.", v: "XML assinado (Base64) com validade curta e audience do SP.", r: "Com a chave de assinatura do IdP roubada, o atacante forja assertions (Golden SAML).", e: "—" },
      { f: 0, t: 1, m: "POST no ACS", d: "O SP valida assinatura, audience, validade e destino; cria a sessão do usuário.", v: "SAMLResponse.", r: "SP que não valida a assinatura corretamente aceita assertion alterada.", e: "Logs do app" },
    ] },
};
const flow = { key: "kerberos", i: 0, timer: null };
function flowRender() {
  const el = $s("sim-flow");
  const F = FLOWS[flow.key];
  const n = F.actors.length;
  const st = F.steps[flow.i];
  el.innerHTML = `
   <p class="muted">Veja cada mensagem do protocolo, o que viaja nela, onde o atacante mira e qual evento fica no log.</p>
   <div class="flow-pick">${Object.entries(FLOWS).map(([k, f]) => `<button class="btn small${k === flow.key ? " active" : ""}" data-flow="${k}">${f.title.split(" (")[0].split(":")[0]}</button>`).join("")}</div>
   <h3>${F.title}</h3>
   <div class="seq" style="--cols:${n}">
     <div class="seq-head">${F.actors.map((a) => `<div>${a}</div>`).join("")}</div>
     ${F.steps.map((s, i) => {
       const a = Math.min(s.f, s.t), b = Math.max(s.f, s.t);
       const dir = s.t > s.f ? "→" : "←";
       return `<div class="seq-row${i === flow.i ? " cur" : ""}${i > flow.i ? " future" : ""}" data-step="${i}">
         <div class="seq-arrow" style="grid-column:${a + 1} / ${b + 2}"><span>${i + 1}. ${dir === "→" ? "" : "← "}${s.m}${dir === "→" ? " →" : ""}</span></div></div>`;
     }).join("")}
   </div>
   <div class="flow-detail" aria-live="polite">
     <h4>Passo ${flow.i + 1} de ${F.steps.length}: ${st.m}</h4>
     <p>${st.d}</p>
     <p><b>📦 O que viaja:</b> ${st.v}</p>
     <p><b>🔴 Onde o atacante mira:</b> ${st.r}</p>
     <p><b>📜 Evento/log:</b> ${st.e}</p>
   </div>
   <div class="sim-actions"><button class="btn small" id="flPrev"${flow.i === 0 ? " disabled" : ""}>← Anterior</button>
     <button class="btn small" id="flNext"${flow.i === F.steps.length - 1 ? " disabled" : ""}>Próximo →</button>
     <button class="btn small" id="flAuto">${flow.timer ? "⏸ Pausar" : "▶ Automático"}</button>
     <button class="btn small" id="flReset">↺ Recomeçar</button></div>`;
  el.querySelectorAll("[data-flow]").forEach((b) => (b.onclick = () => { flowStop(); flow.key = b.dataset.flow; flow.i = 0; flowRender(); }));
  el.querySelectorAll(".seq-row").forEach((r) => (r.onclick = () => { flowStop(); flow.i = +r.dataset.step; flowRender(); }));
  $s("flPrev").onclick = () => { flowStop(); flow.i = Math.max(0, flow.i - 1); flowRender(); };
  $s("flNext").onclick = () => { flowStop(); flow.i = Math.min(F.steps.length - 1, flow.i + 1); flowRender(); };
  $s("flReset").onclick = () => { flowStop(); flow.i = 0; flowRender(); };
  $s("flAuto").onclick = () => {
    if (flow.timer) { flowStop(); flowRender(); return; }
    flow.timer = setInterval(() => {
      if (!$s("sim-flow") || $s("sim-flow").hidden || !document.getElementById("view-sim").classList.contains("active")) { flowStop(); return; }
      if (flow.i >= FLOWS[flow.key].steps.length - 1) { flowStop(); flowRender(); return; }
      flow.i++; flowRender();
    }, 3500);
    flowRender();
  };
}
function flowStop() { if (flow.timer) { clearInterval(flow.timer); flow.timer = null; } }

// =====================================================================
// 3) Decodificador de JWT (local)
// =====================================================================
const b64u = (o) => btoa(unescape(encodeURIComponent(JSON.stringify(o)))).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
const JWT_SAMPLES = {
  access: () => `${b64u({ alg: "RS256", typ: "JWT", kid: "exemplo-kid" })}.${b64u({ aud: "api://financeiro", iss: "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0", iat: 1796700000, nbf: 1796700000, exp: 1796703600, name: "Ana Souza", oid: "11111111-2222-3333-4444-555555555555", preferred_username: "ana@empresa.com", scp: "Relatorios.Read", tid: "00000000-0000-0000-0000-000000000000", ver: "2.0", amr: ["pwd", "mfa"] })}.assinatura-de-exemplo-nao-valida`,
  id: () => `${b64u({ alg: "RS256", typ: "JWT" })}.${b64u({ aud: "6e1c0a2b-app-client-id", iss: "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0", iat: Math.floor(Date.now() / 1000) - 60, exp: Math.floor(Date.now() / 1000) + 3540, nonce: "abc123", sub: "AAAAAAAAexemplo", name: "Ana Souza", email: "ana@empresa.com", tid: "00000000-0000-0000-0000-000000000000" })}.assinatura-de-exemplo-nao-valida`,
  none: () => `${b64u({ alg: "none", typ: "JWT" })}.${b64u({ sub: "atacante", roles: ["Admin"], aud: "api://financeiro", exp: Math.floor(Date.now() / 1000) + 3600 })}.`,
};
const CLAIMS = {
  alg: "Algoritmo da assinatura. Esperado: RS256/ES256. 'none' = sem assinatura (rejeite!).", typ: "Tipo do token.", kid: "Qual chave pública (no JWKS do emissor) valida a assinatura.",
  iss: "Emissor: quem criou o token. Valide que é o seu IdP/tenant.", aud: "Audiência: para quem o token foi emitido (sua API ou seu app). Valide!", sub: "Identificador do usuário (estável para aquele app).",
  exp: "Expira em (Unix time). Token vencido deve ser recusado.", nbf: "Não usar antes de.", iat: "Emitido em.", name: "Nome de exibição (informativo).",
  oid: "Object ID do usuário no Entra (estável em todo o tenant).", preferred_username: "Nome de login (pode mudar; não use como chave).", email: "E-mail (pode mudar; não use como chave).",
  scp: "Escopos delegados que o app recebeu (OAuth).", roles: "Papéis de aplicativo atribuídos.", tid: "ID do tenant que emitiu.", ver: "Versão do token.",
  amr: "Métodos usados no login (pwd, mfa...).", nonce: "Valor do app para evitar replay do ID token.", groups: "Grupos do usuário (cuidado com o limite de tamanho).",
};
function jwtDecodePart(p) {
  const pad = p.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((p.length + 3) % 4);
  return JSON.parse(decodeURIComponent(escape(atob(pad))));
}
function jwtRender() {
  const el = $s("sim-jwt");
  if (!el.dataset.ready) {
    el.dataset.ready = "1";
    el.innerHTML = `
     <p class="muted">Cole um JWT ou use um exemplo. A decodificação acontece só no seu navegador; mesmo assim, evite colar tokens reais de produção (um token válido é uma credencial).</p>
     <div class="sim-actions"><button class="btn small" data-jwt="access">Exemplo: access token (vencido)</button><button class="btn small" data-jwt="id">Exemplo: ID token</button><button class="btn small" data-jwt="none">Exemplo: token forjado (alg none)</button></div>
     <label class="sr-only" for="jwtIn">Token JWT</label>
     <textarea id="jwtIn" rows="4" spellcheck="false" placeholder="eyJhbGciOi..."></textarea>
     <label>Audiência que a SUA API espera: <input id="jwtAud" value="api://financeiro"></label>
     <div id="jwtOut"></div>`;
    el.querySelectorAll("[data-jwt]").forEach((b) => (b.onclick = () => { $s("jwtIn").value = JWT_SAMPLES[b.dataset.jwt](); jwtShow(); }));
    $s("jwtIn").oninput = jwtShow; $s("jwtAud").oninput = jwtShow;
  }
  jwtShow();
}
function jwtShow() {
  const out = $s("jwtOut"); const raw = $s("jwtIn").value.trim();
  out.textContent = "";
  if (!raw) return;
  const parts = raw.split(".");
  if (parts.length < 2) { out.innerHTML = `<p class="ca-result bad">Isso não parece um JWT (precisa de partes separadas por ponto).</p>`; return; }
  let h, p;
  try { h = jwtDecodePart(parts[0]); p = jwtDecodePart(parts[1]); }
  catch { out.innerHTML = `<p class="ca-result bad">Não consegui decodificar: o token está incompleto ou não é Base64URL. (Tokens JWE cifrados também não são legíveis.)</p>`; return; }
  const now = Math.floor(Date.now() / 1000);
  const checks = [];
  if (String(h.alg).toLowerCase() === "none") checks.push(["bad", "alg = none: token SEM assinatura. Uma API correta deve recusar."]);
  else checks.push(["ok", `Algoritmo ${h.alg}: a assinatura precisa ser validada com a chave pública do emissor (este decodificador não valida assinaturas).`]);
  if (p.exp) checks.push(p.exp < now ? ["bad", `Expirado em ${new Date(p.exp * 1000).toLocaleString("pt-BR")}.`] : ["ok", `Válido até ${new Date(p.exp * 1000).toLocaleString("pt-BR")}.`]);
  else checks.push(["bad", "Sem 'exp': token sem validade é um risco."]);
  const want = $s("jwtAud").value.trim();
  if (want) checks.push([p.aud === want || (Array.isArray(p.aud) && p.aud.includes(want)) ? "ok" : "bad", `aud = ${JSON.stringify(p.aud)} ${p.aud === want ? "confere" : "NÃO confere"} com "${want}".`]);
  if (!p.iss) checks.push(["bad", "Sem 'iss' (emissor)."]);
  const table = (obj) => `<table class="study-table jwt-t"><thead><tr><th>Claim</th><th>Valor</th><th>O que significa</th></tr></thead><tbody>${Object.entries(obj).map(([k, v]) => {
    let val = JSON.stringify(v); if (["exp", "iat", "nbf"].includes(k) && typeof v === "number") val += ` (${new Date(v * 1000).toLocaleString("pt-BR")})`;
    return `<tr><td><code>${escS(k)}</code></td><td><code>${escS(val)}</code></td><td>${escS(CLAIMS[k] || "Claim específica do emissor/app.")}</td></tr>`;
  }).join("")}</tbody></table>`;
  out.innerHTML = `<div class="jwt-parts"><span class="jh">${escS(parts[0].slice(0, 24))}…</span>.<span class="jp">${escS(parts[1].slice(0, 24))}…</span>.<span class="js">${escS((parts[2] || "").slice(0, 16))}…</span></div>
   <h4>✅ Checagens que a API deveria fazer</h4><ul class="ca-lines">${checks.map(([c, t]) => `<li class="${c === "ok" ? "hit" : "bad"}">${escS(t)}</li>`).join("")}</ul>
   <h4>Header</h4>${table(h)}<h4>Payload</h4>${table(p)}
   <p class="muted small">Lembre: Base64URL é só codificação. Qualquer um lê o payload; a assinatura é o que impede alteração.</p>`;
}

// =====================================================================
// 4) Permissão efetiva: AD (NTFS + share) e AWS (avaliação de políticas)
// =====================================================================
const perm = { tab: "ad",
  ad: { fin: true, est: false, ti: false, share: "change" },
  aws: { deny: false, scp: true, rcp: true, boundary: true, ident: true, res: "none", cross: false } };
function permRender() {
  const el = $s("sim-perm");
  el.innerHTML = `<p class="muted">Entenda por que alguém consegue (ou não) acessar algo.</p>
   <div class="flow-pick"><button class="btn small${perm.tab === "ad" ? " active" : ""}" data-pt="ad">Pasta no AD (NTFS + compartilhamento)</button><button class="btn small${perm.tab === "aws" ? " active" : ""}" data-pt="aws">Ação na AWS (políticas)</button></div>
   <div id="permBody"></div>`;
  el.querySelectorAll("[data-pt]").forEach((b) => (b.onclick = () => { perm.tab = b.dataset.pt; permRender(); }));
  perm.tab === "ad" ? permAD() : permAWS();
}
function permAD() {
  const s = perm.ad; const body = $s("permBody");
  // Cadeia AGDLP
  const dl = [];
  if (s.fin) dl.push(["G-Financeiro", "DL-Orcamento-RW", "Allow Modificar"]);
  if (s.ti) dl.push(["G-TI", "DL-Orcamento-R", "Allow Leitura"]);
  if (s.est) dl.push(["G-Estagiarios", "DL-Orcamento-NegaEscrita", "Deny Gravar"]);
  let read = dl.some((d) => d[2].startsWith("Allow"));
  let write = dl.some((d) => d[2] === "Allow Modificar");
  const denyW = dl.some((d) => d[2] === "Deny Gravar");
  if (denyW) write = false;
  const ntfs = write ? "Modificar" : read ? "Leitura" : "Nenhum";
  const shareLvl = { change: "Alterar", read: "Leitura" }[s.share];
  const order = ["Nenhum", "Leitura", "Modificar"];
  const shareAs = s.share === "change" ? "Modificar" : "Leitura";
  const eff = order[Math.min(order.indexOf(ntfs), order.indexOf(shareAs))];
  body.innerHTML = `
   <div class="sim-grid"><section class="sim-card"><h3>Ana é membro de</h3>
    <label class="chk"><input type="checkbox" id="pFin"${s.fin ? " checked" : ""}> G-Financeiro (→ DL-Orcamento-RW: <b>Allow Modificar</b>)</label>
    <label class="chk"><input type="checkbox" id="pTi"${s.ti ? " checked" : ""}> G-TI (→ DL-Orcamento-R: <b>Allow Leitura</b>)</label>
    <label class="chk"><input type="checkbox" id="pEst"${s.est ? " checked" : ""}> G-Estagiarios (→ DL-Orcamento-NegaEscrita: <b>Deny Gravar</b>)</label>
    <label>Permissão do compartilhamento (\\\\fs01\\Orcamento) para Authenticated Users <select id="pShare"><option value="change"${s.share === "change" ? " selected" : ""}>Alterar</option><option value="read"${s.share === "read" ? " selected" : ""}>Leitura</option></select></label>
   </section>
   <section class="sim-card"><h3>Resultado</h3>
    <div class="ca-result ${eff === "Nenhum" ? "bad" : eff === "Leitura" ? "warn" : "ok"}"><b>Acesso efetivo pela rede: ${eff}</b></div>
    <ol class="perm-steps">
      <li>Cadeia AGDLP: ${dl.length ? dl.map((d) => `Ana → ${d[0]} → ${d[1]} → ${d[2]}`).join("<br>") : "nenhum grupo dá acesso"}.</li>
      <li>NTFS: os Allow se somam (${read ? (write || denyW ? "Leitura + Modificar" : "Leitura") : "nada"})${denyW ? "; o <b>Deny Gravar</b> explícito vence e tira a escrita" : ""} → <b>${ntfs}</b>.</li>
      <li>Compartilhamento: ${shareLvl}.</li>
      <li>Pela rede vale a <b>mais restritiva</b> entre NTFS e compartilhamento → <b>${eff}</b>.</li>
    </ol>
    <p class="muted small">Localmente (logada no próprio servidor) só a NTFS vale. Mudanças de grupo só entram num novo logon/ticket.</p>
   </section></div>`;
  const b = (id, k, chk) => ($s(id).onchange = (e) => { s[k] = chk ? e.target.checked : e.target.value; permAD(); });
  b("pFin", "fin", true); b("pTi", "ti", true); b("pEst", "est", true); b("pShare", "share");
}
function permAWS() {
  const s = perm.aws; const body = $s("permBody");
  const steps = []; let res = null;
  if (s.deny) { steps.push(["bad", "Há um Deny explícito aplicável → NEGADO (Deny explícito vence tudo)."]); res = "Negado"; }
  if (!res) { steps.push([s.scp ? "ok" : "bad", s.scp ? "SCP da Organization permite a ação na conta." : "SCP não permite (ou nega) → NEGADO. Vale até para o admin da conta."]); if (!s.scp) res = "Negado"; }
  if (!res) { steps.push([s.rcp ? "ok" : "bad", s.rcp ? "RCP permite o acesso ao recurso." : "RCP nega o acesso ao recurso → NEGADO."]); if (!s.rcp) res = "Negado"; }
  if (!res && !s.cross && s.res === "allow") { steps.push(["ok", "Na mesma conta, a bucket policy que permite diretamente este principal (usuário ou sessão da role) já basta → PERMITIDO. Detalhe: se a bucket policy citar o ARN da role (e não da sessão), o boundary ainda limita; confira a documentação de avaliação de políticas."]); res = "Permitido"; }
  if (!res) {
    steps.push([s.boundary ? "ok" : "bad", s.boundary ? "Permissions boundary permite a ação." : "Permissions boundary não inclui a ação → NEGADO."]);
    if (!s.boundary) res = "Negado";
  }
  if (!res) {
    steps.push([s.ident ? "ok" : "bad", s.ident ? "Política de identidade (da role/usuário) permite." : "Nenhuma política de identidade permite."]);
    if (s.cross) {
      const ok = s.ident && s.res === "allow";
      steps.push([ok ? "ok" : "bad", ok ? "Entre contas: a bucket policy da outra conta também permite → PERMITIDO." : "Entre contas, a identidade E o recurso precisam permitir → NEGADO."]);
      res = ok ? "Permitido" : "Negado";
    } else res = s.ident ? "Permitido" : "Negado (implícito)";
  }
  const chk = (id, label, v) => `<label class="chk"><input type="checkbox" id="${id}"${v ? " checked" : ""}> ${label}</label>`;
  body.innerHTML = `
   <div class="sim-grid"><section class="sim-card"><h3>Pedido: <code>s3:GetObject</code> em <code>relatorios/2026.pdf</code></h3>
    ${chk("aDeny", "Existe um <b>Deny explícito</b> aplicável (em qualquer política)", s.deny)}
    ${chk("aScp", "A <b>SCP</b> da OU permite S3 nesta região", s.scp)}
    ${chk("aRcp", "A <b>RCP</b> permite (ex.: principal é da Organization)", s.rcp)}
    ${chk("aBound", "O <b>permissions boundary</b> da role inclui s3:GetObject", s.boundary)}
    ${chk("aIdent", "A <b>política de identidade</b> da role permite s3:GetObject", s.ident)}
    <label>Bucket policy <select id="aRes"><option value="none"${s.res === "none" ? " selected" : ""}>não menciona este principal</option><option value="allow"${s.res === "allow" ? " selected" : ""}>permite este principal</option></select></label>
    ${chk("aCross", "A role está em <b>outra conta</b> (acesso entre contas)", s.cross)}
   </section>
   <section class="sim-card"><h3>Resultado</h3>
    <div class="ca-result ${res.startsWith("Permitido") ? "ok" : "bad"}"><b>${res}</b></div>
    <ol class="perm-steps">${steps.map(([c, t]) => `<li class="${c}">${t}</li>`).join("")}</ol>
    <p class="muted small">Modelo simplificado da lógica oficial de avaliação da AWS (session policies omitidas).</p>
   </section></div>`;
  const b = (id, k, isChk) => ($s(id).onchange = (e) => { s[k] = isChk ? e.target.checked : e.target.value; permAWS(); });
  b("aDeny", "deny", true); b("aScp", "scp", true); b("aRcp", "rcp", true); b("aBound", "boundary", true); b("aIdent", "ident", true); b("aRes", "res"); b("aCross", "cross", true);
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".sim-tab").forEach((b) => (b.onclick = () => openSim(b.dataset.tab)));
});
