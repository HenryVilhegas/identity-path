// ===== Cenários práticos (estilo PBQ da prova) =====
// Arquivo: data/<modulo>-pbq.json  -> lista de cenários:
//  { id, type:"match", title, intro, pairs:[[item, correspondência], ...], why }
//  { id, type:"order", title, intro, items:[na ordem correta], why }
//  { id, type:"log",   title, intro, log:"texto do log", question, options:[4], answer, why }
// Usa globals: state, showView, loadProgress, saveProgress, shuffle.
const pbq = { all: [], list: [], idx: 0, hits: 0, locked: false };
const $p = (id) => document.getElementById(id);
const pEsc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

function pbqDoneMap() { return loadProgress(state.levelId).pbqDone || {}; }
function pbqMark(id) {
  const p = loadProgress(state.levelId);
  p.pbqDone = p.pbqDone || {};
  p.pbqDone[id] = true;
  saveProgress(state.levelId, p);
}
async function openPbq() {
  showView("pbq");
  $p("pbqCard").innerHTML = "<p class='muted'>Carregando cenários...</p>";
  pbq.all = [];
  try {
    const r = await fetch(`data/${state.levelId}-pbq.json`);
    if (r.ok) pbq.all = await r.json();
  } catch { /* sem cenários */ }
  // Banco extra opcional (data/<modulo>-pbq-extra.json): mais cenários práticos.
  try {
    const rx = await fetch(`data/${state.levelId}-pbq-extra.json`);
    if (rx.ok) pbq.all = pbq.all.concat(await rx.json());
  } catch { /* sem extra */ }
  if (!pbq.all.length) {
    $p("pbqInfo").textContent = state.data ? state.data.name : "";
    $p("pbqCard").innerHTML = "<p class='muted'>Este módulo ainda não tem cenários práticos. Experimente os módulos de domínio (1 a 4).</p>";
    return;
  }
  pbq.all.forEach((c) => { pbqReset(c); c._tried = false; });
  pbq.list = shuffle(pbq.all.slice());
  pbq.idx = 0; pbq.hits = 0;
  pbqShow();
}
function pbqInfo() {
  const done = pbqDoneMap();
  const n = pbq.all.filter((c) => done[c.id]).length;
  $p("pbqInfo").textContent = `${state.data.name} · ${n}/${pbq.all.length} resolvidos de primeira · nesta rodada: ${pbq.hits}`;
}
function pbqFinish() {
  pbqInfo();
  $p("pbqCard").innerHTML =
    `<h3>Fim da rodada</h3><p>Você acertou <b>${pbq.hits}</b> de ${pbq.list.length} de primeira.</p>` +
    `<button class="btn" id="pbqAgain">Embaralhar e refazer</button>`;
  $p("pbqAgain").onclick = () => { pbq.all.forEach((c) => { pbqReset(c); c._tried = false; }); pbq.list = shuffle(pbq.all.slice()); pbq.idx = 0; pbq.hits = 0; pbqShow(); };
}
function pbqShow() {
  pbqInfo();
  if (pbq.idx >= pbq.list.length) { pbqFinish(); return; }
  const c = pbq.list[pbq.idx];
  pbq.locked = false;
  const head = `<div class="counter">Cenário ${pbq.idx + 1} de ${pbq.list.length} · ${({ match: "Ligar", order: "Ordenar", log: "Analisar log" })[c.type] || ""}</div>` +
    `<h3>${c.title}</h3><p>${c.intro || ""}</p>`;
  let body = "";
  if (c.type === "match") body = pbqMatchHtml(c);
  else if (c.type === "order") body = pbqOrderHtml(c);
  else if (c.type === "log") body = pbqLogHtml(c);
  $p("pbqCard").innerHTML = head + body + `<div class="feedback" id="pbqFb"></div><div id="pbqAct"></div>`;
  if (c.type === "match") pbqMatchBind(c);
  else if (c.type === "order") pbqOrderBind(c);
  else if (c.type === "log") pbqLogBind(c);
}
function pbqResult(c, ok, extra) {
  pbq.locked = true;
  if (ok && !c._tried) { pbq.hits++; pbqMark(c.id); }
  c._tried = true;
  const fb = $p("pbqFb");
  fb.className = "feedback " + (ok ? "ok" : "no");
  fb.innerHTML = (ok ? (c._firstTry === false ? "✓ Resolvido! (não conta como de primeira) " : "✓ Correto de primeira! ") : "✗ Resposta revelada. ") + (extra || "") + `<div class="muted" style="margin-top:6px">${c.why || ""}</div>`;
  $p("pbqAct").innerHTML = `<button class="btn" id="pbqNext">${pbq.idx + 1 >= pbq.list.length ? "Finalizar" : "Próximo"}</button>`;
  $p("pbqNext").onclick = () => { pbqReset(c); pbq.idx++; pbqShow(); };
}
// Tentativa errada: mantém o cenário aberto, com o que acertou travado e o que errou riscado.
function pbqPartial(c, msg) {
  c._firstTry = false;
  c._tried = true;
  const fb = $p("pbqFb");
  fb.className = "feedback no";
  fb.innerHTML = `✗ ${msg} <span class="muted">O que você acertou ficou travado em verde; o que errou ficou riscado. Tente de novo.</span>`;
  $p("pbqAct").innerHTML = `<button class="btn ghost" id="pbqReveal">Mostrar resposta</button>`;
  $p("pbqReveal").onclick = () => c._reveal();
}
function pbqReset(c) { c._shuf = null; c._order = null; c._okRows = null; c._bad = null; c._picked = null; c._firstTry = undefined; c._badLog = null; c._lockPos = null; c._badPos = null; }
// ---- ligar ----
function pbqMatchHtml(c) {
  const rights = c._shuf || (c._shuf = shuffle(c.pairs.map((p) => p[1])));
  c._okRows = c._okRows || {};       // linha -> resposta certa travada
  c._bad = c._bad || {};             // linha -> [respostas já erradas]
  c._picked = c._picked || {};       // linha -> escolha atual
  const usedOk = new Set(Object.values(c._okRows));
  return `<div class="pbq-rows">` + c.pairs.map((p, i) => {
    const ok = c._okRows[i];
    const bad = c._bad[i] || [];
    const opts = `<option value="">— escolha —</option>` + rights.map((r) => {
      const isBad = bad.includes(r), isUsed = usedOk.has(r) && ok !== r;
      const label = isBad ? `✗ ${r}` : isUsed ? `✓ ${r} (já ligada)` : r;
      const sel = (ok === r || (!ok && c._picked[i] === r)) ? " selected" : "";
      return `<option value="${pEsc(r)}"${isBad || isUsed ? " disabled" : ""}${sel}>${pEsc(label)}</option>`;
    }).join("");
    const tried = bad.length ? `<div class="pbq-tried">Já tentou: ${bad.map((b) => `<s>${pEsc(b)}</s>`).join(" · ")}</div>` : "";
    return `<div class="pbq-row${ok ? " is-ok is-locked" : ""}" data-i="${i}"><span class="pbq-left">${pEsc(p[0])}${tried}</span>` +
      `<select data-i="${i}"${ok ? " disabled" : ""} aria-label="Ligação para ${pEsc(p[0])}">${opts}</select><span class="pbq-mark">${ok ? "✓" : ""}</span></div>`;
  }).join("") + `</div><button class="btn" id="pbqCheck">Verificar</button>`;
}
function pbqMatchRerender(c) {
  const wrap = document.querySelector(".pbq-rows");
  const tmp = document.createElement("div"); tmp.innerHTML = pbqMatchHtml(c);
  wrap.replaceWith(tmp.querySelector(".pbq-rows"));
  pbqMatchBindSelects(c);
}
function pbqMatchBindSelects(c) {
  document.querySelectorAll(".pbq-row select").forEach((sel) => (sel.onchange = () => { c._picked[sel.dataset.i] = sel.value; }));
}
function pbqMatchBind(c) {
  pbqMatchBindSelects(c);
  c._reveal = () => {
    c.pairs.forEach((p, i) => (c._okRows[i] = p[1]));
    pbqMatchRerender(c);
    pbqResult(c, false, "Veja as ligações certas acima.");
  };
  $p("pbqCheck").onclick = () => {
    if (pbq.locked) return;
    const open = c.pairs.map((_, i) => i).filter((i) => !c._okRows[i]);
    if (open.some((i) => !c._picked[i])) { const fb = $p("pbqFb"); fb.className = "feedback"; fb.textContent = "Escolha uma ligação para todas as linhas abertas antes de verificar."; return; }
    let wrong = 0;
    open.forEach((i) => {
      const v = c._picked[i];
      if (v === c.pairs[i][1]) c._okRows[i] = v;
      else { wrong++; (c._bad[i] = c._bad[i] || []).push(v); delete c._picked[i]; }
    });
    pbqMatchRerender(c);
    const good = Object.keys(c._okRows).length;
    if (!wrong) pbqResult(c, true, `${good}/${c.pairs.length} ligações certas.`);
    else pbqPartial(c, `${good}/${c.pairs.length} ligações certas.`);
  };
}
// ---- ordenar ----
function pbqOrderHtml(c) {
  if (!c._order) {
    let o;
    do { o = shuffle(c.items.slice()); } while (c.items.length > 1 && o.join("|") === c.items.join("|"));
    c._order = o;
  }
  c._lockPos = c._lockPos || {};
  c._badPos = c._badPos || {};
  return `<ol class="pbq-order" id="pbqOrder">` + c._order.map((t, i) => {
    const locked = c._lockPos[i] === t;
    const wasBad = (c._badPos[i] || []).includes(t);
    return `<li data-i="${i}" class="${locked ? "is-ok is-locked" : wasBad ? "is-no" : ""}"><span class="pbq-text">${locked ? "✓ " : ""}${wasBad && !locked ? "<s>" : ""}${pEsc(t)}${wasBad && !locked ? "</s>" : ""}</span>` +
      `<span class="pbq-btns">${locked ? "" : `<button class="btn small ghost" data-up="${i}" aria-label="Subir">↑</button><button class="btn small ghost" data-down="${i}" aria-label="Descer">↓</button>`}</span></li>`;
  }).join("") + `</ol><button class="btn" id="pbqCheck">Verificar ordem</button>`;
}
function pbqOrderBind(c) {
  const move = (i, d) => {
    if (pbq.locked) return;
    let j = i + d;
    while (j >= 0 && j < c._order.length && c._lockPos[j] === c._order[j]) j += d; // pula posições já travadas
    if (j < 0 || j >= c._order.length) return;
    [c._order[i], c._order[j]] = [c._order[j], c._order[i]];
    $p("pbqOrder").outerHTML = pbqOrderHtml(c).match(/<ol[\s\S]*<\/ol>/)[0];
    pbqOrderBind2(c);
  };
  c._move = move;
  pbqOrderBind2(c);
  c._reveal = () => {
    c._order = c.items.slice(); c.items.forEach((t, i) => (c._lockPos[i] = t));
    $p("pbqOrder").outerHTML = pbqOrderHtml(c).match(/<ol[\s\S]*<\/ol>/)[0];
    pbqResult(c, false, "A ordem certa está acima.");
  };
  $p("pbqCheck").onclick = () => {
    if (pbq.locked) return;
    let wrong = 0;
    c._order.forEach((t, i) => {
      if (t === c.items[i]) c._lockPos[i] = t;
      else { wrong++; (c._badPos[i] = c._badPos[i] || []).push(t); }
    });
    $p("pbqOrder").outerHTML = pbqOrderHtml(c).match(/<ol[\s\S]*<\/ol>/)[0];
    pbqOrderBind2(c);
    const good = c.items.length - wrong;
    if (!wrong) pbqResult(c, true, "");
    else pbqPartial(c, `${good}/${c.items.length} posições certas.`);
  };
}
function pbqOrderBind2(c) {
  document.querySelectorAll("#pbqOrder [data-up]").forEach((b) => (b.onclick = () => c._move(Number(b.dataset.up), -1)));
  document.querySelectorAll("#pbqOrder [data-down]").forEach((b) => (b.onclick = () => c._move(Number(b.dataset.down), 1)));
}
// ---- analisar log ----
function pbqLogHtml(c) {
  c._badLog = c._badLog || [];
  return `<pre class="codeblock"><code>${pEsc(c.log)}</code></pre><p><b>${c.question}</b></p><div class="options" id="pbqOpts">` +
    c.options.map((o, i) => {
      const bad = c._badLog.includes(i);
      return `<button class="option${bad ? " wrong struck" : ""}" data-i="${i}"${bad ? " disabled" : ""}><span class="opt-key">${i + 1}</span>${bad ? `<s>${o}</s>` : o}</button>`;
    }).join("") + `</div>`;
}
function pbqLogBind(c) {
  const lockAll = () => document.querySelectorAll("#pbqOpts .option").forEach((x, k) => {
    x.disabled = true;
    if (k === c.answer) x.classList.add("correct");
  });
  c._reveal = () => { lockAll(); pbqResult(c, false, ""); };
  document.querySelectorAll("#pbqOpts .option").forEach((b) => (b.onclick = () => {
    if (pbq.locked || b.disabled) return;
    const i = Number(b.dataset.i);
    if (i === c.answer) { lockAll(); pbqResult(c, true, ""); return; }
    c._badLog.push(i);
    b.disabled = true;
    b.classList.add("wrong", "struck");
    b.innerHTML = `<span class="opt-key">${i + 1}</span><s>${c.options[i]}</s>`;
    pbqPartial(c, "Não é essa.");
  }));
}
