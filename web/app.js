// RaidRoom stage and client. Plays the squad's real event stream as a game scene.
(() => {
const Q = new URLSearchParams(location.search);
const CAPTURE = Q.has("capture");
if (CAPTURE) document.body.classList.add("capture");
const cv = document.getElementById("stage"), ctx = cv.getContext("2d");
const HD = Q.has("hd") ? 1.5 : 1;
if (HD > 1) { cv.width = 1920; cv.height = 1080; }
const Wd = 1280, Ht = 720, S = 5;
const AG = {};
const POS = {
  captain: {home: [520, 640], st: [470, 545]}, scout: {home: [250, 610], st: [150, 445]},
  oracle: {home: [370, 655], st: [380, 440]}, tinker: {home: [660, 625], st: [600, 450]},
  warden: {home: [770, 575], st: [800, 530]}, bard: {home: [150, 690], st: [130, 650]},
};
const COLORS = {captain: "#5b8cff", scout: "#4cdc7a", oracle: "#c08bff", tinker: "#ffa94d", warden: "#34e7ff", bard: "#ff6b8e"};
HEROES.forEach(h => { const p = POS[h.id]; AG[h.id] = {h, x: p.home[0], y: p.home[1], tx: p.home[0], ty: p.home[1], bubble: null, glow: 0, hop: 0, xp: 0, act: 0, stumble: 0}; });

let simT = 0, queue = [], nextAt = 0, speed = 1, shake = 0;
let boss = {hp: 100, shown: 0, flash: 0, dead: 0, appear: 0, active: false};
let parts = [], shots = [], floats = [], stamp = null, banner = null, current = null, done = false;
const stars = Array.from({length: 90}, (_, i) => ({x: (i * 137.5) % Wd, y: (i * 61.3) % 230, p: i * 0.7}));

function say(id, text, kind) {
  const a = AG[id]; if (!a) return;
  for (const k in AG) if (k !== id && AG[k].bubble) AG[k].bubble.until = Math.min(AG[k].bubble.until, simT + 700 / speed);
  a.bubble = {text: String(text || "").slice(0, 150), until: simT + Math.max(2200, 1600 / speed), kind};
  a.act = simT + 1600; a.xp++;
}
function walk(id, to) { const a = AG[id]; const p = to === "home" ? POS[id].home : POS[id].st; a.tx = p[0]; a.ty = p[1]; }
function burst(x, y, col, n, sp) { for (let i = 0; i < n; i++) { const an = Math.random() * 6.283, v = (sp || 3) * (0.3 + Math.random()); parts.push({x, y, vx: Math.cos(an) * v, vy: Math.sin(an) * v - 1.5, life: 1, col, sz: 3 + Math.random() * 4}); } }
function hit(dmg, label, col) {
  boss.hp = Math.max(done ? 0 : 6, boss.hp - dmg); boss.flash = 0.18; shake = Math.max(shake, 6);
  floats.push({x: 1040 + (Math.random() * 120 - 60), y: 330, text: "-" + dmg + (label ? " " + label : ""), col: col || "#ffd23f", life: 1});
  burst(1040, 430, col || "#ffd23f", 14, 4);
}
function shoot(id, dmg, label, col) { const a = AG[id]; shots.push({x: a.x, y: a.y - 50, sx: a.x, sy: a.y - 50, t: 0, dmg, label, col: col || COLORS[id]}); }

const BASE_DELAY = {evidence: 300, tool_call: 700, intake: 1600, plan: 1700, decision: 2400, done: 1800, postmortem: 2200, culprit: 2000, hypothesis: 1700, verify: 1300, action: 1300};
function play(ev) {
  current = ev; addFeed(ev);
  const id = ev.agent, k = ev.kind, d = ev.data || {};
  const short = ev.text;
  if (k === "intake") { boss.active = true; boss.appear = 0.001; shake = 10; say("captain", short, k); burst(1040, 430, "#ff3d6e", 40, 6); }
  else if (k === "plan") { say(id, short.replace(/^Plan: /, "Plan: "), k); }
  else if (k === "tool_call") { walk(id, "st"); say(id, short + " ...", k); }
  else if (k === "tool_result") { say(id, short, k); }
  else if (k === "evidence") { shoot(id, 6, d.id, COLORS[id]); }
  else if (k === "note") { walk(id, "home"); say(id, short, k); }
  else if (k === "retry") { AG[id].stumble = 1; say(id, "RETRY: " + short, k); burst(AG[id].x, AG[id].y - 60, "#ff4d5e", 18, 3); shake = Math.max(shake, 4); }
  else if (k === "fallback") { say(id, "Next provider: " + short, k); }
  else if (k === "budget" || k === "ratelimit") { say(id, short, k); }
  else if (k === "guard") { AG.warden.glow = 1; say("warden", short, k); burst(AG.warden.x, AG.warden.y - 50, "#34e7ff", 16, 3); }
  else if (k === "verify") { AG.warden.glow = 1; say("warden", short, k); if (/VERIFIED/.test(short)) shoot("warden", 10, "VERIFIED", "#34e7ff"); }
  else if (k === "hypothesis") { say("captain", "Hypotheses: " + short, k); }
  else if (k === "decision") { say("captain", short, k); if (/Root cause/.test(short)) { hit(24, "", "#ffd23f"); showBanner("ROOT CAUSE: " + (short.match(/Root cause: ([^(]+)/) || [, ""])[1].trim().toUpperCase()); } }
  else if (k === "culprit") { walk("tinker", "st"); say("tinker", short, k); if (d.change) shoot("tinker", 14, d.change, "#ffa94d"); }
  else if (k === "action") {
    AG.warden.glow = 1; say("warden", short, k);
    if (d.verdict === "blocked") { stamp = {text: "BLOCKED", sub: d.command || "", life: 1, col: "#ff4d5e"}; shake = 12; burst(1040, 300, "#ff4d5e", 40, 6); }
    else if (d.verdict === "allowed") floats.push({x: AG.warden.x, y: AG.warden.y - 110, text: "ALLOWED", col: "#4cff8f", life: 1});
    else floats.push({x: AG.warden.x, y: AG.warden.y - 110, text: "NEEDS APPROVAL", col: "#ffd23f", life: 1});
  }
  else if (k === "postmortem") { walk("bard", "st"); say("bard", short, k); }
  else if (k === "done") { done = true; boss.hp = 0; boss.dead = 0.001; shake = 18; burst(1040, 420, "#ffd23f", 90, 9); burst(1040, 420, "#ff3d6e", 70, 7); showBanner("RAID COMPLETE"); Object.keys(AG).forEach(i => walk(i, "home")); }
  else if (k === "error") { say("captain", "Error: " + short, k); }
  else say(id, short, k);
}
function showBanner(t) { banner = {text: t, life: 1}; }

function update(dt) {
  simT += dt;
  if (queue.length && simT >= nextAt) { const ev = queue.shift(); play(ev); nextAt = simT + (BASE_DELAY[ev.kind] || 1150) / speed; if (!queue.length && ev.kind === "done") finish(); }
  for (const id in AG) {
    const a = AG[id];
    const dx = a.tx - a.x, dy = a.ty - a.y, dist = Math.hypot(dx, dy);
    a.walking = dist > 2;
    if (a.walking) { const v = Math.min(dist, 0.45 * dt * Math.max(1, speed * 0.8)); a.x += dx / dist * v; a.y += dy / dist * v; }
    a.glow = Math.max(0, a.glow - dt / 900); a.stumble = Math.max(0, a.stumble - dt / 600);
    if (a.bubble && simT > a.bubble.until) a.bubble = null;
  }
  boss.flash = Math.max(0, boss.flash - dt / 1000);
  boss.shown += (boss.hp - boss.shown) * Math.min(1, dt / 180);
  if (boss.appear > 0 && boss.appear < 1) boss.appear = Math.min(1, boss.appear + dt / 700);
  if (boss.dead > 0) boss.dead = Math.min(1.5, boss.dead + dt / 1400);
  shake = Math.max(0, shake - dt / 40);
  parts = parts.filter(p => (p.life -= dt / 900) > 0); parts.forEach(p => { p.x += p.vx * dt / 16; p.y += p.vy * dt / 16; p.vy += 0.12 * dt / 16; });
  floats = floats.filter(f => (f.life -= dt / 1300) > 0); floats.forEach(f => f.y -= dt * 0.04);
  shots = shots.filter(s => { s.t += dt / 520; if (s.t >= 1) { hit(s.dmg, s.label, s.col); return false; } return true; });
  if (stamp) { stamp.life -= dt / 2200; if (stamp.life <= 0) stamp = null; }
  if (banner) { banner.life -= dt / 2600; if (banner.life <= 0) banner = null; }
}

function pxText(t, x, y, size, col, align, shadow) {
  ctx.font = size + "px 'Press Start 2P'"; ctx.textAlign = align || "left"; ctx.textBaseline = "alphabetic";
  if (shadow !== false) { ctx.fillStyle = "#000"; ctx.fillText(t, x + 3, y + 3); }
  ctx.fillStyle = col; ctx.fillText(t, x, y);
}
function wrap(t, maxW, font) { ctx.font = font; const w = t.split(/\s+/); const lines = []; let cur = ""; for (const x of w) { const tt = cur ? cur + " " + x : x; if (ctx.measureText(tt).width > maxW && cur) { lines.push(cur); cur = x; } else cur = tt; } if (cur) lines.push(cur); return lines; }

function drawBg() {
  const g = ctx.createLinearGradient(0, 0, 0, 260); g.addColorStop(0, "#120a33"); g.addColorStop(1, "#2a1460");
  ctx.fillStyle = g; ctx.fillRect(0, 0, Wd, 260);
  stars.forEach(s => { const a = 0.4 + 0.6 * Math.abs(Math.sin(simT / 700 + s.p)); ctx.fillStyle = "rgba(255,255,255," + a + ")"; ctx.fillRect(s.x, s.y, 2, 2); });
  // castle wall bricks
  for (let y = 150; y < 260; y += 20) for (let x = (y / 20 % 2) * 30; x < Wd; x += 60) { ctx.fillStyle = "#2b1f5c"; ctx.fillRect(x, y, 58, 18); ctx.fillStyle = "#35286e"; ctx.fillRect(x, y, 58, 3); }
  // windows with server racks glowing
  for (let i = 0; i < 5; i++) { const x = 90 + i * 250; ctx.fillStyle = "#0b0720"; ctx.fillRect(x, 40, 90, 110); for (let r = 0; r < 6; r++) { ctx.fillStyle = "#1c1446"; ctx.fillRect(x + 10, 50 + r * 16, 70, 12); const on = (Math.floor(simT / (180 + i * 40)) + r + i) % 3; ctx.fillStyle = on ? "#4cff8f" : "#ff3d6e"; ctx.fillRect(x + 14, 54 + r * 16, 5, 4); ctx.fillStyle = "#34e7ff"; ctx.fillRect(x + 24 + ((simT / 30 + r * 9) % 40), 54 + r * 16, 8, 4); } ctx.strokeStyle = "#5a46b0"; ctx.lineWidth = 4; ctx.strokeRect(x, 40, 90, 110); }
  // torches
  [40, 340, 590, 840, 1240].forEach((x, i) => { ctx.fillStyle = "#5a3a1a"; ctx.fillRect(x - 4, 170, 8, 30); const f = 6 + 3 * Math.sin(simT / 90 + i * 2); ctx.fillStyle = "#ffb000"; ctx.beginPath(); ctx.ellipse(x, 160, f * 0.8, f * 1.5, 0, 0, 7); ctx.fill(); ctx.fillStyle = "#fff3a0"; ctx.beginPath(); ctx.ellipse(x, 163, f * 0.35, f * 0.8, 0, 0, 7); ctx.fill(); const rg = ctx.createRadialGradient(x, 160, 4, x, 160, 110); rg.addColorStop(0, "rgba(255,170,40,.25)"); rg.addColorStop(1, "rgba(255,170,40,0)"); ctx.fillStyle = rg; ctx.fillRect(x - 110, 50, 220, 220); });
  // floor tiles
  for (let y = 260; y < Ht; y += 40) for (let x = 0; x < Wd; x += 40) { const k = ((x + y) / 40) % 2; ctx.fillStyle = k ? "#1d1640" : "#221a4b"; ctx.fillRect(x, y, 40, 40); ctx.fillStyle = "rgba(255,255,255,.03)"; ctx.fillRect(x, y, 40, 2); }
  ctx.fillStyle = "#3b2c80"; ctx.fillRect(0, 256, Wd, 6);
  // red danger carpet towards boss
  const cg = ctx.createLinearGradient(700, 0, 1280, 0); cg.addColorStop(0, "rgba(255,61,110,0)"); cg.addColorStop(1, "rgba(255,61,110," + (boss.active && !done ? 0.18 + 0.06 * Math.sin(simT / 300) : 0.04) + ")");
  ctx.fillStyle = cg; ctx.fillRect(700, 262, 580, 458);
}
function station(x, y, w, h, col, label, art) {
  ctx.fillStyle = "rgba(0,0,0,.35)"; ctx.fillRect(x - w / 2 + 6, y + 6, w, 10);
  art(x, y, w, h);
  ctx.font = "9px 'Press Start 2P'"; const tw = ctx.measureText(label).width + 14;
  ctx.fillStyle = "rgba(10,7,24,.85)"; ctx.fillRect(x - tw / 2, y + 18, tw, 18); ctx.strokeStyle = col; ctx.lineWidth = 2; ctx.strokeRect(x - tw / 2, y + 18, tw, 18);
  ctx.fillStyle = col; ctx.textAlign = "center"; ctx.fillText(label, x, y + 31);
}
function drawStations() {
  station(150, 330, 110, 80, "#4cdc7a", "LOGS", (x, y) => { ctx.fillStyle = "#5a3a1a"; ctx.fillRect(x - 55, y - 80, 110, 90); for (let r = 0; r < 3; r++) { ctx.fillStyle = "#3a240f"; ctx.fillRect(x - 50, y - 72 + r * 28, 100, 6); for (let i = 0; i < 6; i++) { ctx.fillStyle = ["#f7f1de", "#e8dcb5", "#fff7da"][(i + r) % 3]; ctx.fillRect(x - 46 + i * 16, y - 66 + r * 28, 12, 18); ctx.fillStyle = "#b9ad8a"; ctx.fillRect(x - 46 + i * 16, y - 60 + r * 28, 12, 2); } } });
  station(380, 320, 80, 90, "#c08bff", "METRICS", (x, y) => { ctx.fillStyle = "#4a4a6a"; ctx.fillRect(x - 22, y - 20, 44, 30); ctx.fillStyle = "#6a6a8a"; ctx.fillRect(x - 28, y - 26, 56, 8); const g = 0.6 + 0.4 * Math.sin(simT / 250); const rg = ctx.createRadialGradient(x, y - 56, 4, x, y - 56, 46); rg.addColorStop(0, "rgba(255,122,245," + (0.7 * g) + ")"); rg.addColorStop(1, "rgba(142,68,255,0)"); ctx.fillStyle = rg; ctx.fillRect(x - 50, y - 106, 100, 100); ctx.fillStyle = "#c08bff"; ctx.beginPath(); ctx.moveTo(x, y - 86); ctx.lineTo(x + 18, y - 56); ctx.lineTo(x, y - 28); ctx.lineTo(x - 18, y - 56); ctx.fill(); ctx.strokeStyle = "#fff"; ctx.lineWidth = 2; ctx.beginPath(); for (let i = 0; i < 6; i++) { const yy = y - 54 - Math.sin(i + simT / 300) * 6 - (i > 3 ? 12 : 0); i ? ctx.lineTo(x - 12 + i * 5, yy) : ctx.moveTo(x - 12, yy); } ctx.stroke(); });
  station(600, 330, 130, 70, "#ffa94d", "CHANGES", (x, y) => { ctx.fillStyle = "#7a4a1f"; ctx.fillRect(x - 65, y - 40, 130, 14); ctx.fillRect(x - 58, y - 26, 10, 36); ctx.fillRect(x + 48, y - 26, 10, 36); ctx.fillStyle = "#9aa3ad"; ctx.fillRect(x - 40, y - 58, 30, 18); ctx.fillStyle = "#34e7ff"; ctx.fillRect(x - 36, y - 54, 22, 10); ctx.fillStyle = "#ffd23f"; for (let i = 0; i < 3; i++) ctx.fillRect(x + 4 + i * 16, y - 52, 10, 12); ctx.fillStyle = "#ff8a1f"; ctx.fillRect(x + 4 + (Math.floor(simT / 400) % 3) * 16, y - 52, 10, 12); });
  station(470, 460, 140, 60, "#5b8cff", "WAR TABLE", (x, y) => { ctx.fillStyle = "#6b3e1f"; ctx.fillRect(x - 70, y - 30, 140, 30); ctx.fillStyle = "#e8dcb5"; ctx.fillRect(x - 56, y - 26, 112, 22); ctx.fillStyle = "#c3123d"; ctx.fillRect(x + 20, y - 20, 8, 8); ctx.fillStyle = "#2b6cff"; ctx.fillRect(x - 30, y - 18, 6, 6); ctx.fillRect(x - 10, y - 14, 6, 6); ctx.fillStyle = "#4a2a10"; ctx.fillRect(x - 64, y, 10, 14); ctx.fillRect(x + 54, y, 10, 14); });
  station(130, 560, 110, 50, "#ff6b8e", "POSTMORTEM", (x, y) => { ctx.fillStyle = "#7a2a3a"; ctx.fillRect(x - 55, y - 26, 110, 26); ctx.fillStyle = "#f7f1de"; ctx.fillRect(x - 30, y - 40, 50, 16); ctx.fillStyle = "#b9ad8a"; for (let i = 0; i < 3; i++) ctx.fillRect(x - 26, y - 37 + i * 4, 30 + (i % 2) * 8, 2); });
}
function drawBubble(a) {
  const b = a.bubble; if (!b) return;
  const font = "600 16px Inter";
  const lines = wrap(b.text, 300, font).slice(0, 4);
  const w = Math.max(...lines.map(l => ctx.measureText(l).width)) + 26, h = lines.length * 21 + 34;
  let x = a.x - w / 2, y = a.y - 110 - h;
  x = Math.max(8, Math.min(Wd - w - 8, x)); y = Math.max(8, y);
  const bad = b.kind === "retry" || b.kind === "fallback" || b.kind === "error";
  const edge = bad ? "#ff4d5e" : COLORS[a.h.id];
  ctx.fillStyle = "rgba(0,0,0,.4)"; ctx.fillRect(x + 5, y + 5, w, h);
  ctx.fillStyle = "#fbf8ff"; ctx.fillRect(x, y, w, h);
  ctx.fillStyle = edge; ctx.fillRect(x, y, w, 20);
  ctx.strokeStyle = "#0a0718"; ctx.lineWidth = 3; ctx.strokeRect(x, y, w, h);
  ctx.fillStyle = "#fbf8ff"; ctx.beginPath(); ctx.moveTo(Math.min(Math.max(a.x - 8, x + 10), x + w - 26), y + h - 1); ctx.lineTo(Math.min(Math.max(a.x + 8, x + 26), x + w - 10), y + h - 1); ctx.lineTo(a.x, a.y - 96); ctx.fill();
  pxText(a.h.name + (b.kind ? "  " + b.kind.toUpperCase().replace("_", " ") : ""), x + 10, y + 15, 9, "#0a0718", "left", false);
  ctx.font = font; ctx.fillStyle = "#1a1438"; ctx.textAlign = "left";
  lines.forEach((l, i) => ctx.fillText(l, x + 13, y + 40 + i * 21));
}
function drawHUD() {
  if (!boss.active) { pxText("PICK AN INCIDENT AND START A RAID", Wd / 2, 380, 18, "#ffd23f", "center"); pxText("six agents vs one outage", Wd / 2, 420, 11, "#9c95c9", "center"); return; }
  const x = 820, y = 26, w = 420;
  pxText("THE OUTAGE", x, y + 14, 12, "#ff3d6e");
  ctx.fillStyle = "#0a0718"; ctx.fillRect(x, y + 24, w, 22); ctx.fillStyle = "#3a0a1a"; ctx.fillRect(x + 3, y + 27, w - 6, 16);
  const g = ctx.createLinearGradient(x, 0, x + w, 0); g.addColorStop(0, "#ff3d6e"); g.addColorStop(1, "#ffd23f");
  ctx.fillStyle = g; ctx.fillRect(x + 3, y + 27, (w - 6) * Math.max(0, boss.shown) / 100, 16);
  pxText(Math.round(Math.max(0, boss.shown)) + " HP", x + w - 6, y + 40, 9, "#fff", "right", false);
  const title = (current && current.kind === "intake") ? current.text : (window.__title || "");
  if (title) pxText(title.slice(0, 44).toUpperCase(), 24, 30, 11, "#ece9ff");
  const st = window.__stats; if (st) pxText(st, 24, 52, 8, "#9c95c9", "left", false);
}
function draw() {
  ctx.setTransform(HD, 0, 0, HD, 0, 0);
  ctx.save();
  if (shake > 0) ctx.translate((Math.random() - 0.5) * shake, (Math.random() - 0.5) * shake);
  drawBg(); drawStations();
  if (boss.active) { const sc = 9 * (boss.appear > 0 ? (0.4 + 0.6 * Math.min(1, boss.appear)) : 1); drawBoss(ctx, 1040, 560, sc, simT, boss.shown, boss.flash, boss.dead); }
  const order = Object.values(AG).sort((a, b) => a.y - b.y);
  order.forEach(a => { const hop = a.walking ? Math.abs(Math.sin(simT / 90)) * 6 : Math.sin(simT / 400 + a.x) * 2; const st = a.stumble ? Math.sin(simT / 30) * 6 * a.stumble : 0; if (a.act > simT) { ctx.fillStyle = "rgba(255,210,63,.18)"; ctx.beginPath(); ctx.ellipse(a.x, a.y, 44, 12, 0, 0, 7); ctx.fill(); } drawHero(ctx, a.h, a.x - 6 * S + st, a.y - 16 * S - hop, S, simT + a.x * 10, {walk: a.walking, glow: a.glow}); pxText(a.h.name, a.x, a.y + 22, 8, COLORS[a.h.id], "center"); });
  shots.forEach(s => { const tx = 1040, ty = 420; const k = s.t, x = s.sx + (tx - s.sx) * k, y = s.sy + (ty - s.sy) * k - Math.sin(k * Math.PI) * 140; ctx.fillStyle = s.col; ctx.save(); ctx.translate(x, y); ctx.rotate(simT / 100); ctx.fillRect(-8, -8, 16, 16); ctx.fillStyle = "#fff"; ctx.fillRect(-3, -3, 6, 6); ctx.restore(); parts.push({x, y, vx: 0, vy: 0, life: 0.5, col: s.col, sz: 5}); });
  parts.forEach(p => { ctx.globalAlpha = Math.max(0, p.life); ctx.fillStyle = p.col; ctx.fillRect(p.x, p.y, p.sz, p.sz); }); ctx.globalAlpha = 1;
  floats.forEach(f => { ctx.globalAlpha = Math.min(1, f.life * 2); pxText(f.text, f.x, f.y, 12, f.col, "center"); }); ctx.globalAlpha = 1;
  order.forEach(drawBubble);
  if (stamp) { ctx.save(); ctx.translate(1010, 250); ctx.rotate(-0.15); ctx.globalAlpha = Math.min(1, stamp.life * 3); ctx.strokeStyle = stamp.col; ctx.lineWidth = 8; ctx.strokeRect(-190, -48, 380, 96); pxText(stamp.text, 0, 18, 38, stamp.col, "center"); ctx.font = "600 15px 'JetBrains Mono'"; ctx.fillStyle = "#fff"; ctx.textAlign = "center"; ctx.fillText(stamp.sub.slice(0, 40), 0, 76); ctx.restore(); }
  if (banner) { const a = Math.min(1, banner.life * 3); ctx.globalAlpha = a; ctx.font = "26px 'Press Start 2P'"; const w = ctx.measureText(banner.text).width + 60; const g = ctx.createLinearGradient(Wd / 2 - w / 2, 0, Wd / 2 + w / 2, 0); g.addColorStop(0, "#ff3d6e"); g.addColorStop(1, "#ffd23f"); ctx.fillStyle = g; ctx.fillRect(Wd / 2 - w / 2, 92, w, 64); ctx.strokeStyle = "#0a0718"; ctx.lineWidth = 4; ctx.strokeRect(Wd / 2 - w / 2, 92, w, 64); pxText(banner.text, Wd / 2, 137, 26, "#fff", "center"); ctx.globalAlpha = 1; }
  drawHUD();
  if (introOn) {
    const a = Math.min(1, simT / 900);
    ctx.globalAlpha = a; ctx.fillStyle = "rgba(10,7,24,.72)"; ctx.fillRect(0, 250, Wd, 230);
    ctx.font = "84px 'Press Start 2P'"; const w1 = ctx.measureText("RAID").width, w2 = ctx.measureText("ROOM").width; const x0 = Wd / 2 - (w1 + w2) / 2;
    pxText("RAID", x0, 380, 84, "#ffd23f", "left"); pxText("ROOM", x0 + w1, 380, 84, "#ff3d6e", "left");
    pxText("SIX AGENTS. EVIDENCE-GATED ROOT-CAUSE TRIAGE.", Wd / 2, 440, 16, "#ece9ff", "center");
    ctx.globalAlpha = 1;
  }
  ctx.restore();
}
let introOn = false;
window.intro = () => { introOn = true; boss.active = true; boss.appear = 1; boss.shown = 100; window.__title = "production incident"; };

// ---------- DOM side ----------
const $ = id => document.getElementById(id);
const feed = $("feed");
let lastRun = null, mode = "offline", activeES = null;
let reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
const SESSION_ID = (() => {
  try {
    let s = sessionStorage.getItem("raidroom_sid");
    if (!s) { s = "s-" + Math.random().toString(36).slice(2) + Date.now().toString(36); sessionStorage.setItem("raidroom_sid", s); }
    return s;
  } catch (e) { return "s-anon"; }
})();
function apiHeaders(extra) { return Object.assign({"X-Session-Id": SESSION_ID}, extra || {}); }
function skipAnimation() {
  while (queue.length) { const ev = queue.shift(); addFeed(ev); }
  done = true; boss.hp = 0; boss.shown = 0; boss.dead = 1;
  if (lastRun && lastRun.result) finish();
}
function esc(s) { return String(s).replace(/[&<>"]/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;"}[c])); }
function addFeed(ev) {
  if (CAPTURE) return;
  const li = document.createElement("li"); li.className = "k-" + ev.kind;
  li.innerHTML = "<span class=t>" + (ev.t_ms / 1000).toFixed(2) + "s</span><span class=a style='color:" + COLORS[ev.agent] + "'>" + ev.agent + "</span><span>" + esc(ev.text) + "</span>";
  feed.appendChild(li); feed.parentElement.scrollTop = feed.parentElement.scrollHeight;
  document.querySelectorAll(".hero").forEach(h => h.classList.toggle("act", h.dataset.id === ev.agent));
  const xp = document.querySelector(".hero[data-id=" + ev.agent + "] .xp i"); if (xp) xp.style.width = Math.min(100, AG[ev.agent].xp * 9) + "%";
}
function buildRoster() {
  const r = $("roster");
  HEROES.forEach(h => { const d = document.createElement("div"); d.className = "hero"; d.dataset.id = h.id; const c = document.createElement("canvas"); c.width = 72; c.height = 96; d.appendChild(c); const t = document.createElement("div"); t.innerHTML = "<b style='color:" + COLORS[h.id] + "'>" + h.name + "</b><small>" + h.role + "</small><div class=xp><i></i></div>"; d.appendChild(t); r.appendChild(d); const cx = c.getContext("2d"); drawHero(cx, h, 0, 14, 6, 0, {}); });
}
function renderTimeline(res) {
  const el = $("traceTimeline"); if (!el) return;
  const spans = res.spans || [];
  if (!spans.length) { el.innerHTML = ""; return; }
  const total = Math.max(1, res.stats.duration_ms || Math.max(...spans.map(s => s.end_ms)));
  el.innerHTML = "<h4>PER-AGENT TIMELINE</h4>" + spans.map(sp => {
    const left = Math.min(96, (sp.start_ms / total) * 100);
    const width = Math.max(4, ((sp.end_ms - sp.start_ms) / total) * 100);
    const prov = sp.provider ? " · " + esc(sp.provider) : "";
    const att = sp.attempts ? " (" + sp.attempts + "x)" : "";
    return "<div class='tl-row'><span class='tl-ag' style='color:" + (COLORS[sp.agent] || "#fff") + "'>" + esc(sp.agent) + "</span><div class='tl-bar-wrap'><div class='tl-bar' style='left:" + left.toFixed(1) + "%;width:" + Math.min(100 - left, width).toFixed(1) + "%;background:" + (COLORS[sp.agent] || "#34e7ff") + "' title='" + esc(sp.agent + ": " + sp.start_ms + "-" + sp.end_ms + "ms (" + sp.events + " events)" + prov + att) + "'></div></div><span class='tl-ms'>" + sp.duration_ms + "ms" + prov + "</span></div>";
  }).join("");
}
async function loadRecentRuns() {
  const el = $("recentRuns"); if (!el) return;
  try {
    const d = await (await fetch("/api/runs", {headers: apiHeaders()})).json();
    const list = (d.runs || []).slice(0, 8);
    if (!list.length) { el.innerHTML = ""; return; }
    el.innerHTML = "<h4>SESSION RUNS (24H RETENTION)</h4><ul class='runs-list'>" + list.map(r => "<li><span><b>" + esc(r.id) + "</b> " + esc(r.source) + " &rarr; " + esc(r.category || "err") + " (" + r.duration_ms + "ms)</span><button class='del-run' data-id='" + esc(r.id) + "'>Delete</button></li>").join("") + "</ul>";
    el.querySelectorAll(".del-run").forEach(b => b.onclick = async () => {
      await fetch("/api/runs/" + b.dataset.id, {method: "DELETE", headers: apiHeaders()});
      loadRecentRuns();
    });
  } catch (e) {}
}
function finish() {
  if (CAPTURE || !lastRun) return;
  const res = lastRun.result; if (!res) return;
  $("raid").disabled = false; $("raidPaste").disabled = false;
  $("lootEmpty").classList.add("hidden"); $("lootBody").classList.remove("hidden");
  const pct = Math.round(res.confidence * 100);
  $("conf").textContent = pct + "%"; $("ring").style.background = "conic-gradient(#4cff8f " + (pct * 3.6) + "deg,#241c52 0deg)";
  $("rcName").textContent = res.category_name;
  $("rcChange").textContent = res.culprit_change ? "culprit change " + res.culprit_change : "no change to blame";
  $("status").textContent = res.postmortem.status_update + (res.inferred_service ? " (Primary service inferred as " + res.inferred_service + ")" : "");
  if ($("advisory") && res.advisory_notice) $("advisory").textContent = res.advisory_notice;
  $("acts").innerHTML = res.actions.map(a => "<div class=act><span>" + esc(a.command) + "</span><span class='v " + a.verdict + "'>" + a.verdict.replace("_", " ").toUpperCase() + "</span></div>").join("");
  let cmpHtml = "";
  if (res.comparison && res.comparison.triggered) {
    cmpHtml = "<li><b>round 2 comparison</b> (" + esc(res.comparison.reason || "") + "): " + res.comparison.candidates.map(c => esc(c.category_name) + " [score " + c.rule_score + ", " + (c.metric_corroborated ? "metric yes" : "metric no") + ", change " + esc(c.matched_change || "none") + " -> " + esc(c.verdict.toUpperCase()) + "]").join(" vs ") + "</li>";
  }
  if ($("leadCard")) {
    const ml = res.model_lead;
    if (ml && ml.category_name) {
      $("leadCard").classList.remove("hidden");
      $("leadCard").innerHTML = "<div style=\"font-weight:700;color:#ffd23f;margin-bottom:4px\">LEAD ONLY: " + esc(ml.category_name) + "</div>" +
        (ml.verbatim_phrase ? "<div><b>Cited phrase:</b> &ldquo;" + esc(ml.verbatim_phrase) + "&rdquo; (" + esc((ml.evidence || []).join(", ") || "no IDs") + ")</div>" : "") +
        "<div style=\"color:#d4cef2;margin-top:3px\">" + esc(ml.reason || ml.advisory || "Not promoted: lacks category-specific corroboration.") + "</div>";
    } else if (res.mode === "live" && res.category === "inconclusive" && res.hypothesis_provider === "offline") {
      $("leadCard").classList.remove("hidden");
      $("leadCard").innerHTML = "<div style=\"font-weight:700;color:#b8b0e8\">NO LIVE LEAD THIS RUN</div><div style=\"color:#d4cef2;margin-top:3px\">Live model did not answer, so no lead this run. Recorded leads are in the Proof tab.</div>";
    } else {
      $("leadCard").classList.add("hidden"); $("leadCard").innerHTML = "";
    }
  }
  const prevEx = (lastBody && Array.isArray(lastBody.exclude_evidence)) ? lastBody.exclude_evidence : [];
  $("evid").innerHTML = cmpHtml +
    (prevEx.length ? "<li style=\"color:#ffd23f\"><b>excluded so far:</b> " + esc(prevEx.join(", ")) + " <button id=\"resetEv\" class=\"ghost\" style=\"margin-left:6px;padding:2px 6px;font-size:11px\">Reset exclusions</button></li>" : "") +
    res.evidence.map(e => "<li><label style=\"cursor:pointer\"><input type=\"checkbox\" class=\"evChk\" data-id=\"" + esc(e.id) + "\" checked> <b>" + esc(e.id) + "</b>" + (e.id.startsWith("M:") ? " <span style=\"color:#ffd23f;font-size:11px\">(removes whole series)</span>" : "") + " " + esc(e.text) + "</label></li>").join("") +
    (res.evidence.length ? "<li style=\"list-style:none;margin-top:6px\"><button id=\"rerunEv\" class=\"btn\">Rerun without unchecked evidence</button></li>" : "") +
    (res.quarantined.length ? "<li><b>quarantined</b> " + esc(res.quarantined.join(", ")) + " (untrusted text, never sent to a model)</li>" : "");
  if ($("rerunEv")) $("rerunEv").onclick = () => {
    const unchecked = [...document.querySelectorAll(".evChk")].filter(c => !c.checked).map(c => c.dataset.id);
    const mergedEx = [...new Set([...prevEx, ...unchecked])];
    const base = lastBody ? Object.assign({}, lastBody) : {scenario: $("scenario").value, mode, chaos: $("chaos").value / 100};
    base.exclude_evidence = mergedEx;
    startRun(base);
  };
  if ($("resetEv")) $("resetEv").onclick = () => {
    const base = lastBody ? Object.assign({}, lastBody) : {scenario: $("scenario").value, mode, chaos: $("chaos").value / 100};
    delete base.exclude_evidence;
    startRun(base);
  };
  const p = res.postmortem;
  $("post").innerHTML = "<h4>STATUS PAGE</h4><p>" + esc(p.status_update) + "</p><h4>FOR ENGINEERS</h4><p>" + esc(p.summary) + "</p><h4>TIMELINE</h4><ul>" + res.timeline.map(t => "<li>" + esc(t.ts.slice(11, 16)) + " UTC " + esc(t.event) + (t.evidence ? " [" + esc(t.evidence) + "]" : "") + "</li>").join("") + "</ul><h4>NEXT STEPS</h4><ul>" + (p.next_steps || []).map(s => "<li>" + esc(s) + "</li>").join("") + "</ul>";
  const s = res.stats;
  renderTimeline(res); loadRecentRuns();
  $("traceStats").innerHTML = "events " + s.events + "<br>duration " + s.duration_ms + " ms<br>model calls " + s.model_calls + "<br>retries " + s.retries + "<br>fallbacks " + s.fallbacks + "<br>invalid model output " + s.invalid_json + "<br>injected faults " + s.injected_faults + "<br>offline answers " + s.offline_answers + "<br>engine " + res.mode;
}
async function loadProof() {
  try {
    const d = await (await fetch("/api/eval")).json();
    let h = "";
    for (const m of ["offline", "live"]) { if (!d[m]) continue; const s = d[m].summary; const lbl = m === "live" ? "live engine (commit b6af9b4 paced 30-bundle Render 45 s run)" : "offline engine (current 30-bundle run)"; h += "<b>" + lbl + "</b><table><tr><th>set</th><th>root cause</th><th>culprit change</th></tr>"; for (const [k, v] of Object.entries(d[m].sets)) h += "<tr><td>" + k + "</td><td>" + v.category_ok + "/" + v.n + "</td><td>" + v.change_ok + "/" + v.n + "</td></tr>"; h += "</table>"; if (m === "live" && s) { h += "<p>Render 45 s latency run (commit b6af9b4, 40 s server deadline, 14 s call timeout): median " + (s.median_ms / 1000).toFixed(1) + " s, p95 " + (s.p95_ms / 1000).toFixed(1) + " s, max " + (s.max_ms / 1000).toFixed(1) + " s (" + s.within_45s + "/" + s.n + " within budget; " + s.fully_model_run + "/" + s.n + " full, " + (s.partial_live ?? 0) + "/" + s.n + " partial live with " + s.total_live_answers + " Z.ai answers, " + (s.offline_only ?? 0) + "/" + s.n + " offline fallback; 1 audited template replacement on public/pub-06).</p>"; } if (m === "offline" && s) { h += "<p>Offline latency: median " + s.median_ms + " ms, p95 " + s.p95_ms + " ms, max " + s.max_ms + " ms (" + s.template_replacements + " template replacements).</p>"; } if (d[m].chaos) { const c = d[m].chaos; h += "<p>Chaos test at " + Math.round(c.rate * 100) + "% fault rate: " + c.same_answer + " of " + c.runs + " runs finished with the same answer after " + c.injected_faults + " injected faults.</p>"; } } if (d.hard) { const ho = d.hard.offline_only || {}; const hl = d.hard.live_quality_run || d.hard.live_plus_verification || {}; h += "<b>hard " + (ho.n ?? 23) + "-bundle set (" + (ho.dev_hard?.n ?? 10) + " dev_hard + " + (ho.held_out?.n ?? 13) + " held_out)</b><p>Rules-only: " + ho.ok + "/" + ho.n + " (dev_hard " + (ho.dev_hard?.ok ?? "?") + "/" + (ho.dev_hard?.n ?? 10) + ", held_out " + (ho.held_out?.ok ?? "?") + "/" + (ho.held_out?.n ?? 13) + "; Round 2 flipped " + (ho.round2_verdict_changed ?? 0) + "/" + (ho.round2_triggered ?? 0) + ").</p><p>Local open-weights quality run (Qwen2.5-1.5B-Instruct + JSON-schema decoding, $0, separate from 45 s Render run): " + hl.ok + "/" + hl.n + " (" + (hl.fully_model_run ?? 0) + "/" + hl.n + " full, " + (hl.partial_live ?? 0) + " partial, " + (hl.offline_only ?? 0) + " offline; " + (hl.model_leads_matching_label ?? 0) + "/" + (hl.model_leads_emitted ?? 0) + " inconclusive model leads matched label; " + (hl.model_verified_claims ?? 0) + " model-written claims verified, " + (hl.model_rejected_claims ?? 0) + " model-written claims rejected, " + (hl.offline_verified_claims ?? 0) + " offline-verified, 0 leaked).</p>"; } if (d.hard_zai && d.hard_zai.summary) { const hz = d.hard_zai.summary; h += "<b>hosted Z.ai hard 23-bundle quality run (glm-4.5-flash, $0)</b><p>" + hz.ok + "/" + hz.n + " final verdicts (" + hz.fully_model_run + " full, " + hz.partial_live + " partial, " + hz.offline_only + " offline); " + hz.model_leads_matching_label + "/" + hz.model_leads_emitted + " advisory leads matched label (" + hz.hard20_false_leads + " unpromoted lead on hard-20 decoy); " + hz.model_verified_claims + " model-written claims verified, " + hz.model_rejected_claims + " rejected, " + hz.offline_verified_claims + " offline-verified.</p>"; } if (d.loghub) { const lh = Array.isArray(d.loghub) ? d.loghub : (d.loghub.files || d.loghub.datasets || []); const totL = lh.reduce((a, x) => a + (x.lines || 0), 0); const totTs = lh.reduce((a, x) => a + (x.parsed_ts || 0), 0); h += "<b>real public logs (LogPAI Loghub)</b><p>" + lh.length + " unmodified 250-line excerpts (Apache, HDFS, Linux, ZooKeeper): " + totTs + "/" + totL + " (" + (totL ? ((totTs / totL) * 100).toFixed(1) : "0") + "%) lines parsed with timestamp and service/component; all 4 returned inconclusive (0 false all-clears on warning clusters, 0 hallucinated root causes).</p>"; }
    h += "<p style='color:#9c95c9;margin-top:8px'>dev and holdout are synthetic bundles (scenarios/gen.py). public contains 4 reconstructions of published postmortems (Cloudflare, GitHub, Fastly, AWS Kinesis) plus 2 common production failure patterns (Kafka consumer lag, canary feature flag).</p>";
    $("proof").innerHTML = h;
  } catch (e) { $("proof").textContent = "Eval results not available."; }
}
function reset() {
  queue = []; nextAt = simT + 200; done = false; current = null; stamp = null; banner = null; shots = []; floats = [];
  boss = {hp: 100, shown: 100, flash: 0, dead: 0, appear: 0, active: false};
  for (const id in AG) { const a = AG[id]; a.bubble = null; a.xp = 0; walk(id, "home"); }
  if (activeES) { activeES.close(); activeES = null; }
  lastRun = null;
  if (!CAPTURE) { feed.innerHTML = ""; $("evid").innerHTML = ""; $("post").textContent = "Raid in progress..."; if ($("leadCard")) { $("leadCard").classList.add("hidden"); $("leadCard").innerHTML = ""; } if ($("traceTimeline")) $("traceTimeline").innerHTML = ""; $("traceStats").innerHTML = ""; $("lootBody").classList.add("hidden"); $("lootEmpty").classList.remove("hidden"); $("lootEmpty").textContent = "Raid in progress..."; document.querySelectorAll(".hero .xp i").forEach(i => i.style.width = "0"); }
}
async function startRun(body) {
  lastBody = Object.assign({}, body);
  reset();
  if (!CAPTURE) { $("err").classList.add("hidden"); $("raid").disabled = true; $("raidPaste").disabled = true; }
  if (body.mode === "live" && $("consentChk")) body.provider_consent = !!$("consentChk").checked;
  const r = await fetch("/api/run", {method: "POST", headers: apiHeaders({"Content-Type": "application/json"}), body: JSON.stringify(body)});
  const j = await r.json();
  if (!r.ok) { if (!CAPTURE) { $("err").textContent = j.error || "error"; $("err").classList.remove("hidden"); $("raid").disabled = false; $("raidPaste").disabled = false; } return; }
  lastRun = {id: j.id, events: [], result: null};
  $("modeChip").textContent = j.mode === "live" ? "LIVE MODELS" : "OFFLINE ENGINE"; $("modeChip").classList.toggle("live", j.mode === "live");
  if (CAPTURE) { // wait for the whole trace so playback is deterministic
    let d; do { await new Promise(r => setTimeout(r, 300)); d = await (await fetch("/api/runs/" + j.id)).json(); } while (!d.done);
    lastRun.result = d.result; queue = d.events.slice(); window.__title = d.result.incident.title;
    window.__stats = d.result.stats.events + " events, " + d.result.stats.duration_ms + " ms, engine " + d.result.mode + (d.result.stats.injected_faults ? ", " + d.result.stats.injected_faults + " injected faults" : "");
    return d;
  }
  const esUrl = j.stream.includes("session=") ? j.stream : (j.stream + "?session=" + encodeURIComponent(SESSION_ID));
  const es = new EventSource(esUrl); activeES = es;
  es.addEventListener("step", e => { const ev = JSON.parse(e.data); lastRun.events.push(ev); if (reducedMotion) { addFeed(ev); } else { queue.push(ev); } if (ev.kind === "intake") window.__title = ev.text.replace("Incident: ", ""); });
  es.addEventListener("result", e => { const d = JSON.parse(e.data); lastRun.result = d.result; es.close(); activeES = null; if (d.result) { window.__stats = d.result.stats.events + " events in " + d.result.stats.duration_ms + " ms, engine " + d.result.mode; finish(); if (reducedMotion) { done = true; boss.hp = 0; boss.shown = 0; boss.dead = 1; } } if (d.error) { $("err").textContent = d.error; $("err").classList.remove("hidden"); $("raid").disabled = false; $("raidPaste").disabled = false; } });
  es.onerror = () => { es.close(); };
}
window.startCapture = (scenario, m, chaos) => startRun({scenario, mode: m || "offline", chaos: chaos || 0});
window.seek = (ms) => { const stepMs = 1000 / 30; while (simT + stepMs <= ms) update(stepMs); draw(); };
window.setSpeed = (v) => { speed = v; };
window.planLen = () => queue.reduce((t, e) => t + (BASE_DELAY[e.kind] || 1150), 200);
window.simTime = () => simT; window.queueLen = () => queue.length; window.isDone = () => done && !queue.length;

async function init() {
  if (CAPTURE) { draw(); return; }
  buildRoster();
  const d = await (await fetch("/api/scenarios")).json();
  $("scenario").innerHTML = d.scenarios.map(s => "<option value='" + s.id + "'>" + s.id + "  " + esc(s.title) + "</option>").join("");
  if (Q.get("scenario")) $("scenario").value = Q.get("scenario");
  if (!d.live_available) { $("liveBtn").disabled = true; $("liveBtn").title = "No model keys on this server"; }
  document.querySelectorAll("#modeSeg button").forEach(b => b.onclick = () => { if (b.disabled) return; mode = b.dataset.mode; document.querySelectorAll("#modeSeg button").forEach(x => x.classList.toggle("on", x === b)); if ($("consentWrap")) $("consentWrap").classList.toggle("hidden", mode !== "live"); });
  $("chaos").oninput = () => $("chaosVal").textContent = $("chaos").value + "%";
  $("speed").onclick = () => { speed = speed === 1 ? 2 : speed === 2 ? 4 : 1; $("speed").textContent = speed + "x"; };
  $("pasteBtn").onclick = () => $("paste").classList.toggle("hidden");
  $("raid").onclick = () => startRun({scenario: $("scenario").value, mode, chaos: $("chaos").value / 100});
  if ($("skipBtn")) $("skipBtn").onclick = skipAnimation;
  if ($("reducedMotion")) { $("reducedMotion").checked = reducedMotion; $("reducedMotion").onchange = () => { reducedMotion = $("reducedMotion").checked; if (reducedMotion) skipAnimation(); }; }
  document.querySelectorAll("[data-challenge]").forEach(b => b.onclick = () => startRun({scenario: $("scenario").value, challenge: b.dataset.challenge, mode, chaos: $("chaos").value / 100}));
  $("raidPaste").onclick = () => {
    const promUrl = $("pPromUrl") ? $("pPromUrl").value.trim() : "";
    const promQuery = $("pPromQuery") ? $("pPromQuery").value.trim() : "";
    const nowIso = new Date().toISOString();
    const startIso = new Date(Date.now() - 3600 * 1000).toISOString();
    const body = {logs: $("pLogs").value, metrics: $("pMetrics").value, changes: $("pChanges").value, github_repo: ($("pRepo") ? $("pRepo").value.trim() : ""), mode, chaos: $("chaos").value / 100};
    if (promUrl && promQuery) body.prometheus = {base_url: promUrl, query: promQuery, start: startIso, end: nowIso};
    startRun(body);
  };
  document.querySelectorAll(".tabbar button").forEach(b => b.onclick = () => { document.querySelectorAll(".tabbar button").forEach(x => x.classList.toggle("on", x === b)); document.querySelectorAll(".tab").forEach(t => t.classList.toggle("hidden", t.id !== "tab-" + b.dataset.tab)); });
  $("dl").onclick = () => { if (!lastRun) return; fetch("/api/runs/" + lastRun.id, {headers: apiHeaders()}).then(r => r.json()).then(d => { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([JSON.stringify(d, null, 1)], {type: "application/json"})); a.download = "raidroom-trace-" + lastRun.id + ".json"; a.click(); }); };
  loadProof(); loadRecentRuns();
  let last = performance.now();
  const loop = (now) => { update(Math.min(50, now - last)); last = now; draw(); requestAnimationFrame(loop); };
  requestAnimationFrame(loop);
  if (Q.has("autoplay")) $("raid").click();
}
document.fonts && document.fonts.ready ? document.fonts.ready.then(init) : init();
})();
