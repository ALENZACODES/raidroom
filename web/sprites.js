// Pixel sprites drawn in code for RaidRoom. Every map below is original to this project.
const BODY = [
  "............",
  "............",
  "....HHHH....",
  "...HHHHHH...",
  "...HSSSSH...",
  "...SESSES...",
  "...SSSSSS...",
  "....SMMS....",
  "..CCCCCCCC..",
  ".CCCAAAACCC.",
  ".SCCCCCCCCS.",
  ".SCCCCCCCCS.",
  "..CCDDDDCC..",
  "..DDD..DDD..",
  "..DD....DD..",
  ".BBB....BBB."];
const HATS = {
  captain: {y: 0, rows: ["............", "..KKKKKKKK..", ".KKKKAAKKKK.", "...KKKKKK..."]},
  scout:   {y: 1, rows: ["....HHHH....", "...HHHHHH...", "..HHHHHHHH..", "..HH....HH..", "..HH....HH.."]},
  oracle:  {y: -4, rows: [".....KK.....", ".....KK.....", "....KKKK....", "....KAKK....", "...KKKKKK...", "...KKKAKK...", "..KKKKKKKK..", ".KKKKKKKKKK."]},
  tinker:  {y: 4, rows: ["...........", "..AAAKKAAA..".slice(0, 12)], gog: true},
  warden:  {y: 1, rows: ["....KKKK....", "...KKKKKK...", "..KKKAAKKK..", "..KK....KK..", "..KKK..KKK.."]},
  bard:    {y: 0, rows: [".........A..", "........AA..", "..KKKKKKA...", "..KKKKKKK..."]},
};
const HEROES = [
  {id: "captain", name: "CAPTAIN", role: "Plans, routes, decides", P: {C: "#2b6cff", D: "#173a8c", A: "#ffd23f", K: "#1b1f3b", H: "#6b3e1f", S: "#f2c29b", B: "#3a2a1a", E: "#111", M: "#c0705a"}, item: "flag"},
  {id: "scout", name: "SCOUT", role: "Reads logs", P: {C: "#2fb45a", D: "#1d6e38", A: "#a3f7b5", K: "#2fb45a", H: "#24924a", S: "#e0a97a", B: "#2f2414", E: "#111", M: "#b0604a"}, item: "glass"},
  {id: "oracle", name: "ORACLE", role: "Reads metrics", P: {C: "#8e44ff", D: "#4e1fa0", A: "#ff7af5", K: "#7a35e8", H: "#e6e3ff", S: "#f0c9a8", B: "#2a1a4a", E: "#111", M: "#c0705a"}, item: "orb"},
  {id: "tinker", name: "TINKER", role: "Reads change history", P: {C: "#ff8a1f", D: "#9c4a00", A: "#5be1ff", K: "#3a3a3a", H: "#d9502a", S: "#d99a6c", B: "#3a2a1a", E: "#111", M: "#a0503a"}, item: "wrench"},
  {id: "warden", name: "WARDEN", role: "Verifies citations & policy", P: {C: "#b8c4d6", D: "#6d7b91", A: "#34e7ff", K: "#9aa8bd", H: "#444", S: "#f2c29b", B: "#4a5466", E: "#111", M: "#c0705a"}, item: "shield"},
  {id: "bard", name: "BARD", role: "Writes the postmortem", P: {C: "#ff3d6e", D: "#a0163c", A: "#ffe066", K: "#ff3d6e", H: "#3b2210", S: "#f2c29b", B: "#3a1a22", E: "#111", M: "#c0705a"}, item: "quill"},
];

function drawHero(ctx, h, x, y, s, t, opts) {
  opts = opts || {};
  const P = h.P;
  const blink = Math.floor(t / 180) % 23 === 0;
  const px = (cx, cy, col) => { ctx.fillStyle = col; ctx.fillRect(Math.round(x + cx * s), Math.round(y + cy * s), Math.ceil(s), Math.ceil(s)); };
  // shadow
  ctx.fillStyle = "rgba(0,0,0,.35)";
  ctx.beginPath(); ctx.ellipse(x + 6 * s, y + 16 * s, 5 * s, 1.3 * s, 0, 0, Math.PI * 2); ctx.fill();
  const step = opts.walk ? Math.floor(t / 120) % 2 : 0;
  BODY.forEach((row, ry) => {
    for (let rx = 0; rx < row.length; rx++) {
      let ch = row[rx];
      if (ch === ".") continue;
      if (ch === "E" && blink) ch = "S";
      let yy = ry;
      if (ry >= 13 && step) { if ((rx < 6) === (ry % 2 === 0)) continue; }
      px(rx, yy, P[ch] || "#f0f");
    }
  });
  const hat = HATS[h.id];
  if (hat) hat.rows.forEach((row, ry) => { for (let rx = 0; rx < row.length; rx++) { const ch = row[rx]; if (ch !== ".") px(rx, hat.y + ry, P[ch] || "#f0f"); } });
  if (h.id === "tinker") { px(3, 5, P.A); px(4, 5, P.A); px(7, 5, P.A); px(8, 5, P.A); px(5, 5, P.K); px(6, 5, P.K); }
  drawItem(ctx, h, x + 10.5 * s, y + 8 * s, s, t, opts);
}

function drawItem(ctx, h, x, y, s, t, opts) {
  const P = h.P;
  const r = (cx, cy, w, hh, col) => { ctx.fillStyle = col; ctx.fillRect(x + cx * s, y + cy * s, w * s, hh * s); };
  switch (h.item) {
    case "flag": r(0, -6, 0.6, 10, "#c9a26b"); r(0.6, -6, 4, 3, P.A); r(1.4, -5.3, 1.6, 1.4, P.C); break;
    case "glass": r(0, 0, 3.5, 1.2, "#c9a26b"); r(3.2, -0.3, 1.6, 1.8, "#9ad7ff"); break;
    case "orb": {
      const g = 0.6 + 0.4 * Math.sin(t / 200);
      ctx.fillStyle = "rgba(255,122,245," + (0.25 * g) + ")"; ctx.beginPath(); ctx.arc(x + 1.5 * s, y - 1 * s, 3.5 * s, 0, 7); ctx.fill();
      r(0.3, -2.2, 2.4, 2.4, P.A); r(0.8, -1.8, 0.8, 0.8, "#fff"); r(1, 0.2, 1, 4, "#7a4a1f"); break;
    }
    case "wrench": r(0, -1, 1, 5, "#9aa3ad"); r(-0.6, -2, 2.2, 1.2, "#cfd6de"); r(-0.6, -2, 0.7, 0.6, "#0a0718"); break;
    case "shield": {
      const glow = opts.glow || 0;
      if (glow > 0) { ctx.fillStyle = "rgba(52,231,255," + (0.5 * glow) + ")"; ctx.beginPath(); ctx.arc(x + 1.5 * s, y + 1.5 * s, (5 + 6 * (1 - glow)) * s, 0, 7); ctx.fill(); }
      r(-1, -2, 4, 5, P.D); r(-0.5, -1.5, 3, 4, P.C); r(0.6, -1, 0.8, 3, P.A); r(-0.2, 0, 2.4, 0.8, P.A); break;
    }
    case "quill": r(0, -3, 0.6, 5, "#fff3c4"); r(0.6, -3, 1.4, 2.5, P.A); r(-1.5, 1.5, 3, 2.2, "#f7f1de"); r(-1.2, 2, 2.4, 0.3, "#b9ad8a"); break;
  }
}

function drawBoss(ctx, x, y, s, t, hp, flash, dead) {
  // The Outage: an original slime creature made of glitches
  const wob = Math.sin(t / 260) * 0.6;
  const w = 26, h = 20;
  ctx.save();
  if (dead > 0) { ctx.globalAlpha = Math.max(0, 1 - dead); }
  ctx.fillStyle = "rgba(0,0,0,.4)"; ctx.beginPath(); ctx.ellipse(x, y + 2 * s, 15 * s, 3 * s, 0, 0, 7); ctx.fill();
  const body = flash > 0 ? "#ffffff" : "#c3123d";
  const dark = flash > 0 ? "#ffd6de" : "#7a0a26";
  for (let row = 0; row < h; row++) {
    const k = row / h;
    const half = Math.round((Math.sin(Math.PI * Math.min(1, k * 1.15 + 0.05)) * 0.5 + 0.5 * k) * (w / 2) + wob * (1 - k));
    for (let c = -half; c < half; c++) {
      const glitch = (Math.floor(t / 90) + row * 7 + c * 3) % 37 === 0;
      ctx.fillStyle = glitch ? "#34e7ff" : (c < -half + 2 || row > h - 3 ? dark : body);
      ctx.fillRect(x + c * s, y - (h - row) * s, s + 0.5, s + 0.5);
    }
  }
  // eyes and mouth
  const ey = y - 13 * s;
  const look = Math.sin(t / 900) * 1.2;
  ctx.fillStyle = "#fff"; ctx.fillRect(x - 7 * s, ey, 5 * s, 4 * s); ctx.fillRect(x + 2 * s, ey, 5 * s, 4 * s);
  ctx.fillStyle = "#1a0010"; ctx.fillRect(x + (-5.5 + look) * s, ey + 1 * s, 2 * s, 2 * s); ctx.fillRect(x + (3.5 + look) * s, ey + 1 * s, 2 * s, 2 * s);
  ctx.fillStyle = "#ffd23f"; ctx.fillRect(x - 8 * s, ey - 2 * s, 6 * s, 1 * s); ctx.fillRect(x + 2 * s, ey - 2 * s, 6 * s, 1 * s);
  ctx.fillStyle = "#1a0010"; ctx.fillRect(x - 5 * s, y - 7 * s, 10 * s, 2 * s);
  for (let i = 0; i < 4; i++) { ctx.fillStyle = "#fff"; ctx.fillRect(x + (-4.5 + i * 2.6) * s, y - 7 * s, 1 * s, 1 * s); }
  // horns that read like error marks
  ctx.fillStyle = "#ffd23f"; ctx.fillRect(x - 10 * s, y - 21 * s, 2 * s, 4 * s); ctx.fillRect(x + 8 * s, y - 21 * s, 2 * s, 4 * s);
  ctx.restore();
}

window.HEROES = HEROES; window.drawHero = drawHero; window.drawBoss = drawBoss;
