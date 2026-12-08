"use strict";
(() => {
const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
const chapters = $$(".ch"), cv = $("#gl");

// Simulation only. NOT the Token v2 derivation.
const hash = (s) => [...s].reduce((h, c) => Math.imul(h ^ c.codePointAt(0), 16777619) >>> 0, 2166136261);
const make = (seed, n, set) => { let x = hash(seed) || 1; return Array.from({ length: n }, () => { x ^= x << 13; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return set[x % set.length]; }).join(""); };
const ALNUM = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789", FULL = ALNUM + "!@#$%&*?";
let mode = "full", held = false, slow = false;
const output = () => {
  const s = $("#site").value.trim().toLowerCase();
  if (!s) return "name a site";
  return mode === "pin" ? `${make(s + 4, 4, "0123456789")}\n${make(s + 6, 6, "0123456789")}` : make(s + mode, 20, mode === "full" ? FULL : ALNUM).replace(/(.{10})/, "$1\n");
};

// Chapter rail
const rail = $("#rail");
const links = chapters.map((c, i) => {
  c.id ||= "ch" + i;
  const a = document.createElement("a"), t = document.createElement("span");
  a.href = "#" + c.id; t.textContent = c.dataset.name; a.append(t); rail.append(a); return a;
});

const identity = () => {
  const v = ["#first", "#last", "#secret"].map((q) => $(q).value);
  return v.some(Boolean) ? JSON.stringify(v) : "";
};

// Shapes. Coordinates are in a roughly -1..1 box.
const N = innerWidth < 820 ? 9000 : 22000;
const seeds = Float32Array.from({ length: N }, () => Math.random());
const R = (i, k) => { const v = Math.sin(i * 12.9898 + k * 78.233) * 43758.5453; return v - Math.floor(v); };
const TAU = Math.PI * 2;
function fill(fn) { const a = new Float32Array(N * 3); for (let i = 0; i < N; i++) a.set(fn(i), i * 3); return a; }
function textShape(text) {
  const w = 1200, h = 600, c = document.createElement("canvas"); c.width = w; c.height = h;
  const o = c.getContext("2d", { willReadFrequently: true }), lines = text.split("\n");
  o.font = "500 200px GeistMono, monospace";
  const maxLineW = Math.max(1, ...lines.map((l) => o.measureText(l).width));
  const size = Math.min(250, 200 * 1150 / maxLineW);
  o.font = `500 ${size}px GeistMono, monospace`; o.textAlign = "center"; o.textBaseline = "middle";
  lines.forEach((l, i) => o.fillText(l, w / 2, h / 2 + (i - (lines.length - 1) / 2) * size * 1.2));
  const d = o.getImageData(0, 0, w, h).data, pts = [];
  for (let y = 0; y < h; y += 3) for (let x = 0; x < w; x += 3) if (d[(y * w + x) * 4 + 3] > 128) pts.push([x, y]);
  return fill((i) => { const p = pts[(R(i, 1) * pts.length) | 0] || [600, 300]; return [(p[0] - 600 + R(i, 2) * 3) / 520, (300 - p[1] + R(i, 3) * 3) / 520, (R(i, 4) - 0.5) * 0.02]; });
}
function iconShape(seed) {
  const bits = make(seed, 15, "01"), on = [];
  for (let y = 0; y < 5; y++) for (let x = 0; x < 5; x++) if (bits[y * 3 + Math.min(x, 4 - x)] === "1") on.push([x, y]);
  if (!on.length) on.push([2, 2]);
  return fill((i) => { const [x, y] = on[i % on.length]; return [(x - 2 + (R(i, 1) - 0.5) * 0.86) * 0.34, (2 - y + (R(i, 2) - 0.5) * 0.86) * 0.34, (R(i, 3) - 0.5) * 0.16]; });
}
function logoShape() {
  const c = document.createElement("canvas"); c.width = 1100; c.height = 120;
  const o = c.getContext("2d", { willReadFrequently: true });
  o.scale(3.2, 3.2);
  $$(".brand path").forEach((p) => o.fill(new Path2D(p.getAttribute("d"))));
  const d = o.getImageData(0, 0, 1100, 120).data, pts = [];
  for (let y = 0; y < 120; y += 2) for (let x = 0; x < 1100; x += 2) if (d[(y * 1100 + x) * 4 + 3] > 128) pts.push([x, y]);
  return fill((i) => { const p = pts[(R(i, 1) * pts.length) | 0] || [550, 60]; return [(p[0] - 550 + R(i, 2) * 2) / 520, (57 - p[1] + R(i, 3) * 2) / 520, (R(i, 4) - 0.5) * 0.03]; });
}
const shapes = {
  sphere: () => fill((i) => { const y = 1 - 2 * (i + 0.5) / N, r = Math.sqrt(1 - y * y), a = i * 2.39996, k = 0.82 + (R(i, 1) > 0.93 ? R(i, 2) * 0.18 : 0); return [Math.cos(a) * r * k, y * k, Math.sin(a) * r * k]; }),
  cube: () => fill((i) => {
    const p = [R(i, 1) * 2 - 1, R(i, 2) * 2 - 1, R(i, 3) * 2 - 1];
    const axis = i % 3;
    if (i % 4) { p[axis] = Math.sign(p[axis]) || 1; const b = (axis + 1) % 3; p[b] = Math.round(p[b] * 7) / 7; }
    else { p[axis] = Math.sign(p[axis]) || 1; const b = (axis + 1) % 3; p[b] = Math.sign(p[b]) || 1; }
    return p.map((v) => v * 0.6);
  }),
  dust: () => fill((i) => { const y = R(i, 1) * 2 - 1, a = R(i, 2) * TAU, q = Math.sqrt(1 - y * y), r = 0.95 + Math.pow(R(i, 3), 3) * 0.6; return [Math.cos(a) * q * r, y * r, Math.sin(a) * q * r]; }),
  rings: () => identity() ? iconShape(identity()) : fill((i) => {
    const a = R(i, 1) * TAU, t = (R(i, 2) - 0.5) * 0.045, r = 0.9 + t, x = Math.cos(a) * r, y = Math.sin(a) * r, z = (R(i, 3) - 0.5) * 0.045;
    return [[x, y, z], [x, z, y], [z, y, x]][i % 3];
  }),
  knot: () => fill((i) => {
    const t = R(i, 1) * TAU, u = R(i, 2) * TAU, r = 0.5 + 0.2 * Math.cos(3 * t), w = 0.11;
    return [r * Math.cos(2 * t) + w * Math.cos(u) * Math.cos(2 * t), r * Math.sin(2 * t) + w * Math.cos(u) * Math.sin(2 * t), 0.28 * Math.sin(3 * t) + w * Math.sin(u)];
  }),
  text: () => textShape(held ? output() : "••••••••••\n••••••••••"),
  speed: () => textShape(slow ? "55s" : "0.1s"),
  logo: () => logoShape()
};

const gl = cv.getContext("webgl", { antialias: true, alpha: true, premultipliedAlpha: true });
const NAMES = ["t", "time", "dpr", "flatA", "flatB", "aspect", "scale", "offA", "offB", "mouse", "wake", "hover", "shatter", "tilt", "intro", "ink", "accent", "dot"];
let prog, bufA, bufB, uni = {}, W = 0, H = 0;
if (gl) {
  const sh = (type, src) => { const s = gl.createShader(type); gl.shaderSource(s, src); gl.compileShader(s); return s; };
  prog = gl.createProgram();
  gl.attachShader(prog, sh(gl.VERTEX_SHADER, `
    attribute vec3 a,b; attribute float s;
    uniform float t,time,dpr,flatA,flatB,aspect,scale,intro,dot,hover,shatter;
    uniform vec2 offA,offB,mouse,wake,tilt;
    varying float vA,vS,vSoft;
    vec3 turn(vec3 p,float f){
      float y=(time*.11+tilt.x)*(1.-f)+tilt.x*.06*f, x=(.3+tilt.y)*(1.-f)+tilt.y*.12*f;
      p.xz=mat2(cos(y),-sin(y),sin(y),cos(y))*p.xz;
      p.yz=mat2(cos(x),-sin(x),sin(x),cos(x))*p.yz;
      return p;
    }
    void main(){
      float k=clamp(t*1.6-s*.6,0.,1.); k=k*k*(3.-2.*k);
      vec3 p=mix(turn(a,flatA),turn(b,flatB),k);
      float m=sin(k*3.14159);
      p+=m*.3*vec3(sin(p.y*3.+s*6.+time*.4),cos(p.z*3.+s*9.),sin(p.x*3.+s*4.+time*.3));
      float f=mix(flatA,flatB,k);
      p+=mix(.012,.004,f)*vec3(sin(time*.9+s*60.),cos(time*.7+s*90.),sin(time+s*40.));
      float in_=clamp(intro*1.7-s*.7,0.,1.); in_=1.-pow(1.-in_,4.);
      vec3 far=vec3(sin(s*91.7),cos(s*47.3),sin(s*13.1))*3.2;
      p=mix(far,p,in_);
      float persp=3.2/max(.4,3.2-p.z);
      vec2 q=p.xy*persp*scale*vec2(1.,aspect)+mix(offA,offB,k);

      // Cursor break + far push + trailing wake realignment
      vec2 asp=vec2(aspect,1.);
      vec2 d=(q-mouse)*asp;
      float r1=.36+shatter*.16;
      float p1=pow(smoothstep(0.,1.,1.-clamp(length(d)/r1,0.,1.)),1.35)*hover;
      vec2 dw=(q-wake)*asp;
      float r2=.42+shatter*.18;
      float p2=pow(smoothstep(0.,1.,1.-clamp(length(dw)/r2,0.,1.)),1.5)*shatter*.85;

      float ang=(fract(s*31.7)-.5)*2.4;
      float ca=cos(ang), sa=sin(ang);
      vec2 dir1=d/(length(d)+.0001);
      vec2 brk1=mat2(ca,-sa,sa,ca)*dir1;
      vec2 dir2=dw/(length(dw)+.0001);
      vec2 brk2=mat2(ca,sa,-sa,ca)*dir2;
      float grain=.45+1.15*fract(s*17.3);
      vec2 disp=(brk1*p1*(.24+shatter*.18)+brk2*p2*.30)*grain;
      q+=disp/asp;
      float excite=clamp(p1+p2,0.,1.);

      gl_Position=vec4(q,0.,1.);
      float blur=(1.-f)*clamp(abs(p.z-.25)*.9-.15,0.,1.);
      float big=step(.985,s)*(1.-f);
      gl_PointSize=dpr*dot*mix((1.3+1.6*persp*fract(s*7.3))*(1.+blur*1.4+big*1.8),2.5,f)*(1.+excite*.28);
      vA=mix(clamp(.35+(p.z+1.)*.36,.15,.95)/(1.+blur*1.9+big),.94,f)*in_;
      vSoft=mix(.12+blur*.34+big*.2,.14,f);
      vS=fract(s*13.7);
    }`));
  gl.attachShader(prog, sh(gl.FRAGMENT_SHADER, `
    precision mediump float; varying float vA,vS,vSoft; uniform vec3 ink,accent;
    void main(){
      float d=length(gl_PointCoord-.5); if(d>.5)discard;
      float a=vA*(1.-smoothstep(.5-vSoft,.5,d));
      gl_FragColor=vec4((vS>.78?accent:ink)*a,a);
    }`));
  gl.linkProgram(prog);
  if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) prog = null;
}
const ok = !!prog;
if (ok) {
  gl.useProgram(prog);
  const sBuf = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, sBuf); gl.bufferData(gl.ARRAY_BUFFER, seeds, gl.STATIC_DRAW);
  const sLoc = gl.getAttribLocation(prog, "s"); gl.enableVertexAttribArray(sLoc); gl.vertexAttribPointer(sLoc, 1, gl.FLOAT, false, 0, 0);
  bufA = gl.createBuffer(); bufB = gl.createBuffer();
  NAMES.forEach((n) => { uni[n] = gl.getUniformLocation(prog, n); });
  gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
} else { $("#result").classList.remove("sr"); }

const cache = [];
const shapeOf = (i) => (cache[i] ||= shapes[chapters[i].dataset.shape]());
function load(buf, name, data) {
  gl.bindBuffer(gl.ARRAY_BUFFER, buf); gl.bufferData(gl.ARRAY_BUFFER, data, gl.DYNAMIC_DRAW);
  const l = gl.getAttribLocation(prog, name); gl.enableVertexAttribArray(l); gl.vertexAttribPointer(l, 3, gl.FLOAT, false, 0, 0);
}
function resize() {
  const d = Math.min(devicePixelRatio || 1, 2);
  W = cv.clientWidth; H = cv.clientHeight; cv.width = W * d; cv.height = H * d;
  if (ok) { gl.viewport(0, 0, cv.width, cv.height); gl.uniform1f(uni.dpr, d); }
}

// Where the object sits (clip space) and how large it is for each chapter.
function place(i) {
  const c = chapters[i], shape = c.dataset.shape, aspect = W / Math.max(1, H);
  const flat = ["text", "speed", "logo"].includes(shape);
  const narrow = W < 820;
  let scale = narrow ? Math.min(0.62, 0.3 / aspect) : Math.min(0.43, 0.66 / aspect);
  let off = narrow ? [0, 0.44] : [0.42, 0];
  if (flat) scale = narrow ? 0.76 : 0.43;
  if (!narrow && W >= 1200 && shape === "dust") { off = [0.46, 0]; scale *= 0.84; }
  // Narrower desktop and tablet widths: keep the object clear of the text column.
  if (!narrow && W < 1200) { off = [0.47, 0]; scale = flat ? 0.4 : scale * (shape === "dust" ? 0.7 : 0.85); }
  if (narrow && (c.id === "try" || c.id === "identity")) { off = [0, 0.56]; if (!flat) scale *= 0.72; }
  if (shape === "logo") { off = [0, narrow ? 0.3 : 0.34]; scale = narrow ? 0.86 : 0.66; }
  return { flat: flat || (shape === "rings" && !!identity()), off, scale };
}
const THEMES = {
  light: { ink: [0.047, 0.043, 0.07], accent: [0.318, 0.129, 0.91] },
  dark: { ink: [0.93, 0.92, 0.98], accent: [0.56, 0.42, 1] },
  violet: { ink: [1, 1, 1], accent: [0.78, 0.72, 1] }
};
const colour = { ink: [...THEMES.light.ink], accent: [...THEMES.light.accent] };

let pos = -1, last = 0, born = 0, queued = 0, active = -1, loaded = "", morph = null;
let mouse = [9, 9], wake = [9, 9], pointerInside = false, hover = 0, shatter = 0;
let look = [0, 0], tilt = [0, 0], spin = 0, spinV = 0, drag = null;

// Scroll position expressed in chapters, e.g. 2.4 is 40% of the way from chapter 2 to 3.
function target() {
  const mid = innerHeight / 2;
  const c = chapters.map((el) => { const r = el.getBoundingClientRect(); return r.top + r.height / 2; });
  let i = 0;
  while (i < c.length - 2 && c[i + 1] <= mid) i++;
  return i + Math.max(0, Math.min(1, (mid - c[i]) / Math.max(1, c[i + 1] - c[i])));
}
function setActive(n) {
  if (n === active) return;
  active = n;
  chapters.forEach((c, k) => c.classList.toggle("on", k === n));
  links.forEach((a, k) => k === n ? a.setAttribute("aria-current", "step") : a.removeAttribute("aria-current"));
  document.body.dataset.theme = chapters[n].dataset.theme || "light";
}
function frame(now) {
  queued = 0;
  const dt = Math.min(0.05, (now - (last || now)) / 1000); last = now; born ||= now;
  const goal = target();
  setActive(Math.round(goal));
  const sheet = $(".sheet").getBoundingClientRect();
  const covered = sheet.top < 40 && sheet.bottom > 60;
  document.body.classList.toggle("past", covered);
  // Weighted follow, so the object glides rather than tracking the scrollbar.
  pos = pos < 0 || calm || Math.abs(goal - pos) > 2.5 ? goal : pos + (goal - pos) * (1 - Math.exp(-dt * 6.5));
  if (ok && !(sheet.top <= 0 && sheet.bottom >= innerHeight)) {
    let i = Math.min(chapters.length - 2, Math.floor(pos));
    let t = Math.max(0, Math.min(1, (pos - i - 0.1) / 0.8)), j = i + 1;
    let m = 1;
    if (morph) {
      m = Math.min(1, (now - morph.at) / (calm ? 1 : 850));
      if (m >= 1 || Math.abs(pos - morph.i) > 0.4) { morph = null; m = 1; loaded = ""; }
    }
    if (morph) {
      i = j = morph.i; t = m;
      if (loaded !== "m" + morph.at) { load(bufA, "a", morph.from); load(bufB, "b", shapeOf(i)); loaded = "m" + morph.at; }
    } else if (loaded !== "s" + i) { load(bufA, "a", shapeOf(i)); load(bufB, "b", shapeOf(j)); loaded = "s" + i; }
    const A = morph ? morph.place : place(i), B = place(j), k = t * t * (3 - 2 * t);
    const theme = THEMES[chapters[active].dataset.theme || "light"];
    for (const key of ["ink", "accent"]) colour[key] = colour[key].map((v, n) => v + (theme[key][n] - v) * (calm ? 1 : 1 - Math.exp(-dt * 5)));
    const ease = 1 - Math.exp(-dt * 4);
    if (!drag) { spin += spinV; spinV *= Math.exp(-dt * 3); }
    tilt[0] += (look[0] * 0.35 + spin - tilt[0]) * ease; tilt[1] += (look[1] * 0.22 - tilt[1]) * ease;
    const hoverTarget = pointerInside ? 1 : 0;
    hover += (hoverTarget - hover) * (1 - Math.exp(-dt * (pointerInside ? 12 : 2.6)));
    wake[0] += (mouse[0] - wake[0]) * (1 - Math.exp(-dt * 4.2));
    wake[1] += (mouse[1] - wake[1]) * (1 - Math.exp(-dt * 4.2));
    shatter *= Math.exp(-dt * 2.1);
    gl.uniform1f(uni.t, t); gl.uniform1f(uni.time, calm ? 4 : now / 1000);
    gl.uniform1f(uni.intro, calm ? 1 : Math.min(1, (now - born) / 2400));
    gl.uniform1f(uni.flatA, +A.flat); gl.uniform1f(uni.flatB, +B.flat);
    gl.uniform1f(uni.aspect, W / Math.max(1, H)); gl.uniform1f(uni.scale, A.scale + (B.scale - A.scale) * k);
    gl.uniform1f(uni.dot, W < 820 ? 0.82 : 1);
    gl.uniform2fv(uni.offA, A.off);
    // The finale's logo scrolls in with its section instead of waiting behind it.
    const lift = chapters[j].id === "end" ? -Math.max(0, chapters[j].getBoundingClientRect().top) / Math.max(1, innerHeight) * 2 : 0;
    gl.uniform2f(uni.offB, B.off[0], B.off[1] + lift);
    gl.uniform2fv(uni.mouse, mouse); gl.uniform2fv(uni.wake, wake);
    gl.uniform1f(uni.hover, hover); gl.uniform1f(uni.shatter, shatter);
    gl.uniform2fv(uni.tilt, tilt);
    gl.uniform3fv(uni.ink, colour.ink); gl.uniform3fv(uni.accent, colour.accent);
    gl.clear(gl.COLOR_BUFFER_BIT); gl.drawArrays(gl.POINTS, 0, N);
  }
  if (!calm) queue();
}
const queue = () => { queued ||= requestAnimationFrame(frame); };

// Rebuild one chapter's shape and morph to it from whatever is on screen now.
function reshape(id, change) {
  const i = chapters.findIndex((c) => c.id === id || c.dataset.shape === id);
  if (!ok) { change(); return; }
  let from = shapeOf(i);
  const before = place(i);
  if (morph && morph.i === i) {
    const k = Math.min(1, (performance.now() - morph.at) / 850);
    from = morph.from.map((v, n) => v + (from[n] - v) * k);
  }
  change(); cache[i] = null;
  morph = { i, from, place: before, at: performance.now() };
  loaded = ""; queue();
}

function holdable(button, idle, busy, apply) {
  let on = false;
  const set = (v) => {
    if (on === v) return;
    on = v; button.setAttribute("aria-pressed", String(v)); button.textContent = v ? busy : idle; apply(v);
  };
  button.addEventListener("pointerdown", (e) => { if (e.button <= 0) set(true); });
  ["pointerup", "pointercancel", "blur"].forEach((n) => addEventListener(n, () => set(false)));
  button.addEventListener("blur", () => set(false));
  button.addEventListener("contextmenu", (e) => e.preventDefault());
  button.addEventListener("keydown", (e) => { if (e.key === " " || e.key === "Enter") { e.preventDefault(); set(true); } });
  button.addEventListener("keyup", () => set(false));
}
holdable($("#hold"), "Hold to reveal", "Release to forget", (v) => {
  reshape("try", () => { held = v; });
  $("#result").textContent = v ? output() : "Hidden";
});
holdable($("#slow"), "Hold to see v1", "Still waiting, release for v2", (v) => reshape("speed", () => { slow = v; }));

let typing = 0;
$$(".fields input").forEach((el) => el.addEventListener("input", () => {
  clearTimeout(typing);
  typing = setTimeout(() => reshape("identity", () => {}), 140);
}));
$$("[data-mode]").forEach((b) => b.addEventListener("click", () => { mode = b.dataset.mode; $$("[data-mode]").forEach((o) => o.setAttribute("aria-pressed", String(o === b))); }));

addEventListener("pointermove", (e) => {
  if (!W || !H) return;
  const nx = e.clientX / W * 2 - 1;
  const ny = 1 - e.clientY / H * 2;
  const wasOffscreen = mouse[0] > 5;
  const dist = wasOffscreen ? 0 : Math.hypot(nx - mouse[0], ny - mouse[1]);
  if (wasOffscreen || (!pointerInside && e.pointerType === "mouse")) {
    wake = [nx, ny];
    shatter = Math.max(shatter, 0.95);
  } else {
    shatter = Math.min(1.6, shatter + dist * 4.8);
  }
  pointerInside = e.pointerType === "mouse";
  mouse = [nx, ny];
  if (e.pointerType !== "mouse") return;
  look = [mouse[0], -mouse[1]];
  if (drag !== null) { spinV = (e.clientX - drag) * 0.006; spin += spinV; drag = e.clientX; }
});
addEventListener("pointerdown", (e) => {
  if (e.pointerType !== "mouse" && W && H) {
    const nx = e.clientX / W * 2 - 1;
    const ny = 1 - e.clientY / H * 2;
    mouse = [nx, ny];
    wake = [nx, ny];
    shatter = Math.max(shatter, 1.25);
    return;
  }
  if (e.pointerType === "mouse" && e.button === 0 && e.target.closest(".ch") && !e.target.closest("a,button,input,label,h1,h2,p")) { drag = e.clientX; e.preventDefault(); }
});
["pointerup", "pointercancel", "blur"].forEach((n) => addEventListener(n, () => { drag = null; }));
document.documentElement.addEventListener("pointerleave", () => { pointerInside = false; look = [0, 0]; });
addEventListener("scroll", queue, { passive: true });
let width = innerWidth;
addEventListener("resize", () => {
  resize();
  if (innerWidth !== width) { width = innerWidth; loaded = ""; }
  queue();
});

// Headline words rise into place when their chapter arrives.
$$(".ch h1, .ch h2").forEach((h) => {
  let n = 0;
  [...h.childNodes].forEach((node) => {
    if (node.nodeType !== 3) return;
    const frag = document.createDocumentFragment();
    node.textContent.split(/(\s+)/).forEach((word) => {
      if (!word.trim()) { frag.append(word); return; }
      const outer = document.createElement("span"), inner = document.createElement("span");
      outer.className = "w"; inner.textContent = word; inner.style.transitionDelay = `${n++ * 60}ms`;
      outer.append(inner); frag.append(outer);
    });
    node.replaceWith(frag);
  });
});
document.documentElement.classList.add("js");

try {
  if ("serviceWorker" in navigator && window.isSecureContext) {
    navigator.serviceWorker.register("./sw.js").catch(() => {});
  }
} catch {}

if (document.fonts && typeof document.fonts.load === "function") {
  document.fonts.load("500 100px GeistMono").finally(() => { resize(); queue(); });
} else {
  resize(); queue();
}
})();
