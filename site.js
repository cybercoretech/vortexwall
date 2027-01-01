// VortexWall site: paints the wall, runs the threshold demo, small controls.
import SCREENS from './screens.js';

const root = document.documentElement;
const wall = document.querySelector('.wall');
const calm = matchMedia('(prefers-reduced-motion: reduce)');
const px = name => parseFloat(getComputedStyle(root).getPropertyValue(name));

// Resolve a theme colour, color-mix() included, to something canvas accepts.
const probe = Object.assign(document.createElement('i'), { hidden: true });
document.body.append(probe);
const colour = value => { probe.style.color = value; return getComputedStyle(probe).color; };

/* ---------- the wall: one tile of bricks, repeated ---------- */
const COLS = 14, ROWS = 14; // even, so the running bond joins up
let tileUrl;
function paintWall() {
  const bw = px('--bw'), bh = px('--bh'), gap = px('--gap');
  const scale = Math.min(devicePixelRatio || 1, 2);
  const c = document.createElement('canvas');
  c.width = Math.round(bw * COLS * scale);
  c.height = Math.round(bh * ROWS * scale);
  const g = c.getContext('2d');
  g.scale(c.width / (bw * COLS), c.height / (bh * ROWS));
  let seed = 7;
  const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  const face = colour('var(--brick)'), edge = colour('var(--edge)');
  const light = colour('var(--white)'), dark = colour('var(--bg)'), cool = colour('var(--purple)');
  for (let r = 0; r < ROWS; r++) for (let n = 0; n < COLS; n++) {
    const looks = [rnd(), rnd(), rnd(), rnd()];
    const x0 = n * bw + (r % 2 ? bw / 2 : 0) + gap / 2;
    // the last brick of an offset course wraps to the tile's other side
    for (const x of r % 2 && n === COLS - 1 ? [x0, x0 - bw * COLS] : [x0]) {
      const y = r * bh + gap / 2, w = bw - gap, h = bh - gap;
      const box = () => { g.beginPath(); g.roundRect(x, y, w, h, 2); };
      box();
      g.globalAlpha = .62; g.fillStyle = face; g.fill();
      // uneven firing: some bricks bluer, some darker, some a touch lighter
      const [tone, alpha] = looks[0] > .86 ? [cool, .2] : looks[0] > .5 ? [dark, .1 + looks[1] * .4] : [light, looks[1] * .035];
      g.globalAlpha = alpha; g.fillStyle = tone; g.fill();
      g.save(); box(); g.clip();
      g.globalAlpha = .07; g.fillStyle = light; g.fillRect(x, y, w, 1.5);
      g.globalAlpha = .5; g.fillStyle = dark; g.fillRect(x, y + h - 3, w, 3);
      let s = Math.floor(looks[2] * 1e5); // pits in the face
      const next = () => (s = (s * 9301 + 49297) % 233280) / 233280;
      g.globalAlpha = .3;
      for (let i = 0; i < 9; i++) { const a = next(), b = next(); g.fillRect(x + a * w, y + b * h, 1 + a * 2.5, 1 + b); }
      if (looks[3] > .9) { // a chipped corner
        g.globalAlpha = 1; g.beginPath(); g.moveTo(x + w - 15, y); g.lineTo(x + w - 8, y + 6); g.lineTo(x + w, y + 11); g.lineTo(x + w, y); g.fill();
      }
      g.restore();
      box(); g.globalAlpha = .6; g.strokeStyle = edge; g.lineWidth = 1; g.stroke();
    }
  }
  c.toBlob(blob => {
    if (!blob) return;
    const old = tileUrl;
    tileUrl = URL.createObjectURL(blob);
    wall.style.background = `url(${tileUrl}) center top / ${bw * COLS}px ${bh * ROWS}px`;
    if (old) setTimeout(() => URL.revokeObjectURL(old), 1000);
  });
}

// Every block is a whole number of double courses tall, so panels meet the bricks.
function setCourses() {
  const two = px('--bh') * 2;
  const blocks = [...document.querySelectorAll('.course')];
  blocks.forEach(b => { b.style.minHeight = ''; });
  const tall = blocks.map(b => Math.ceil(b.offsetHeight / two) * two);
  blocks.forEach((b, i) => { b.style.minHeight = `${tall[i]}px`; });
}

/* ---------- strangers trying the wall, beside the text (decoration) ---------- */
let hit = null;
function knock() {
  if (document.hidden || calm.matches) return;
  if (!hit || hit.count >= 11) { // five tries, then walled off for a while
    hit?.el.remove();
    const bw = px('--bw'), bh = px('--bh');
    const course = Math.floor((scrollY + innerHeight * (.2 + Math.random() * .6)) / bh);
    const centre = wall.clientWidth / 2;
    const reach = Math.floor(centre / bw); // whole bricks between the centre and the edge
    const column = Math.random() < .5 ? -reach : reach - 1;
    const el = document.createElement('i');
    el.className = 'hit';
    el.style.left = `${centre + column * bw + (course % 2 ? bw / 2 : 0) + px('--gap') / 2}px`;
    el.style.top = `${course * bh + px('--gap') / 2}px`;
    wall.append(el);
    hit = { el, count: 0 };
    el.offsetWidth; // start from invisible
  }
  const { el } = hit;
  hit.count++;
  el.classList.add('on');
  if (hit.count >= 5) el.classList.add('banned');
  else setTimeout(() => el.classList.remove('on'), 260);
}

/* ---------- terminal screens (before the first layout, so heights are final) ---------- */
const tabs = [...document.querySelectorAll('.tabs [role="tab"]')];
const tui = document.getElementById('tui'), screen = document.getElementById('tui-screen');
const small = matchMedia('(max-width: 940px)');
let shown = 'live';
function showScreen(name = shown) {
  shown = name;
  tabs.forEach(t => {
    const on = t.id === `tab-${name}`;
    t.setAttribute('aria-selected', on);
    t.tabIndex = on ? 0 : -1;
  });
  tui.setAttribute('aria-labelledby', `tab-${name}`);
  tui.setAttribute('aria-describedby', `says-${name}`);
  document.querySelectorAll('.says p').forEach(p => p.classList.toggle('on', p.id === `says-${name}`));
  screen.classList.toggle('narrow', small.matches);
  screen.replaceChildren(...SCREENS[small.matches ? 60 : 100][name].map(([className, textContent]) =>
    Object.assign(document.createElement('i'), { className, textContent })));
}
tabs.forEach((tab, i) => {
  tab.addEventListener('click', () => showScreen(tab.id.slice(4)));
  tab.addEventListener('keydown', e => {
    const to = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    const next = tabs[(to + tabs.length) % tabs.length];
    next.focus(); next.click();
  });
});
small.addEventListener('change', () => showScreen());
showScreen();

let timer, lastWidth = innerWidth;
function relayout() {
  hit?.el.remove(); hit = null;
  setCourses(); paintWall();
}
addEventListener('resize', () => {
  if (innerWidth === lastWidth) return; // phone address bars
  lastWidth = innerWidth;
  clearTimeout(timer); timer = setTimeout(relayout, 120);
});
relayout();
document.fonts?.ready.then(setCourses);
let repaint;
document.addEventListener('cc:theme', () => { // once its colours have settled
  clearTimeout(repaint); repaint = setTimeout(paintWall, 60);
});
setInterval(knock, 900);

/* ---------- the threshold demo: same rules and words as the program ---------- */
const $ = id => document.getElementById(id);
const IP = '203.0.113.9', LENGTHS = ['1h', '4h', '1d', '7d'];
const sim = { fails: 0, bans: 0, banned: false, trusted: false };
const length = () => LENGTHS[Math.min(sim.bans, 4) - 1];
function say(text, kind = '') {
  const line = document.createElement('span');
  line.className = kind;
  line.textContent = `${text}\n`;
  $('sim-log').append(line);
  $('sim-log').scrollTop = $('sim-log').scrollHeight;
}
function show() {
  [...$('gate').children].forEach((b, i) => b.classList.toggle('laid', i >= 5 - sim.fails));
  $('gate').classList.toggle('shut', sim.banned);
  $('sim-state').textContent = sim.banned ? `banned for ${length()}` : `${sim.fails} of 5 failures${sim.trusted ? ', logged in before' : ''}`;
  $('sim-wait').disabled = !sim.banned;
  $('sim-login').disabled = sim.banned;
}
$('sim-fail').addEventListener('click', () => {
  if (sim.banned) return say('(packet dropped: sshd never sees it)', 'm');
  sim.fails++;
  say(`Failed password for root from ${IP} port ${40100 + Math.floor(Math.random() * 9000)} ssh2`);
  if (sim.fails >= 5 && sim.trusted) {
    say(`[spared] ${IP} reached the threshold but logged in successfully within 30 days`, 'c');
    sim.fails = 0;
  } else if (sim.fails >= 5) {
    sim.bans++; sim.banned = true;
    say(`[BANNED] ${IP} for ${length()} (threshold 5 reached)`, 'p');
  }
  show();
});
$('sim-login').addEventListener('click', () => {
  sim.trusted = true;
  say(`Accepted publickey for alice from ${IP} port 40022 ssh2`, 'c');
  show();
});
$('sim-wait').addEventListener('click', () => {
  sim.banned = false; sim.fails = 0;
  say('(the ban runs out, and the kernel removes it)', 'm');
  show();
});
function fresh() {
  Object.assign(sim, { fails: 0, bans: 0, banned: false, trusted: false });
  $('sim-log').textContent = '';
  say('(a new address, nothing on record)', 'm');
  show();
}
$('sim-reset').addEventListener('click', fresh);
fresh();

/* ---------- small controls ---------- */
document.querySelectorAll('.cmd').forEach(box => {
  const button = Object.assign(document.createElement('button'), { className: 'copy', type: 'button', textContent: 'Copy' });
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(box.querySelector('pre').textContent.trim());
      button.textContent = 'Copied';
    } catch { button.textContent = 'Failed'; }
    setTimeout(() => { button.textContent = 'Copy'; }, 1500);
  });
  box.append(button);
});
const burger = document.querySelector('.burger'), nav = document.querySelector('.nav');
const openNav = open => { nav.classList.toggle('open', open); burger.setAttribute('aria-expanded', open); };
burger.addEventListener('click', () => openNav(!nav.classList.contains('open')));
nav.addEventListener('click', e => { if (e.target.closest('a')) openNav(false); });
addEventListener('keydown', e => { if (e.key === 'Escape' && nav.classList.contains('open')) { openNav(false); burger.focus(); } });
