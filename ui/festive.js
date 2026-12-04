'use strict';
/*
 * Новогоднее оформление Vela.
 *
 * Снег рисуется на canvas, гирлянда — на SVG. Оба слоя не перехватывают
 * события мыши/пальцев. Настройка хранится в Settings.festive, а этот файл
 * только исполняет: app.js вызывает window.VelaFestive.set(true/false).
 */
(() => {
  const NS = 'http://www.w3.org/2000/svg';
  const COLORS = ['#ffd28a', '#ff9d9d', '#8bf0c0', '#9ed8ff', '#f3e7ff'];
  const reduced = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;

  let enabled = false;
  let root = null;
  let canvas = null;
  let ctx = null;
  let garland = null;
  let flakes = [];
  let width = 0;
  let height = 0;
  let dpr = 1;
  let raf = 0;
  let last = 0;
  let resizeTimer = 0;

  const rand = (a, b) => a + Math.random() * (b - a);

  function build() {
    if (root) return;
    root = document.createElement('div');
    root.className = 'festive';
    root.hidden = true;
    root.setAttribute('aria-hidden', 'true');

    canvas = document.createElement('canvas');
    canvas.className = 'festive-snow';
    root.append(canvas);

    garland = document.createElement('div');
    garland.className = 'festive-garland';
    garland.append(document.createElementNS(NS, 'svg'));
    root.append(garland);

    document.body.append(root);
    ctx = canvas.getContext('2d', { alpha: true });

    window.addEventListener('resize', () => {
      if (!enabled) return;
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => { measure(); syncMotion(); }, 120);
    }, { passive: true });

    document.addEventListener('visibilitychange', () => {
      if (document.hidden) stop();
      else syncMotion();
    });

    if (reduced) {
      const onMotionChange = () => { stop(); syncMotion(); };
      if (reduced.addEventListener) reduced.addEventListener('change', onMotionChange);
      else if (reduced.addListener) reduced.addListener(onMotionChange);
    }
  }

  function quadratic(a, b, c, t) {
    const u = 1 - t;
    return u * u * a + 2 * u * t * b + t * t * c;
  }

  function drawGarland() {
    if (!garland) return;
    const svg = garland.firstElementChild;
    const w = Math.max(320, width);
    const mobile = w <= 760;
    const swag = mobile ? 116 : 164;
    const depth = mobile ? 21 : 30;
    const height = mobile ? 46 : 58;

    garland.style.height = height + 'px';
    svg.setAttribute('viewBox', `0 0 ${w} ${height}`);
    svg.setAttribute('width', '100%');
    svg.setAttribute('height', '100%');
    svg.replaceChildren();

    const wire = document.createElementNS(NS, 'path');
    wire.setAttribute('class', 'garland-wire');
    let d = '';
    const bulbs = [];
    let n = 0;

    for (let x = -swag * 0.25; x < w + swag; x += swag) {
      d += `M${x.toFixed(1)} 2 Q${(x + swag / 2).toFixed(1)} ${(2 + depth * 2).toFixed(1)} ${(x + swag).toFixed(1)} 2 `;
      for (const t of [0.12, 0.28, 0.44, 0.6, 0.76, 0.9]) {
        bulbs.push({
          x: quadratic(x, x + swag / 2, x + swag, t),
          y: quadratic(2, 2 + depth * 2, 2, t) + 3,
          color: COLORS[n % COLORS.length],
          delay: (n * 0.43) % 3.2,
        });
        n++;
      }
    }

    wire.setAttribute('d', d);
    svg.append(wire);

    for (const b of bulbs) {
      const dot = document.createElementNS(NS, 'circle');
      dot.setAttribute('class', 'garland-bulb');
      dot.setAttribute('cx', b.x.toFixed(1));
      dot.setAttribute('cy', b.y.toFixed(1));
      dot.setAttribute('r', mobile ? '1.9' : '2.3');
      dot.style.color = b.color;
      dot.style.animationDelay = b.delay + 's';
      svg.append(dot);
    }
  }

  function seed() {
    const count = Math.min(110, Math.max(26, Math.round((width * height) / 17000)));
    flakes = Array.from({ length: count }, () => ({
      x: Math.random() * width,
      y: Math.random() * height,
      r: rand(0.7, 2.4),
      vy: rand(14, 52),
      vx: rand(-7, 7),
      sway: rand(2, 11),
      phase: Math.random() * Math.PI * 2,
      alpha: rand(0.28, 0.78),
    }));
  }

  function measure() {
    if (!canvas) return;
    width = Math.max(1, window.innerWidth);
    height = Math.max(1, window.innerHeight);
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    canvas.style.width = width + 'px';
    canvas.style.height = height + 'px';
    if (ctx) ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    seed();
    drawGarland();
  }

  function draw() {
    if (!ctx) return;
    ctx.clearRect(0, 0, width, height);
    ctx.fillStyle = '#e8f4ff';
    for (const f of flakes) {
      ctx.globalAlpha = f.alpha;
      ctx.beginPath();
      ctx.arc(f.x, f.y, f.r, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.globalAlpha = 1;
  }

  function step(dt) {
    const motion = reduced && reduced.matches ? 0 : 1;
    for (const f of flakes) {
      f.y += f.vy * dt * motion;
      f.x += (f.vx + Math.sin((f.y + f.phase) * 0.021) * f.sway) * dt * motion;
      if (f.y > height + 3) { f.y = -3; f.x = Math.random() * width; }
      if (f.x < -4) f.x = width + 4;
      else if (f.x > width + 4) f.x = -4;
    }
  }

  function frame(now) {
    raf = 0;
    if (!enabled || document.hidden || (reduced && reduced.matches)) return;
    const dt = Math.min(0.05, Math.max(0.001, (now - last) / 1000));
    last = now;
    step(dt);
    draw();
    raf = requestAnimationFrame(frame);
  }

  function stop() {
    if (raf) cancelAnimationFrame(raf);
    raf = 0;
  }

  function syncMotion() {
    if (!enabled) return;
    if (document.hidden || (reduced && reduced.matches)) {
      stop();
      draw();
      return;
    }
    if (!raf) {
      last = performance.now();
      raf = requestAnimationFrame(frame);
    }
  }

  function set(value) {
    build();
    const next = value !== false;
    const changed = next !== enabled;
    enabled = next;
    root.hidden = !enabled;
    document.body.classList.toggle('festive-on', enabled);

    if (!enabled) {
      stop();
      if (ctx) ctx.clearRect(0, 0, width, height);
      return;
    }
    if (changed || !width) measure();
    draw();
    syncMotion();
  }

  window.VelaFestive = { set };
})();
