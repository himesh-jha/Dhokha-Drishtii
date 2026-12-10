/* Visual effects: particle background, count-up numbers, scroll reveal. All respect reduced motion. */
DD.reduced = () => document.documentElement.classList.contains("reduce") || matchMedia("(prefers-reduced-motion: reduce)").matches;
DD.fx = {
  particles() {
    const c = document.getElementById("bg-canvas"), x = c.getContext("2d");
    let w, h, dots = [], raf, on = true;
    const size = () => { w = c.width = innerWidth; h = c.height = innerHeight; const n = Math.min(60, Math.floor(w * h / 26000)); dots = Array.from({ length: n }, () => ({ x: Math.random() * w, y: Math.random() * h, vx: (Math.random() - .5) * .25, vy: (Math.random() - .5) * .25, r: Math.random() * 1.6 + .5, red: Math.random() < .15 })); };
    const draw = () => {
      x.clearRect(0, 0, w, h);
      for (const d of dots) {
        d.x += d.vx; d.y += d.vy; if (d.x < 0 || d.x > w) d.vx *= -1; if (d.y < 0 || d.y > h) d.vy *= -1;
        x.fillStyle = d.red ? "rgba(255,46,77,.7)" : "rgba(34,230,255,.55)"; x.beginPath(); x.arc(d.x, d.y, d.r, 0, 7); x.fill();
      }
      for (let i = 0; i < dots.length; i++) for (let j = i + 1; j < dots.length; j++) {
        const a = dots[i], b = dots[j], dist = Math.hypot(a.x - b.x, a.y - b.y);
        if (dist < 110) { x.strokeStyle = `rgba(34,230,255,${.12 * (1 - dist / 110)})`; x.beginPath(); x.moveTo(a.x, a.y); x.lineTo(b.x, b.y); x.stroke(); }
      }
      if (on) raf = requestAnimationFrame(draw);
    };
    size(); addEventListener("resize", size);
    document.addEventListener("visibilitychange", () => { on = !document.hidden; if (on && !DD.reduced()) draw(); else cancelAnimationFrame(raf); });
    if (DD.reduced()) { draw(); on = false; } else draw();
  },
  count(el, to, ms) {
    to = +to || 0;
    if (DD.reduced() || !window.gsap) { el.textContent = to; return; }
    const o = { v: 0 }; gsap.to(o, { v: to, duration: (ms || 1200) / 1000, ease: "power2.out", onUpdate: () => el.textContent = Math.round(o.v) });
  },
  reveal(root) {
    const els = (root || document).querySelectorAll(".reveal:not(.in)");
    if (DD.reduced() || !("IntersectionObserver" in window)) { els.forEach(e => e.classList.add("in")); return; }
    const io = new IntersectionObserver(es => es.forEach(e => { if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); } }), { threshold: .12 });
    els.forEach(e => io.observe(e));
  },
  heroIntro() {   // the single orchestrated entrance (GSAP). Falls back silently if GSAP failed to load.
    if (DD.reduced() || !window.gsap) return;
    const tl = gsap.timeline({ defaults: { ease: "power3.out" } });
    tl.from(".hero h1", { y: 30, opacity: 0, duration: .8 }).from(".hero .lead", { y: 20, opacity: 0, duration: .6 }, "-=.4")
      .from(".scanbox", { y: 20, opacity: 0, scale: .97, duration: .6 }, "-=.3").from(".hero-art", { scale: .8, opacity: 0, duration: 1 }, 0);
  },
};
