/* ── Signature motion ─────────────────────────────────────────────────
   Ambient, non-interactive motion for the console: scroll reveals,
   number transitions, and the live radar in the dashboard deck. It never
   follows the pointer, never replaces the cursor and never fabricates
   data — every number it animates came from the server. */
(() => {
    const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;

    /* ── Reveal on scroll ───────────────────────────────────────────── */
    const revealables = Array.from(document.querySelectorAll('[data-reveal]'));
    if (revealables.length) {
        if (reduce || !('IntersectionObserver' in window)) {
            revealables.forEach(node => node.classList.add('is-in'));
        } else {
            const groups = new Map();
            revealables.forEach(node => {
                const parent = node.parentElement || document.body;
                const list = groups.get(parent) || [];
                list.push(node);
                groups.set(parent, list);
            });
            groups.forEach(list => list.forEach((node, index) => {
                node.style.setProperty('--reveal-delay', `${Math.min(index, 3) * 60}ms`);
            }));
            const observer = new IntersectionObserver(entries => {
                entries.forEach(entry => {
                    if (!entry.isIntersecting) return;
                    entry.target.classList.add('is-in');
                    observer.unobserve(entry.target);
                });
            }, { rootMargin: '160px 0px 160px 0px', threshold: 0.05 });
            revealables.forEach(node => observer.observe(node));
            /* Never leave content hidden if the observer cannot reach it. */
            setTimeout(() => revealables.forEach(node => node.classList.add('is-in')), 350);
        }
    }

    /* ── Number transitions (real values only) ──────────────────────── */
    const counters = Array.from(document.querySelectorAll('[data-count]'));
    const easeOut = t => 1 - Math.pow(1 - t, 3);
    counters.forEach(node => {
        const target = Number(node.dataset.count);
        if (!Number.isFinite(target)) return;
        if (reduce) return;
        const start = performance.now();
        const duration = 850;
        const frame = now => {
            const progress = Math.min(1, (now - start) / duration);
            node.textContent = String(Math.round(target * easeOut(progress)));
            if (progress < 1) requestAnimationFrame(frame);
            else node.textContent = String(target);
        };
        requestAnimationFrame(frame);
    });

    /* ── Dashboard radar ────────────────────────────────────────────── */
    const radar = document.querySelector('[data-radar]');
    if (radar && radar.getContext) {
        const ctx = radar.getContext('2d');
        const blips = [
            { angle: 0.55, radius: 0.58, period: 5.2, size: 2.1 },
            { angle: 2.35, radius: 0.36, period: 7.4, size: 1.7 },
            { angle: 4.05, radius: 0.74, period: 6.1, size: 2.4 },
            { angle: 5.45, radius: 0.48, period: 8.6, size: 1.5 },
        ];
        let width = 0;
        let height = 0;
        let dpr = 1;
        let running = true;

        function measure() {
            const rect = radar.getBoundingClientRect();
            width = rect.width || 200;
            height = rect.height || 200;
            dpr = Math.min(window.devicePixelRatio || 1, 2);
            radar.width = Math.round(width * dpr);
            radar.height = Math.round(height * dpr);
        }

        function draw(time) {
            if (!running) return;
            const t = time / 1000;
            ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
            ctx.clearRect(0, 0, width, height);
            const cx = width / 2;
            const cy = height / 2;
            const radius = Math.min(width, height) / 2 - 4;

            ctx.lineWidth = 1;
            for (const ratio of [0.34, 0.62, 0.9]) {
                ctx.beginPath();
                ctx.strokeStyle = 'rgba(96, 165, 250, 0.16)';
                ctx.arc(cx, cy, radius * ratio, 0, Math.PI * 2);
                ctx.stroke();
            }
            ctx.strokeStyle = 'rgba(96, 165, 250, 0.10)';
            ctx.beginPath();
            ctx.moveTo(cx - radius, cy);
            ctx.lineTo(cx + radius, cy);
            ctx.moveTo(cx, cy - radius);
            ctx.lineTo(cx, cy + radius);
            ctx.stroke();

            const sweep = (t * 0.55) % (Math.PI * 2);
            const beam = ctx.createConicGradient
                ? ctx.createConicGradient(sweep, cx, cy)
                : null;
            if (beam) {
                beam.addColorStop(0, 'rgba(56, 189, 248, 0.30)');
                beam.addColorStop(0.10, 'rgba(56, 189, 248, 0.06)');
                beam.addColorStop(0.22, 'rgba(56, 189, 248, 0)');
                ctx.beginPath();
                ctx.fillStyle = beam;
                ctx.arc(cx, cy, radius, 0, Math.PI * 2);
                ctx.fill();
            }
            ctx.beginPath();
            ctx.strokeStyle = 'rgba(125, 211, 252, 0.72)';
            ctx.moveTo(cx, cy);
            ctx.lineTo(cx + Math.cos(sweep) * radius, cy + Math.sin(sweep) * radius);
            ctx.stroke();

            blips.forEach((blip, index) => {
                const reveal = (Math.sin(t * (Math.PI * 2 / blip.period) + index) + 1) / 2;
                const bx = cx + Math.cos(blip.angle) * radius * blip.radius;
                const by = cy + Math.sin(blip.angle) * radius * blip.radius;
                ctx.beginPath();
                ctx.fillStyle = `rgba(52, 211, 153, ${0.18 + reveal * 0.26})`;
                ctx.arc(bx, by, 5 + reveal * 3, 0, Math.PI * 2);
                ctx.fill();
                ctx.beginPath();
                ctx.fillStyle = `rgba(167, 243, 208, ${0.55 + reveal * 0.4})`;
                ctx.arc(bx, by, blip.size, 0, Math.PI * 2);
                ctx.fill();
            });

            if (running) requestAnimationFrame(draw);
        }

        measure();
        window.addEventListener('resize', measure, { passive: true });
        if (reduce) {
            running = false;
            draw(0);
        } else {
            requestAnimationFrame(draw);
            document.addEventListener('visibilitychange', () => {
                running = !document.hidden;
                if (running) requestAnimationFrame(draw);
            });
        }
    }
})();
