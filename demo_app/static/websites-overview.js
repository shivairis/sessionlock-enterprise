/* ── Connected websites · live directory ─────────────────────────────
   Polls /api/websites and paints each application card with its latest
   baseline drift, decision and risk trend. Read-only: enforcement lives
   on the website detail page and is restricted to administrators. */

(() => {
    const wrap = document.getElementById('website-cards');
    if (!wrap) return;

    const labels = {
        active: 'Active', challenged: 'Step-up', restricted: 'Restricted',
        paused: 'Paused', held: 'Admin hold', revoked: 'Revoked',
        expired: 'Expired', unknown: 'Unknown',
    };
    const toneFor = state => ['restricted', 'revoked'].includes(state) ? ['#c04444', 'rgba(192,68,68,.18)']
        : ['challenged', 'paused', 'held'].includes(state) ? ['#c08a25', 'rgba(192,138,37,.18)']
        : ['#2f9c68', 'rgba(47,156,104,.18)'];

    function draw(canvas, series, state) {
        if (!canvas || !canvas.getContext) return;
        const rect = canvas.getBoundingClientRect();
        const width = rect.width || 260;
        const height = rect.height || 46;
        const dpr = Math.min(window.devicePixelRatio || 1, 2);
        canvas.width = Math.round(width * dpr);
        canvas.height = Math.round(height * dpr);
        const ctx = canvas.getContext('2d');
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        ctx.clearRect(0, 0, width, height);

        const pad = 3;
        const usableW = Math.max(width - pad * 2, 1);
        const usableH = height - pad * 2;
        const points = (series || []).map(row => Number(row.score) || 0);
        if (!points.length) {
            ctx.strokeStyle = 'rgba(120,130,145,.25)';
            ctx.setLineDash([3, 4]);
            ctx.beginPath();
            ctx.moveTo(pad, height / 2);
            ctx.lineTo(width - pad, height / 2);
            ctx.stroke();
            return;
        }
        const values = points.length === 1 ? [points[0], points[0]] : points;
        const coords = values.map((value, index) => [
            pad + (usableW * index) / (values.length - 1),
            pad + usableH - Math.min(Math.max(value, 0), 1) * usableH,
        ]);
        const tone = toneFor(state);
        const gradient = ctx.createLinearGradient(0, pad, 0, height);
        gradient.addColorStop(0, tone[1]);
        gradient.addColorStop(1, 'rgba(255,255,255,0)');
        ctx.beginPath();
        ctx.moveTo(coords[0][0], height - pad);
        coords.forEach(([x, y]) => ctx.lineTo(x, y));
        ctx.lineTo(coords[coords.length - 1][0], height - pad);
        ctx.closePath();
        ctx.fillStyle = gradient;
        ctx.fill();
        ctx.beginPath();
        coords.forEach(([x, y], index) => index ? ctx.lineTo(x, y) : ctx.moveTo(x, y));
        ctx.strokeStyle = tone[0];
        ctx.lineWidth = 2;
        ctx.lineJoin = 'round';
        ctx.lineCap = 'round';
        ctx.stroke();
        const [lx, ly] = coords[coords.length - 1];
        ctx.beginPath();
        ctx.fillStyle = tone[0];
        ctx.arc(lx, ly, 2.8, 0, Math.PI * 2);
        ctx.fill();
    }

    function paint(site) {
        const card = wrap.querySelector(`[data-site-card][data-site="${site.id}"]`);
        if (!card) return;
        const latest = site.latest || {};
        const state = latest.state || 'unknown';
        const changes = latest.changes || [];
        const set = (name, text) => {
            const node = card.querySelector(`[data-site-${name}]`);
            if (node) node.textContent = text;
        };
        set('sessions', site.sessions);
        const counts = Object.entries(site.counts || {}).sort((a, b) => b[1] - a[1])
            .slice(0, 2).map(([key, value]) => `${value} ${labels[key] || key}`).join(' · ');
        set('counts', counts || 'no sessions yet');
        set('drift', changes.length ? changes.join(', ') : 'none');
        set('state', latest.state ? (labels[state] || state) : '—');
        set('rule', latest.rule ? String(latest.rule).replaceAll('_', ' ').toLowerCase() : '—');
        set('score', latest.state ? Math.round(Number(latest.score || 0) * 100) : '—');
        set('reason', latest.reason || 'Waiting for a protected request.');
        const badge = card.querySelector('[data-site-badge]');
        if (badge) {
            badge.textContent = site.sandbox ? 'Practice' : site.key ? 'Key issued' : 'Disabled';
        }
        card.dataset.state = state;
        draw(card.querySelector('[data-site-graph]'), site.series, state);
    }

    async function refresh() {
        if (document.hidden) return;
        try {
            const response = await fetch('/api/websites', {headers: {'Accept': 'application/json'}});
            if (!response.ok) return;
            const data = await response.json();
            (data.websites || []).forEach(paint);
        } catch {
            /* Keep the last paint; the detail page surfaces live health. */
        }
    }

    refresh();
    window.setInterval(refresh, 5000);
    window.addEventListener('resize', () => {
        window.clearTimeout(refresh.resize);
        refresh.resize = window.setTimeout(refresh, 180);
    }, {passive: true});
})();
