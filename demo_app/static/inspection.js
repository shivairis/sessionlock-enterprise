/* ── Live session inspection ─────────────────────────────────────────
   Polls the signed-in session snapshot, updates the
   signal table in place, flashes rows whose observed value changed, and
   draws a small cadence sparkline. */
(() => {
    const root = document.querySelector('[data-inspection-live]');
    if (!root) return;

    const live = root.querySelector('[data-review-live]');
    const updated = root.querySelector('[data-review-updated]');
    const score = root.querySelector('[data-review-score]');
    const stateBadge = document.querySelector('[data-review-state]');
    const rule = root.querySelector('[data-review-rule]');
    const cadence = root.querySelector('[data-review-cadence]');
    const pause = root.querySelector('[data-review-pause]');
    const reason = root.querySelector('[data-review-reason]');
    const changes = root.querySelector('[data-review-changes]');
    const findings = root.querySelector('[data-review-findings]');
    const coverage = root.querySelector('[data-review-coverage]');
    const probability = root.querySelector('[data-review-probability]');
    const fields = root.querySelector('[data-review-fields]');
    const missing = root.querySelector('[data-review-missing]');
    const age = root.querySelector('[data-review-age]');
    const spark = root.querySelector('[data-review-spark]');
    const zone = document.querySelector('.console-shell')?.dataset.timezone || undefined;

    let paused = false;
    let inFlight = false;
    let timer;
    const seen = new Map();

    function timeLabel(iso) {
        return new Date(iso).toLocaleTimeString([], {
            hour: '2-digit', minute: '2-digit', second: '2-digit',
            ...(zone ? {timeZone: zone} : {}),
        });
    }

    function drawSpark(values) {
        if (!spark || !values?.length) return;
        const ctx = spark.getContext('2d');
        const dpr = window.devicePixelRatio || 1;
        const width = spark.clientWidth || 74;
        const height = spark.clientHeight || 22;
        spark.width = width * dpr;
        spark.height = height * dpr;
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        ctx.clearRect(0, 0, width, height);
        const max = Math.max(1, ...values);
        const gap = 2;
        const bar = (width - gap * (values.length - 1)) / values.length;
        values.forEach((value, index) => {
            const barHeight = Math.max(1, (value / max) * (height - 2));
            ctx.fillStyle = index === values.length - 1 ? '#2563eb' : '#cbd8ee';
            ctx.fillRect(index * (bar + gap), height - barHeight, bar, barHeight);
        });
    }

    function flash(row) {
        row.classList.remove('is-changed');
        void row.offsetWidth;
        row.classList.add('is-changed');
        setTimeout(() => row.classList.remove('is-changed'), 1300);
    }

    function setChanges(list) {
        if (!changes) return;
        changes.replaceChildren();
        const items = list?.length ? list : ['No signal changes from the sign-in baseline.'];
        for (const change of items) {
            const item = document.createElement('li');
            item.textContent = change;
            changes.append(item);
        }
    }

    function apply(data) {
        if (score) score.textContent = data.risk.score;
        if (stateBadge) stateBadge.textContent = `${data.risk.action.replaceAll('_', ' ')} · ${data.risk.score}/100`;
        if (rule) rule.textContent = data.risk.rule;
        if (cadence) cadence.textContent = data.cadence.per_minute;
        if (reason) reason.textContent = data.risk.reason;
        if (findings) findings.textContent = data.risk.findings?.join(' · ') || 'No elevated measured signals.';
        if (probability) probability.textContent = `${data.risk.probability}% ML`;
        if (coverage) coverage.textContent = `${data.risk.coverage.measured}/${data.risk.coverage.total} inputs measured`;
        if (fields) fields.textContent = data.risk.coverage.fields?.join(', ') || 'None';
        if (missing) {
            missing.textContent = data.risk.coverage.unavailable?.length
                ? `Not measured: ${data.risk.coverage.unavailable.join(', ')}`
                : '';
            missing.hidden = !data.risk.coverage.unavailable?.length;
        }
        if (age) age.textContent = data.session.age_minutes;
        setChanges(data.risk.changes);
        drawSpark(data.cadence.history);

        for (const signal of data.signals) {
            const row = root.querySelector(`tr[data-signal="${signal.key}"]`);
            if (!row) continue;
            const baseline = row.querySelector('[data-baseline] [data-signal-value]');
            const observed = row.querySelector('[data-observed] [data-signal-value]');
            const chip = row.querySelector('[data-state]');
            if (baseline) baseline.textContent = signal.baseline;
            if (observed) {
                if (seen.has(signal.key) && seen.get(signal.key) !== signal.observed) flash(row);
                seen.set(signal.key, signal.observed);
                observed.textContent = signal.observed;
            }
            if (chip) {
                chip.className = `signal-state signal-${signal.state}`;
                chip.textContent = signal.reading;
            }
        }

        if (updated) updated.textContent = paused ? 'Paused' : `Live · ${timeLabel(data.updated_at)}`;
        if (live) live.classList.toggle('is-paused', paused);
    }

    async function refresh() {
        if (paused || inFlight || document.hidden) return;
        inFlight = true;
        try {
            const response = await fetch('/api/inspection/live', {
                headers: {Accept: 'application/json'},
                cache: 'no-store',
            });
            if (response.status === 401) {
                location.assign('/login');
                return;
            }
            if (response.status === 403 || response.status === 423) {
                window.dispatchEvent(new CustomEvent('sessionlock:verification-required', {detail:{status:response.status}}));
                return;
            }
            if (!response.ok) throw new Error('Snapshot unavailable');
            apply(await response.json());
            if (live) live.classList.remove('is-paused');
        } catch {
            if (updated) updated.textContent = 'Reconnecting…';
            if (live) live.classList.add('is-paused');
        } finally {
            inFlight = false;
        }
    }

    pause?.addEventListener('click', () => {
        paused = !paused;
        pause.textContent = paused ? 'Resume' : 'Pause';
        pause.setAttribute('aria-pressed', String(paused));
        if (updated) updated.textContent = paused ? 'Paused' : 'Live · resuming…';
        if (live) live.classList.toggle('is-paused', paused);
        if (!paused) refresh();
    });

    document.addEventListener('visibilitychange', () => {
        if (!document.hidden) refresh();
    });

    if (spark) drawSpark(new Array(12).fill(0));
    refresh();
    timer = setInterval(refresh, 5000);
    window.addEventListener('pagehide', () => clearInterval(timer), {once: true});
})();
