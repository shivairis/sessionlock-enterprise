/* Pulse: the console's living layer.
   Gives every page a voice, a heartbeat and a clock. Nothing here touches
   application data — it reads the page, never credentials or session content. */
(() => {
    const rail = document.querySelector('[data-pulse-rail]');
    if (!rail) return;
    const motion = matchMedia('(prefers-reduced-motion: reduce)');

    /* ── Page voices ──────────────────────────────────────────────── */
    const PAGES = [
        {match: /^\/dashboard/, accent: '#2563eb', lines: [
            'Continuous monitoring is active for this workspace.',
            'Every policy decision is recorded with its evidence.',
        ]},
        {match: /^\/audit/, accent: '#334155', lines: [
            'Every decision is written to an append-only audit trail.',
            'Search by actor, action, session or evidence hash.',
        ]},
        {match: /^\/incidents/, accent: '#b42318', lines: [
            'Incidents group related signals for investigation.',
            'Open a case to preserve its evidence and timeline.',
        ]},
        {match: /^\/policies/, accent: '#6d28d9', lines: [
            'Thresholds are evaluated on every protected action.',
            'Publishing a policy applies it to new sessions.',
        ]},
        {match: /^\/websites/, accent: '#0f766e', lines: [
            'Website sessions inherit workspace policy.',
            'Register an origin to issue a scoped key.',
        ]},
        {match: /^\/inspection/, accent: '#2563eb', lines: [
            'Signals are compared with the sign-in baseline.',
            'The view refreshes every five seconds.',
        ]},
        {match: /^\/intelligence/, accent: '#4338ca', lines: [
            'Risk combines model output with explicit signal rules.',
            'Calibration is fixed at fit time, not per request.',
        ]},
        {match: /^\/assistant/, accent: '#2563eb', lines: [
            'The workspace analyst can explain any recorded decision.',
            'Ask about policy, signals, or the current session.',
        ]},
        {match: /^\/biometrics/, accent: '#0f766e', lines: [
            'Typing cadence is compared with your enrolled profile.',
            'Samples stay local to this workspace.',
        ]},
        {match: /^\/admin/, accent: '#334155', lines: [
            'Role changes are recorded in the audit trail.',
            'Least privilege is the default for every member.',
        ]},
        {match: /^\/passkeys/, accent: '#2563eb', lines: [
            'Passkeys keep private keys on the device.',
            'The server stores only the public key.',
        ]},
        {match: /^\/transfer/, accent: '#0f766e', lines: [
            'Protected transfers are scored before they complete.',
            'Step-up verification is bound to the exact transfer.',
        ]},
        {match: /^\/enforcement/, accent: '#b45309', lines: [
            'Practice checks run against the live policy.',
            'No funds move in this simulation.',
        ]},
        {match: /^\/operator/, accent: '#b42318', lines: [
            'Response actions are logged with the operator identity.',
            'Contain first, then investigate.',
        ]},
        {match: /^\/analyst/, accent: '#334155', lines: [
            'Compare model output with the explicit rule that fired.',
            'Export the evidence behind any decision.',
        ]},
        {match: /^\/workspace/, accent: '#334155', lines: [
            'Members inherit workspace policy.',
            'Connected websites are scoped to this tenant.',
        ]},
    ];

    const GENERIC = [
        'Least privilege is a default, not a project.',
        'Every privileged action should leave a trace.',
        'Verify the device, the network and the behaviour — not just the password.',
        'Rotate credentials on a schedule you can prove.',
        'Backups are only useful when restore has been tested.',
        'An alert without a runbook is just a notification.',
        'Session lifetime should match the sensitivity of the action.',
        'Trust is earned per request, not once per day.',
        'Log the decision, the evidence and the policy version.',
        'Passkeys remove the shared secret from the login flow.',
        'Network location is context, not identity.',
        'Review access after every role change.',
        'Keep the audit trail append-only.',
        'Least data, shortest retention, clearest purpose.',
        'Strong authentication is a floor, not a ceiling.',
        'Document the exception before you grant it.',
        'Measure false positives, not just detections.',
        'Containment is reversible; deletion is not.',
        'Incident reviews should change something concrete.',
        'Assume the attacker already has one credential.',
    ];

    const path = location.pathname;
    const page = PAGES.find(entry => entry.match.test(path));
    const accent = (page && page.accent) || '#2563eb';
    rail.style.setProperty('--pulse-accent', accent);
    document.body.dataset.page = path.split('/')[1] || 'overview';

    let deck = [...((page && page.lines) || []), ...GENERIC];
    let index = 0;
    const quote = rail.querySelector('[data-pulse-quote]');
    const next = rail.querySelector('[data-pulse-next]');
    let swapTimer;
    let cycle;

    function show(text) {
        if (!quote) return;
        if (motion.matches) {quote.textContent = text; return;}
        rail.classList.add('is-swapping');
        clearTimeout(swapTimer);
        swapTimer = setTimeout(() => {
            quote.textContent = text;
            rail.classList.remove('is-swapping');
        }, 180);
    }
    function advance() {
        if (!deck.length) return;
        index = (index + 1) % deck.length;
        show(deck[index]);
    }
    function schedule() {
        clearInterval(cycle);
        if (motion.matches) return;
        cycle = setInterval(advance, 10500);
    }
    if (quote) quote.textContent = deck[0] || '';
    if (next) next.addEventListener('click', () => {advance(); schedule();});
    rail.addEventListener('pointerenter', () => clearInterval(cycle));
    rail.addEventListener('pointerleave', schedule);
    rail.addEventListener('focusin', () => clearInterval(cycle));
    rail.addEventListener('focusout', schedule);
    document.addEventListener('visibilitychange', () => {
        if (document.hidden) clearInterval(cycle);
        else schedule();
    });

    /* ── Interaction heartbeat ────────────────────────────────────── */
    const bars = [...rail.querySelectorAll('.pulse-rail-signal i')];
    const levels = bars.map(() => 0.22);
    let frame;
    function paintBars() {
        bars.forEach((bar, i) => {
            bar.style.transform = `scaleY(${0.14 + levels[i] * 0.86})`;
            bar.style.opacity = String(0.35 + levels[i] * 0.55);
        });
        frame = undefined;
    }
    function decay() {
        let alive = false;
        for (let i = 0; i < levels.length; i += 1) {
            levels[i] *= 0.82;
            if (levels[i] > 0.24) alive = true;
        }
        paintBars();
        if (alive) frame = requestAnimationFrame(decay);
    }
    function beat(strength) {
        if (motion.matches || !bars.length) return;
        const centre = Math.floor(Math.random() * levels.length);
        levels[centre] = Math.min(1, strength);
        if (centre > 0) levels[centre - 1] = Math.min(1, strength * 0.7);
        if (centre < levels.length - 1) levels[centre + 1] = Math.min(1, strength * 0.7);
        if (frame === undefined) frame = requestAnimationFrame(decay);
    }
    paintBars();
    document.addEventListener('keydown', event => {
        if (event.metaKey || event.ctrlKey || event.altKey) return;
        beat(0.55 + Math.random() * 0.45);
    });
    document.addEventListener('pointerdown', () => beat(0.45), {passive: true});
    setInterval(() => {
        if (!document.hidden) beat(0.28 + Math.random() * 0.22);
    }, 3600);

    /* ── Live clock in the workspace timezone ─────────────────────── */
    const clock = rail.querySelector('[data-pulse-clock]');
    const shell = document.querySelector('.console-shell');
    const zone = shell && shell.dataset.timezone;
    if (clock) {
        const tick = () => {
            let text;
            try {
                text = new Intl.DateTimeFormat([], {hour: '2-digit', minute: '2-digit', timeZone: zone || undefined}).format(new Date());
            } catch {
                text = new Date().toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'});
            }
            clock.textContent = text;
        };
        tick();
        setInterval(tick, 15000);
        clock.title = `Workspace time · ${zone || 'local'}`;
    }

    /* ── Count-up on load, never on updates ───────────────────────── */
    if (!motion.matches) {
        for (const value of document.querySelectorAll('.metric-value')) {
            const raw = value.textContent.trim();
            if (!/^\d{1,6}$/.test(raw)) continue;
            const target = Number(raw);
            if (target < 3) continue;
            const started = performance.now();
            const step = now => {
                const progress = Math.min(1, (now - started) / 650);
                value.textContent = String(Math.round(target * (1 - (1 - progress) ** 3)));
                if (progress < 1) requestAnimationFrame(step);
            };
            requestAnimationFrame(step);
        }
    }

    /* ── Dashboard live line ──────────────────────────────────────── */
    const now = document.querySelector('[data-overview-now]');
    if (now) {
        const out = now.querySelector('span');
        const num = key => {
            const node = document.querySelector(`[data-metric="${key}"]`);
            const value = node && Number(node.textContent.trim());
            return Number.isFinite(value) ? value : null;
        };
        const lines = () => {
            const active = num('active');
            const elevated = num('elevated');
            const restricted = num('restricted');
            const watching = num('connected_active');
            const sites = num('connected_sites');
            if (active === 0) return ['No active sessions. The calmest dashboard you’ll see today.'];
            if (elevated === 0 && active) return ['Zero elevated risk. Suspiciously good.', 'All quiet. The logs disagree, but they always do.'];
            const copy = [`${active} active · ${elevated} elevated · ${restricted ?? 0} interventions`];
            if (watching !== null) copy.push(`${watching} website session${watching === 1 ? '' : 's'} across ${sites ?? 0} site${sites === 1 ? '' : 's'}`);
            copy.push(`Policy is holding. ${restricted ?? 0} intervention${restricted === 1 ? '' : 's'} in the last day.`);
            return copy;
        };
        let turn = 0;
        const write = (text, animate) => {
            if (!text || out.textContent === text) return;
            out.textContent = text;
            if (!animate || motion.matches) return;
            now.classList.add('is-swapping');
            setTimeout(() => now.classList.remove('is-swapping'), 140);
        };
        const refresh = () => {
            const copy = lines();
            if (!copy.length) return;
            write(copy[turn % copy.length], true);
            turn += 1;
        };
        refresh();
        setInterval(refresh, 6500);
        document.addEventListener('visibilitychange', () => {
            if (!document.hidden) refresh();
        });
    }

    schedule();
})();
