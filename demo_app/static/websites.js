(() => {
    const root = document.querySelector('#website-console');
    const get = (id) => document.getElementById('website-' + id);
    const api = root.dataset.api;
    const page = root.dataset.page;
    let selected = root.dataset.selected || null;
    let practiceSession = null;
    let refreshVersion = 0;

    const labels = {
        active: 'Active', challenged: 'Step-up required', restricted: 'Restricted', paused: 'Paused', held: 'Admin hold', revoked: 'Revoked', expired: 'Expired',
    };
    const controls = {
        allow: {states: ['challenged', 'restricted', 'paused'], prompt: 'Clear the restriction and allow this session to continue?'},
        restrict: {states: ['active', 'challenged'], prompt: 'Restrict protected actions until this session verifies?'},
        pause: {states: ['active', 'challenged', 'restricted', 'paused'], prompt: 'Pause access and require an admin to release the hold?'},
        release: {states: ['held'], prompt: 'Permit the user to verify and rotate this session?'},
        revoke: {states: ['active', 'challenged', 'restricted', 'paused', 'held'], prompt: 'Revoke this session and require a fresh sign-in?'},
    };
    const actionButtons = root.querySelectorAll('[data-website-action]');
    const signals = [
        ['IP address', 'ip'], ['IP version', 'ip_version'], ['Network type', 'network_type'],
        ['Country', 'country'], ['ASN', 'asn'], ['Device', 'device'], ['Browser user agent', 'user_agent'], ['Typing dwell (ms)', 'typing_ms'],
        ['Requests per minute', 'requests_per_minute'], ['Failed sign-ins', 'failed_auth_attempts'],
    ];
    const percent = new Intl.NumberFormat(undefined, {style: 'percent', maximumFractionDigits: 1});
    const zone = root.closest('[data-timezone]').dataset.timezone;
    const clock = new Intl.DateTimeFormat(undefined, {dateStyle: 'medium', timeStyle: 'medium', timeZone: zone});
    const display = (value) => value == null ? 'Unavailable' : String(value);

    function node(tag, text, className) {
        const element = document.createElement(tag);
        if (text != null) element.textContent = text;
        if (className) element.className = className;
        return element;
    }

    async function read(url, init) {
        const response = await fetch(url, init);
        const data = await response.json();
        if (!response.ok && !data.state) {
            const message = typeof data.detail === 'string' ? data.detail : 'The request could not be completed.';
            throw new Error(message);
        }
        return data;
    }

    function renderSessions(sessions) {
        const items = sessions.map((session) => {
            const button = node('button', null, 'feed-item');
            button.type = 'button';
            button.dataset.session = session.id;
            button.setAttribute('aria-pressed', String(session.id === selected));
            const content = node('div');
            content.append(node('strong', session.current.ip), node('span', clock.format(new Date(session.updated_at))),
                node('span', session.id.slice(0, 8), 'mono'));
            button.append(content, node('span', labels[session.state], 'subtle-badge'));
            return button;
        });
        const focus = document.activeElement?.dataset.session;
        get('sessions').replaceChildren(...(items.length ? items : [node('p', 'No matching sessions.', 'empty-state')]));
        if (focus) items.find((item) => item.dataset.session === focus)?.focus({preventScroll: true});
    }

    function renderGraph(events, session) {
        const canvas = get('graph');
        if (!canvas || !canvas.getContext) return;
        const rect = canvas.getBoundingClientRect();
        const width = rect.width || 420;
        const height = rect.height || 84;
        const dpr = Math.min(window.devicePixelRatio || 1, 2);
        canvas.width = Math.round(width * dpr);
        canvas.height = Math.round(height * dpr);
        const ctx = canvas.getContext('2d');
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        ctx.clearRect(0, 0, width, height);

        const history = [...events].reverse();
        const points = history.map((event) => {
            const score = event.details?.decision?.score;
            return Number.isFinite(Number(score)) ? Number(score) : 0;
        });
        const note = get('graph-note');
        if (note) note.textContent = history.length ? history.length + ' events' : 'waiting for traffic';

        const pad = 6;
        const usableW = Math.max(width - pad * 2, 1);
        const usableH = height - pad * 2;
        ctx.strokeStyle = 'rgba(120, 130, 145, .18)';
        ctx.lineWidth = 1;
        for (const ratio of [0.33, 0.66]) {
            ctx.beginPath();
            ctx.moveTo(pad, pad + usableH * ratio);
            ctx.lineTo(width - pad, pad + usableH * ratio);
            ctx.stroke();
        }
        if (!points.length) return;

        const values = points.length === 1 ? [points[0], points[0]] : points;
        const coords = values.map((value, index) => [
            pad + (usableW * index) / (values.length - 1),
            pad + usableH - Math.min(Math.max(value, 0), 1) * usableH,
        ]);
        const tone = ['restricted', 'revoked'].includes(session?.state) ? ['#c04444', 'rgba(192, 68, 68, .22)']
            : ['challenged', 'paused', 'held'].includes(session?.state) ? ['#c08a25', 'rgba(192, 138, 37, .22)']
            : ['#2f9c68', 'rgba(47, 156, 104, .2)'];
        const gradient = ctx.createLinearGradient(0, pad, 0, height);
        gradient.addColorStop(0, tone[1]);
        gradient.addColorStop(1, 'rgba(255, 255, 255, 0)');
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
        ctx.arc(lx, ly, 3.2, 0, Math.PI * 2);
        ctx.fill();
    }

    function renderDetails({session, events}) {
        const decision = session.decision;
        const modelRisk = decision.model?.risk_probability;
        get('inspection-empty').hidden = true;
        get('inspection').hidden = false;
        get('evidence').hidden = false;
        get('session-id').textContent = 'Session ' + session.id.slice(0, 8);
        get('state').hidden = false;
        get('state').textContent = labels[session.state] + ' · HTTP ' + session.http_status;
        get('rule').textContent = decision.rule?.replaceAll('_', ' ') || 'Baseline captured';
        const changed = decision.changes?.length ? ' Drift: ' + decision.changes.join(', ') + '.' : '';
        const retained = decision.restriction_retained ? ' The earlier restriction remains in effect.' : '';
        get('reason').textContent = (decision.reason || 'Waiting for a protected request.') + changed + retained;
        get('policy-score').textContent = decision.score == null ? '—'
            : percent.format(decision.score) + ' · v' + decision.policy_version;
        get('score').textContent = modelRisk == null ? '—' : percent.format(modelRisk);
        get('meter').hidden = modelRisk == null;
        if (modelRisk != null) get('meter').value = modelRisk;
        get('signals').replaceChildren(...signals.map(([name, field]) => {
            const before = session.baseline[field];
            const after = session.current[field];
            const row = node('tr');
            row.append(node('td', name), node('td', ['device', 'user_agent'].includes(field) ? display(before).slice(0, 12) : display(before)),
                node('td', ['device', 'user_agent'].includes(field) ? display(after).slice(0, 12) : display(after),
                    before !== after ? 'signal-drift' : null));
            return row;
        }));
        get('export').href = page + '/sessions/' + session.id + '/evidence';
        renderGraph(events, session);
        const baseline = session.baseline || {};
        const changedSignals = decision.changes || [];
        get('live-baseline').textContent = baseline.ip || '—';
        get('live-baseline-meta').textContent = [baseline.country, baseline.network_type, baseline.asn].filter(Boolean).join(' · ') || 'captured';
        get('live-drift').textContent = changedSignals.length ? changedSignals.length + ' changed' : 'stable';
        get('live-drift-meta').textContent = changedSignals.length ? changedSignals.join(' · ') : 'no signals differ from baseline';
        get('live-enforcement').textContent = labels[session.state] || session.state;
        get('live-checks').textContent = events.length;
        get('live-checks-meta').textContent = (decision.rule || 'baseline captured').replaceAll('_', ' ').toLowerCase();
        for (const button of actionButtons) {
            button.hidden = !controls[button.dataset.websiteAction].states.includes(session.state);
        }
        get('events').replaceChildren(...events.map((event) => {
            const card = node('div', null, 'feed-item');
            const content = node('div');
            const status = event.details.http_status ? ' · HTTP ' + event.details.http_status : '';
            content.append(node('strong', event.action.replace(/^website_/, '').replaceAll('_', ' ')),
                node('span', clock.format(new Date(event.at)) + status), node('span', event.hash, 'mono website-hash'));
            card.append(content);
            return card;
        }));
    }

    async function refresh() {
        const version = ++refreshVersion;
        try {
            const filter = new URLSearchParams({state: get('filter').value});
            const {sessions} = await read(api + '/sessions?' + filter);
            if (version !== refreshVersion) return;
            if (!selected && sessions.length) selected = sessions[0].id;
            renderSessions(sessions);
            if (selected) {
                const details = await read(api + '/sessions/' + selected);
                if (version !== refreshVersion) return;
                renderDetails(details);
            }
            get('health').textContent = 'Live · updates every 3s';
        } catch {
            if (version === refreshVersion) get('health').textContent = 'Connection interrupted';
        }
    }

    get('filter').addEventListener('change', refresh);
    get('sessions').addEventListener('click', (event) => {
        const button = event.target.closest('[data-session]');
        if (!button) return;
        selected = button.dataset.session;
        refresh();
    });
    for (const button of actionButtons) {
        button.addEventListener('click', async () => {
            const action = button.dataset.websiteAction;
            if (!selected || !confirm(controls[action].prompt)) return;
            button.disabled = true;
            try {
                await read(api + '/sessions/' + selected + '/' + action, {method: 'POST'});
                await refresh();
            } catch (error) {
                get('health').textContent = error.message;
            } finally {
                button.disabled = false;
            }
        });
    }

    const form = get('practice');
    if (form) {        const live = form.elements.live;
        const feedback = get('feedback');
        const check = form.querySelector('[value="check"]');
        const capture = form.querySelector('[value="capture"]');
        let timer;
        let busy = false;
        async function send(mode) {
            clearTimeout(timer);
            if (busy || !form.reportValidity() || (mode === 'check' && !practiceSession)) return;
            busy = true;
            capture.disabled = true;
            check.disabled = true;
            const fields = new FormData(form);
            const path = api + '/practice' + (mode === 'check' ? '/' + practiceSession : '');
            const payload = {
                profile: fields.get('profile'), new_device: fields.get('device') === 'new',
                new_user_agent: fields.get('user_agent') === 'new',
                typing_ms: Number(fields.get('typing_ms')), requests_per_minute: Number(fields.get('requests_per_minute')),
                failed_auth_attempts: Number(fields.get('failed_auth_attempts')),
            };
            try {
                const data = await read(path, {method: 'POST', headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify(payload)});
                selected = practiceSession = data.id;
                feedback.textContent = mode === 'capture'
                    ? 'Baseline captured. Change one or more signals to make a comparison.'
                    : 'Website response · HTTP ' + data.http_status + ' · ' + labels[data.state];
                await refresh();
            } catch (error) {
                feedback.textContent = error.message;
            } finally {
                busy = false;
                capture.disabled = false;
                check.disabled = live.disabled = !practiceSession;
            }
        }
        form.addEventListener('submit', (event) => {
            event.preventDefault();
            send(event.submitter?.value || 'check');
        });
        form.addEventListener('input', (event) => {
            clearTimeout(timer);
            if (live.checked && event.target !== live && practiceSession) timer = setTimeout(() => send('check'), 500);
        });
    }
    const bench = get('drift');
    if (bench) {
        const result = get('drift-result');
        bench.addEventListener('submit', async (event) => {
            event.preventDefault();
            if (!selected) {
                result.textContent = 'Select a session in the stream first.';
                result.dataset.tone = 'warn';
                return;
            }
            const fields = new FormData(bench);
            const number = (name) => fields.get(name) === '' ? null : Number(fields.get(name));
            const payload = {
                profile: fields.get('profile'),
                new_device: fields.get('new_device') === 'on',
                new_user_agent: fields.get('new_user_agent') === 'on',
                typing_ms: number('typing_ms'),
                requests_per_minute: number('requests_per_minute'),
                failed_auth_attempts: number('failed_auth_attempts'),
            };
            const button = bench.querySelector('button');
            button.disabled = true;
            try {
                const data = await read(api + '/sessions/' + selected + '/simulate', {
                    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload)});
                const decision = data.decision || {};
                const changes = decision.changes?.length ? ' · drift: ' + decision.changes.join(', ') : '';
                result.textContent = 'HTTP ' + data.http_status + ' · ' + (labels[data.state] || data.state)
                    + ' · ' + (decision.rule || '').replaceAll('_', ' ') + ' — ' + (decision.reason || '') + changes;
                result.dataset.tone = ['restricted', 'revoked'].includes(data.state) ? 'bad'
                    : ['challenged', 'paused', 'held'].includes(data.state) ? 'warn' : 'ok';
                await refresh();
            } catch (error) {
                result.textContent = error.message;
                result.dataset.tone = 'bad';
            } finally {
                button.disabled = false;
            }
        });
    }
    refresh();
    window.setInterval(() => { if (!document.hidden) refresh(); }, 3000);
})();
