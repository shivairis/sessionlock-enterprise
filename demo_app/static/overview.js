(() => {
    const feed = document.querySelector('#overview-events');
    const zone = document.querySelector('.console-shell').dataset.timezone;
    const clock = new Intl.DateTimeFormat(undefined, {timeZone: zone, hour: '2-digit', minute: '2-digit', hourCycle: 'h23'});
    const number = new Intl.NumberFormat();
    const eventNames = {
        website_request_evaluated: 'Website policy check',
        website_baseline_captured: 'Website baseline captured',
        website_session_rotated: 'Website session rotated',
        website_session_recovered: 'Website session recovered',
        session_risk_decision: 'Workspace risk decision',
        session_policy_published: 'Policy published',
        session_verification_cancelled: 'Verification cancelled',
    };

    const chartVersions = new Map();
    function renderChart(points, prefix, series) {
        const version = JSON.stringify(points);
        if (chartVersions.get(prefix) === version) return;
        chartVersions.set(prefix, version);
        const values = points.flatMap(point => series.map(({key}) => point[key]));
        const maximum = Math.max(1, ...values);
        const total = values.reduce((sum, value) => sum + value, 0);
        const chart = document.querySelector('#' + prefix + '-chart');
        document.querySelector('#' + prefix + '-total').textContent = number.format(total);
        document.querySelector('#' + prefix + '-empty').hidden = total !== 0;
        chart.replaceChildren(...points.map(point => {
            const item = document.createElement('li');
            const time = clock.format(new Date(point.time));
            const details = series.map(({key, label}) => point[key] + ' ' + label);
            const summary = time + ' · ' + details.join(', ');
            item.title = summary;
            item.setAttribute('aria-label', summary);
            const bars = document.createElement('div');
            bars.className = 'overview-bars';
            bars.setAttribute('aria-hidden', 'true');
            for (const {key} of series) {
                const bar = document.createElement('span');
                bar.style.height = (point[key] / maximum * 100) + '%';
                bars.append(bar);
            }
            const caption = document.createElement('time');
            caption.dateTime = point.time;
            caption.textContent = time;
            item.append(bars, caption);
            return item;
        }));
    }

    let outcomesVersion;
    function renderOutcomes(counts) {
        const version = JSON.stringify(counts);
        if (version === outcomesVersion) return;
        outcomesVersion = version;
        const total = Object.values(counts).reduce((sum, count) => sum + count, 0);
        const chart = document.querySelector('#overview-donut');
        chart.querySelector('strong').textContent = number.format(total);
        let position = 0;
        const stops = [];
        for (const [key, count] of Object.entries(counts)) {
            if (!count) continue;
            const end = position + count / total * 100;
            stops.push('var(--' + key + ') ' + position + '% ' + end + '%');
            position = end;
        }
        chart.style.setProperty('--outcome-ring', stops.length ? 'conic-gradient(' + stops.join(', ') + ')' : '#eef1f5');
        for (const row of document.querySelectorAll('[data-outcome]')) {
            const count = counts[row.dataset.outcome];
            const meter = row.querySelector('meter');
            meter.max = Math.max(total, 1);
            meter.value = count;
            row.querySelector('span').textContent = number.format(count);
        }
    }

    const interventionActions = new Set(['step_up', 'restrict', 'pause', 'revoke', 'deny', 'block', 'alert']);
    let latest = null;
    let events = [];
    let eventFilter = 'all';
    function renderEvents() {
        const visible = eventFilter === 'all' ? events : events.filter(event => interventionActions.has(event.decision));
        const version = eventFilter + ':' + visible.map(event => event.id).join();
        if (latest === version) return;
        latest = version;
        if (!visible.length) {
            const empty = document.createElement('p');
            empty.className = 'empty-state';
            empty.textContent = eventFilter === 'all' ? 'No audit events have been recorded.' : 'No interventions in the latest events.';
            feed.replaceChildren(empty);
            return;
        }
        feed.replaceChildren(...visible.map(event => {
            const row = document.createElement('div');
            row.className = 'overview-event-row';
            const info = document.createElement('div');
            const title = document.createElement('strong');
            const inferred = event.action.replaceAll('_', ' ');
            title.textContent = eventNames[event.action] || inferred[0].toUpperCase() + inferred.slice(1);
            if (event.url) {
                const anchor = document.createElement('a');
                anchor.href = event.url;
                anchor.append(title);
                info.append(anchor);
            } else {
                info.append(title);
            }
            const source = document.createElement('small');
            source.textContent = event.source;
            const time = document.createElement('time');
            time.dateTime = event.time;
            time.textContent = clock.format(new Date(event.time));
            info.append(source);
            const end = document.createElement('div');
            end.className = 'overview-event-end';
            if (event.decision) {
                const badge = document.createElement('span');
                badge.className = 'overview-event-badge';
                badge.dataset.decision = event.decision;
                const labels = {allow: 'Allowed', step_up: 'Step-up', pause: 'Paused', restrict: 'Restricted', revoke: 'Revoked'};
                badge.textContent = labels[event.decision] || event.decision;
                end.append(badge);
            }
            end.append(time);
            row.append(info, end);
            return row;
        }));
    }

    function render(data) {
        renderChart(data.trend, 'overview-policy', [{key: 'allowed', label: 'allowed'}, {key: 'restricted', label: 'interventions'}]);
        renderChart(data.sign_ins, 'overview-auth', [{key: 'password', label: 'password'}, {key: 'passkey', label: 'passkey'}]);
        renderOutcomes(data.outcomes);
        events = data.events;
        renderEvents();
    }

    const chartSwitch = document.querySelector('.overview-chart-menu .overview-switch');
    const switches = Array.from(chartSwitch.querySelectorAll('[data-chart-mode]'));
    const views = document.querySelectorAll('[data-chart-view]');
    function selectChart(mode) {
        for (const button of switches) button.setAttribute('aria-pressed', String(button.dataset.chartMode === mode));
        for (const view of views) view.hidden = view.dataset.chartView !== mode;
    }
    chartSwitch.hidden = false;
    selectChart('policy');
    for (const button of switches) button.addEventListener('click', () => selectChart(button.dataset.chartMode));

    const eventControls = document.querySelector('.overview-feed-controls');
    const eventButtons = eventControls.querySelectorAll('[data-event-filter]');
    eventControls.hidden = false;
    for (const button of eventButtons) button.addEventListener('click', () => {
        eventFilter = button.dataset.eventFilter;
        for (const option of eventButtons) option.setAttribute('aria-pressed', String(option === button));
        renderEvents();
    });

    const initial = JSON.parse(document.querySelector('#overview-initial').textContent);
    render(initial);
    window.addEventListener('sessionlock:overview', event => {
        render(event.detail);
        const state = event.detail.session_state;
        const box = document.querySelector('.overview-current');
        if (box.dataset.sessionState === state) return;
        box.dataset.sessionState = state;
        box.querySelector('span').textContent = state === 'restricted' ? 'Restricted session' : 'Session active';
        document.querySelector('[data-session-symbol]').textContent = state === 'restricted' ? '!' : '✓';
        document.querySelector('#overview-restricted').hidden = state !== 'restricted';
    });
})();
