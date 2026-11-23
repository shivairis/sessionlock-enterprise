/* Live identity layer for the sign-in page.
   Purely presentational: it never reads or stores credential values.
   It reacts to cadence and form state so the page demonstrates the
   product's premise — a session observed continuously, not once. */
(() => {
    const page = document.querySelector('.signin-page');
    if (!page) return;
    const motion = matchMedia('(prefers-reduced-motion: reduce)');

    /* ── Time-aware dateline ──────────────────────────────────────── */
    const dayNode = page.querySelector('[data-signin-day]');
    const timeNode = page.querySelector('[data-signin-time]');
    function paintDateTime() {
        const now = new Date();
        const locale = document.documentElement.lang || 'en';
        if (dayNode) dayNode.textContent = new Intl.DateTimeFormat(locale, {
            timeZone: 'Asia/Kolkata', weekday: 'long', day: 'numeric', month: 'short',
        }).format(now);
        if (timeNode) timeNode.textContent = new Intl.DateTimeFormat(locale, {
            timeZone: 'Asia/Kolkata', hour: '2-digit', minute: '2-digit', hourCycle: 'h23',
        }).format(now) + ' IST';
    }
    paintDateTime();
    setInterval(paintDateTime, 20000);
    window.addEventListener('sessionlock:language', paintDateTime);


    /* ── Pointer-driven light ─────────────────────────────────────── */
    let frame;
    let x = 0;
    let y = 0;
    function paint() {
        page.style.setProperty('--aura-x', x + 'px');
        page.style.setProperty('--aura-y', y + 'px');
        frame = undefined;
    }
    page.addEventListener('pointermove', event => {
        if (motion.matches || event.pointerType !== 'mouse') return;
        x = event.clientX;
        y = event.clientY;
        if (frame === undefined) frame = requestAnimationFrame(paint);
    }, {passive: true});

    /* ── Rhythm strip ─────────────────────────────────────────────── */
    const live = page.querySelector('[data-signin-live]');
    const label = live && live.querySelector('[data-live-label]');
    const wave = live && live.querySelector('[data-live-wave]');
    if (!live || !label || !wave) return;

    const BARS = motion.matches ? 0 : 26;
    const levels = Array.from({length: BARS}, (_, i) => 0.22 + Math.abs(Math.sin(i * 0.9)) * 0.26);
    const bars = [];
    for (let i = 0; i < BARS; i += 1) {
        const bar = document.createElement('i');
        wave.appendChild(bar);
        bars.push(bar);
    }
    function draw() {
        for (let i = 0; i < BARS; i += 1) {
            bars[i].style.height = Math.round(14 + levels[i] * 86) + '%';
        }
    }
    draw();

    function setState(state, text) {
        live.dataset.state = state;
        if (label.textContent !== text) label.textContent = text;
    }

    let cooling;
    let ticking;
    function push(strength) {
        if (!BARS) return;
        levels.pop();
        levels.unshift(Math.min(1, strength));
        if (ticking === undefined) ticking = requestAnimationFrame(tick);
    }
    function tick() {
        let alive = false;
        for (let i = 0; i < BARS; i += 1) {
            levels[i] *= 0.86;
            if (levels[i] > 0.2) alive = true;
        }
        draw();
        if (alive) {
            ticking = requestAnimationFrame(tick);
        } else {
            ticking = undefined;
        }
    }
    function pulse(strength) {
        push(strength);
        clearTimeout(cooling);
        cooling = setTimeout(() => {
            if (document.querySelector('[name=totp_code]').value.length === 6) return;
            setState('idle', 'Ambient check running');
        }, 2600);
    }

    /* Pointer movement feeds the same signal strip, so the page feels
       observed rather than decorated. */
    let lastRipple = 0;
    page.addEventListener('pointermove', event => {
        if (motion.matches || event.pointerType !== 'mouse') return;
        const now = performance.now();
        if (now - lastRipple < 90) return;
        lastRipple = now;
        push(0.22 + Math.random() * 0.28);
    }, {passive: true});

    /* ── Prompt copy ──────────────────────────────────────────────── */
    const COPY = {
        left: {
            idle: ['Continuous verification.', 'Every request is scored against your baseline.'],
            email: ['Identity in context.', 'A session begins before the first password.'],
            typing: ['Cadence is a signal.', 'Keystroke rhythm is difficult to borrow.'],
            code: ['Second factor.', 'The authenticator closes the loop.'],
        },
        right: {
            idle: ['One session. Many signals.', 'Device, network, cadence and behaviour.'],
            email: ['Trust is measured.', 'Not assumed at the door and forgotten.'],
            typing: ['The pattern is personal.', 'Borrowed credentials do not borrow hands.'],
            code: ['Almost in.', 'Then observation continues quietly.'],
        },
    };
    const asides = [...page.querySelectorAll('[data-live-copy]')];
    let phase = 'idle';
    function story(next) {
        if (next === phase) return;
        phase = next;
        for (const aside of asides) {
            const copy = COPY[aside.dataset.liveCopy]?.[next];
            const prompts = aside.querySelector('.signin-prompts');
            if (!copy || !prompts) continue;
            const headline = prompts.querySelector('p');
            const line = prompts.querySelector('p + p');
            if (headline.textContent === copy[0]) continue;
            prompts.classList.add('is-swapping');
            setTimeout(() => {
                headline.textContent = copy[0];
                if (line) line.textContent = copy[1];
                prompts.classList.remove('is-swapping');
            }, motion.matches ? 0 : 190);
        }
    }

    /* ── Form observation ─────────────────────────────────────────── */
    const form = document.querySelector('#signin-form');
    const email = form.querySelector('[name=email]');
    const otp = form.querySelector('[name=totp_code]');
    const pips = [...page.querySelectorAll('[data-code-pips] i')];

    function paintPips() {
        const filled = otp.value.length;
        pips.forEach((pip, index) => pip.classList.toggle('on', index < filled));
    }

    let lastKey = 0;
    const gaps = [];
    form.addEventListener('keydown', event => {
        if (event.metaKey || event.ctrlKey || event.altKey || event.key.length !== 1) return;
        const now = performance.now();
        if (lastKey) {
            gaps.push(now - lastKey);
            if (gaps.length > 12) gaps.shift();
        }
        lastKey = now;
        pulse(0.35 + Math.random() * 0.65);
        setState('listening', 'Reading your rhythm…');
        if (gaps.length >= 8) {
            const mean = gaps.reduce((sum, gap) => sum + gap, 0) / gaps.length;
            const spread = Math.sqrt(gaps.reduce((sum, gap) => sum + (gap - mean) ** 2, 0) / gaps.length);
            if (mean > 0 && spread / mean < 0.6) setState('ready', 'Rhythm looks familiar');
        }
        story('typing');
    });

    email.addEventListener('focus', () => story('email'));
    email.addEventListener('input', () => story(email.value ? 'email' : 'idle'));

    otp.addEventListener('input', () => {
        paintPips();
        pulse(0.5);
        if (otp.value.length === 6) {
            setState('ready', 'Verifying the second factor');
            story('code');
        } else {
            setState('listening', otp.value ? 'Entering a one-time code' : 'Ambient check running');
            if (!otp.value) story(email.value ? 'email' : 'idle');
        }
    });

    for (const button of page.querySelectorAll('[data-signin-mode]')) {
        button.addEventListener('click', () => {
            if (button.dataset.signinMode === 'passkey') {
                setState('listening', 'Waiting for your device');
                story('email');
            } else if (otp.value.length !== 6) {
                setState('idle', 'Ambient check running');
                story(email.value ? 'email' : 'idle');
            }
        });
    }

    form.addEventListener('submit', () => {
        page.querySelector('.signin-panel')?.classList.add('is-verifying');
        setState('listening', 'Verifying your identity…');
    });
    window.addEventListener('pageshow', () => {
        page.querySelector('.signin-panel')?.classList.remove('is-verifying');
    });

    motion.addEventListener('change', () => {
        if (motion.matches) page.style.removeProperty('--aura-x');
    });

    paintPips();
})();
