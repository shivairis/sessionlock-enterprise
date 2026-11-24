(() => {
    const banner = document.querySelector('[data-session-notice]');
    if (!banner) return;
    const background = document.querySelectorAll('.console-nav, .console-body');
    let previousFocus;
    const title = banner.querySelector('[data-session-notice-title]');
    const description = banner.querySelector('[data-session-notice-text]');
    const result = banner.querySelector('[data-session-notice-result]');
    const form = banner.querySelector('[data-session-notice-form]');
    const password = banner.querySelector('[data-session-password]');
    const passkey = banner.querySelector('[data-session-passkey]');
    const cancel = banner.querySelector('[data-session-cancel]');
    const cancellations = banner.querySelector('[data-session-cancellations]');
    let polling = false;
    let loading = false;
    let busy = false;
    let ended = false;
    let recovery;
    let timer;

    function visible(show) {
        const opening = show && banner.hidden;
        if (opening) previousFocus = document.activeElement;
        banner.hidden = !show;
        document.body.classList.toggle('session-verification-visible', show);
        for (const element of background) element.inert = show;
        if (opening) banner.focus();
        if (!show && previousFocus?.isConnected) {previousFocus.focus(); previousFocus = undefined;}
    }

    function controls() {
        const held = recovery?.state === 'held';
        form.hidden = held;
        cancel.hidden = held;
        password.hidden = recovery?.state !== 'paused';
        form.elements.password.required = !password.hidden;
        for (const button of banner.querySelectorAll('button')) button.disabled = busy || !recovery;
        passkey.disabled = busy || !recovery?.has_passkey;
        passkey.textContent = recovery?.has_passkey ? 'Verify with a passkey' : 'Passkey not enrolled';
        cancellations.textContent = recovery && !held ? `${recovery.cancellations} of 3 cancellations` : '';
    }

    async function post(path, body) {
        const response = await fetch(path, {method: 'POST', headers: {Accept: 'application/json',
            'Content-Type': body instanceof URLSearchParams ? 'application/x-www-form-urlencoded' : 'application/json'},
            body: body instanceof URLSearchParams ? body : JSON.stringify(body)});
        if (response.redirected) {
            location.assign(response.url);
            throw new Error('The session changed. Opening verification.');
        }
        const data = await response.json();
        if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'Verification failed. Try again.');
        return data;
    }

    async function show(status, detail = '') {
        if (status === 401) {
            ended = true;
            location.assign('/login?notice=policy-ended');
            return;
        }
        visible(true);
        const hint = ['held', 'paused', 'restricted', 'challenged'].find(state => detail.includes(state));
        if (loading || (recovery && (!hint || hint === recovery.state))) return;
        loading = true;
        controls();
        try {
            const response = await fetch('/api/security/recovery', {cache: 'no-store'});
            if (response.status === 401) {location.assign('/login'); return;}
            if (!response.ok) throw new Error('Unable to load verification. Please retry.');
            recovery = await response.json();
            const held = recovery.state === 'held';
            title.textContent = held ? 'Session held by an administrator' : 'Verify your session';
            description.textContent = held ? 'Contact your administrator to release this session.'
                : 'Your session context changed. Use your authenticator or an enrolled passkey to continue.';
            controls();
        } catch (error) {
            result.textContent = error.message;
        } finally {
            loading = false;
        }
    }

    async function verify(action) {
        if (busy || !recovery || recovery.state === 'held') return;
        busy = true;
        result.textContent = '';
        controls();
        try {
            await action();
        } catch (error) {
            result.textContent = error.name === 'NotAllowedError'
                ? 'Passkey request cancelled or timed out. Retry or use your authenticator code.'
                : error.name === 'SecurityError' ? 'Open the enrolled Session Enterprise domain in a secure browser to use this passkey.'
                : error.message;
        } finally {
            busy = false;
            controls();
        }
    }

    banner.addEventListener('keydown', event => {
        if (event.key !== 'Tab') return;
        const fields = [...banner.querySelectorAll('button:not(:disabled):not([hidden]), input:not(:disabled)')]
            .filter(field => field.getClientRects().length);
        const first = fields[0], last = fields[fields.length - 1];
        if (!first) {event.preventDefault(); return;}
        if (event.shiftKey && (document.activeElement === first || document.activeElement === banner)) {
            event.preventDefault(); last.focus();
        } else if (!event.shiftKey && (document.activeElement === last || document.activeElement === banner)) {
            event.preventDefault(); first.focus();
        }
    });

    form.addEventListener('submit', event => {
        event.preventDefault();
        verify(async () => {
            await post('/session/verify', new URLSearchParams(new FormData(form)));
            location.reload();
        });
    });

    function decode(value) {
        const base = value.replace(/-/g, '+').replace(/_/g, '/');
        return Uint8Array.from(atob(base.padEnd(Math.ceil(base.length / 4) * 4, '=')), char => char.charCodeAt(0));
    }
    function encode(value) {
        return btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }
    passkey.addEventListener('click', () => verify(async () => {
        if (location.origin !== recovery.passkey_origin) {
            throw new Error('Use your authenticator here, or sign in at ' + recovery.passkey_origin + ' to use the enrolled passkey.');
        }
        if (!window.isSecureContext || !window.PublicKeyCredential || !navigator.credentials) {
            throw new Error('This browser cannot use passkeys. Enter your authenticator code.');
        }
        const options = await post('/api/passkeys/recovery/options', {});
        options.challenge = decode(options.challenge);
        options.allowCredentials = (options.allowCredentials || []).map(key => ({...key, id: decode(key.id)}));
        result.textContent = 'Approve the passkey request on your device.';
        const credential = await navigator.credentials.get({publicKey: options});
        if (!credential) throw new Error('No passkey selected.');
        await post('/api/passkeys/recovery/verify', {id: credential.id, rawId: encode(credential.rawId), type: credential.type,
            clientExtensionResults: credential.getClientExtensionResults?.() || {},
            response: {clientDataJSON: encode(credential.response.clientDataJSON),
                authenticatorData: encode(credential.response.authenticatorData), signature: encode(credential.response.signature),
                userHandle: credential.response.userHandle ? encode(credential.response.userHandle) : null}});
        location.reload();
    }));
    cancel.addEventListener('click', () => verify(async () => {
        const response = await post('/session/verify/cancel', new URLSearchParams({expected_count: recovery.cancellations}));
        if (response.ended) {
            ended = true;
            location.assign(response.redirect);
        } else {
            recovery.cancellations = response.cancellations;
            result.textContent = 'Verification cancelled. Protected actions still require verification.';
        }
    }));

    async function check() {
        if (polling || ended || busy || document.hidden) return;
        polling = true;
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 3500);
        try {
            const response = await fetch('/api/security/status', {cache: 'no-store', signal: controller.signal,
                headers: {Accept: 'application/json'}});
            if ([401, 403, 423].includes(response.status)) {
                const data = await response.json();
                await show(response.status, typeof data.detail === 'string' ? data.detail : '');
            } else if (response.ok) {
                visible(false);
                recovery = undefined;
            }
        } catch {
            // Server-side enforcement also applies while a status request is unavailable.
        } finally {
            clearTimeout(timeout);
            polling = false;
        }
    }
    window.addEventListener('sessionlock:verification-required', event => show(event.detail.status));
    document.addEventListener('visibilitychange', check);
    window.addEventListener('online', check);
    function start() {
        clearInterval(timer);
        timer = setInterval(check, 1000);
        check();
    }
    window.addEventListener('pageshow', start);
    window.addEventListener('pagehide', () => clearInterval(timer));
    start();
})();
