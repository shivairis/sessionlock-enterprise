/* ── Ask SessionLock ──────────────────────────────────────────────────
   A small, careful chat client. It streams SSE deltas from
   POST /api/assistant/chat, renders a deliberately limited markdown subset
   (always escaped first), remembers the thread for the tab session, and
   keeps the composer honest. No external libraries, no eval, no innerHTML
   with raw model output. */

(() => {
    const root = document.querySelector('[data-assistant]');
    if (!root) return;

    const thread = root.querySelector('[data-thread]');
    const form = root.querySelector('[data-composer]');
    const input = root.querySelector('[data-input]');
    const inputLabel = root.querySelector('[data-input-label]');
    const send = root.querySelector('[data-send]');
    const stop = root.querySelector('[data-stop]');
    let controller;
    stop.addEventListener('click', () => controller?.abort());
    const sendLabel = root.querySelector('[data-send-label]');
    const stat = root.querySelector('[data-stat]');
    const chips = root.querySelector('[data-chips]');
    const clear = root.querySelector('[data-clear]');
    const workspaceIntro = root.querySelector('[data-intro]');
    const generalIntro = root.querySelector('[data-general-intro]');
    workspaceIntro.hidden = false;
    generalIntro.hidden = false;
    const generalChips = root.querySelector('[data-general-chips]');
    const modes = Array.from(root.querySelectorAll('[data-chat-mode]'));
    const modelLabel = root.querySelector('[data-model-label]');
    let mode;
    const intro = () => mode === 'general' ? generalIntro : workspaceIntro;

    const sessionKey = 'sl-ask-thread-v2:' + root.dataset.session;
    const storageKey = () => sessionKey + ':' + mode;
    const MAX_TURNS = 40;
    let busy = false;
    let history = [];

    const escape = value =>
        String(value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');

    /* Markdown-lite: escape first, then a fixed set of inline rules. */
    function render(text) {
        const blocks = /^(`{3,}|~{3,})[\w-]*[ \t]*\r?\n([\s\S]*?)(?:\r?\n\1[ \t]*(?=\r?\n|$)|(?![\s\S]))/gm;
        let html = '';
        let offset = 0;
        for (const match of text.matchAll(blocks)) {
            html += renderParagraphs(text.slice(offset, match.index));
            html += '<div class="ask-code"><button type="button" data-copy-code>Copy code</button><pre><code>'
                + escape(match[2]) + '</code></pre></div>';
            offset = match.index + match[0].length;
        }
        return html + renderParagraphs(text.slice(offset));
    }

    function renderParagraphs(text) {
        const blocks = escape(text).split(/\n{2,}/).filter(block => block.trim());
        const out = [];
        for (const block of blocks) {
            const lines = block.split('\n');
            const isList = lines.every(line => /^\s*([-•]|\d+\.)\s+/.test(line) || !line.trim());
            if (isList && lines.some(line => line.trim())) {
                const items = lines
                    .filter(line => line.trim())
                    .map(line => '<li>' + inline(line.replace(/^\s*([-•]|\d+\.)\s+/, '')) + '</li>')
                    .join('');
                out.push('<ul>' + items + '</ul>');
                continue;
            }
            const paragraphs = block
                .split('\n')
                .map(line => inline(line))
                .join('<br>');
            out.push('<p>' + paragraphs + '</p>');
        }
        return out.join('');
    }

    function inline(text) {
        return text
            .replace(/`([^`]+)`/g, '<code>$1</code>')
            .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
            .replace(/(^|[\s(])\*([^*\n]+)\*(?=[\s).,!?]|$)/g, '$1<em>$2</em>')
            .replace(/(^|[\s(])_([^_\n]+)_(?=[\s).,!?]|$)/g, '$1<em>$2</em>');
    }

    function scrollToEnd(force) {
        if (!thread) return;
        const nearBottom = thread.scrollHeight - thread.scrollTop - thread.clientHeight < 140;
        if (force || nearBottom) thread.scrollTop = thread.scrollHeight;
    }

    function setStat(text) {
        if (stat) stat.textContent = text;
    }

    function turn(role, text, opts = {}) {
        const article = document.createElement('article');
        article.className = 'ask-turn ask-turn-' + role + (opts.error ? ' ask-error' : '');
        if (role === 'bot') {
            const avatar = document.createElement('div');
            avatar.className = 'ask-avatar';
            avatar.setAttribute('aria-hidden', 'true');
            avatar.textContent = '⌁';
            article.append(avatar);
        }
        const bubble = document.createElement('div');
        bubble.className = 'ask-bubble';
        if (role === 'bot' && opts.name !== false) {
            const name = document.createElement('p');
            name.className = 'ask-name';
            name.innerHTML = mode === 'general' ? 'Session Enterprise <span>AI</span>' : 'Session Enterprise <span>analyst</span>';
            bubble.append(name);
        }
        const body = document.createElement('div');
        body.className = 'ask-body';
        if (role === 'user') body.textContent = text;
        else body.innerHTML = render(text);
        bubble.append(body);
        article.append(bubble);
        thread.append(article);
        scrollToEnd(true);
        return {article, body};
    }

    function typing() {
        const article = document.createElement('article');
        article.className = 'ask-turn ask-turn-bot ask-typing';
        article.innerHTML =
            '<div class="ask-avatar" aria-hidden="true">⌁</div>' +
            '<div class="ask-bubble"><i></i><i></i><i></i></div>';
        thread.append(article);
        scrollToEnd(true);
        return article;
    }

    function persist() {
        try {
            sessionStorage.setItem(storageKey(), JSON.stringify(history.slice(-MAX_TURNS)));
        } catch {
            /* Private mode or a full quota: the conversation still works. */
        }
    }

    function restore() {
        let saved = null;
        try {
            saved = JSON.parse(sessionStorage.getItem(storageKey()) || 'null');
        } catch {
            saved = null;
        }
        if (!Array.isArray(saved) || !saved.length) return;
        history = saved.filter(entry => entry && typeof entry.text === 'string').slice(-MAX_TURNS);
        intro().remove();
        for (const entry of history) turn(entry.role === 'user' ? 'user' : 'bot', entry.text);
        if (history.length) setStat(`${Math.ceil(history.length / 2)} exchange${history.length > 2 ? 's' : ''} this session`);
        scrollToEnd(true);
    }

    function resize() {
        if (!input) return;
        input.style.height = 'auto';
        input.style.height = Math.min(input.scrollHeight, 132) + 'px';
    }

    function setBusy(state) {
        busy = state;
        if (send) send.disabled = state;
        stop.hidden = !state;
        for (const button of modes) button.disabled = state;
        if (sendLabel) sendLabel.textContent = state ? 'Reading' : 'Ask';
        if (input) input.setAttribute('aria-busy', String(state));
    }

    async function ask(question) {
        const message = String(question || '').trim();
        if (!message || busy) return;

        intro().remove();
        turn('user', message);
        history.push({role: 'user', text: message});
        persist();
        if (input) {
            input.value = '';
            resize();
        }
        setBusy(true);
        setStat(mode === 'general' ? 'Preparing a response…' : 'Reading workspace records…');

        let pending = typing();
        let body = null;
        const ensureTurn = () => {
            if (body) return body;
            if (pending) {
                pending.remove();
                pending = null;
            }
            body = turn('bot', '').body;
            return body;
        };
        let answer = '';
        let failed = false;
        let stopped = false;
        let paintFrame;
        controller = new AbortController();
        const deadline = setTimeout(() => controller.abort(), 40000);

        try {
            const response = await fetch('/api/assistant/chat', {
                signal: controller.signal,
                method: 'POST',
                headers: {'Content-Type': 'application/json', Accept: 'text/event-stream'},
                body: JSON.stringify({
                    message,
                    mode,
                    history: history.slice(0, -1).slice(-6).map(entry => ({
                        role: entry.role === 'user' ? 'user' : 'assistant', content: entry.text.slice(0, 4000),
                    })),
                }),
            });
            if (!response.ok) {
                let detail = 'The analyst is unavailable right now.';
                try {
                    const data = await response.json();
                    detail = data.detail || detail;
                } catch {
                    /* keep the friendly default */
                }
                throw new Error(detail);
            }
            if (!response.body) throw new Error('Streaming is not supported by this browser.');

            const reader = response.body.getReader();
            const decoder = new TextDecoder();
            let buffer = '';

            let lastPaint = 0;
            function paint() {
                if (paintFrame !== undefined) return;
                paintFrame = setTimeout(() => {
                    paintFrame = undefined;
                    lastPaint = performance.now();
                    const follow = thread.scrollHeight - thread.scrollTop - thread.clientHeight < 140;
                    ensureTurn().innerHTML = render(answer);
                    if (follow) scrollToEnd(true);
                }, Math.max(0, 90 - (performance.now() - lastPaint)));
            }

            let finished = false;
            for (;;) {
                const {value, done} = await reader.read();
                if (done) break;
                buffer += decoder.decode(value, {stream: true});
                let split;
                while ((split = buffer.indexOf('\n\n')) !== -1) {
                    const frame = buffer.slice(0, split).trim();
                    buffer = buffer.slice(split + 2);
                    if (!frame.startsWith('data:')) continue;
                    const payload = frame.slice(5).trim();
                    if (payload === '[DONE]') {finished = true; break;}
                    if (!payload) continue;
                    try {
                        const parsed = JSON.parse(payload);
                        if (typeof parsed.delta === 'string') {
                            answer += parsed.delta;
                            paint();
                        }
                    } catch {
                        /* ignore keep-alive or malformed frames */
                    }
                }
                if (finished) {await reader.cancel(); break;}
            }
            if (!answer.trim()) answer = 'The records came back empty. That is either very good news or a very quiet bug.';
        } catch (error) {
            failed = true;
            stopped = error?.name === 'AbortError';
            const message = error?.name === 'AbortError' ? 'Response stopped. You can send another question.' : 'The connection ended. Try again.';
            answer = answer ? answer + '\n\n' + message : message;
        } finally {
            clearTimeout(deadline);
            clearTimeout(paintFrame);
            controller = undefined;
            const follow = thread.scrollHeight - thread.scrollTop - thread.clientHeight < 140;
            setBusy(false);
            setStat(stopped ? 'Stopped · ready for another question' : failed ? 'Connection dropped · try again' : mode === 'general' ? 'General chat · no workspace records attached' : 'Read-only · grounded in this workspace');
            const target = ensureTurn();
            if (failed) target.parentElement.parentElement.classList.add('ask-error');
            target.innerHTML = render(answer);
            if (pending) {
                pending.remove();
                pending = null;
            }
            if (!failed && answer.trim()) {
                history.push({role: 'bot', text: answer});
                persist();
            }
            if (follow) scrollToEnd(true);
            input?.focus({preventScroll: true});
        }
    }

    form?.addEventListener('submit', event => {
        event.preventDefault();
        ask(input ? input.value : '');
    });

    input?.addEventListener('keydown', event => {
        if (event.key === 'Enter' && !event.shiftKey) {
            event.preventDefault();
            form?.requestSubmit();
        }
    });
    input?.addEventListener('input', resize);

    root.addEventListener('click', async event => {
        const copy = event.target.closest('[data-copy-code]');
        if (copy) {
            try {
                await navigator.clipboard.writeText(copy.nextElementSibling.textContent);
                copy.textContent = 'Copied';
            } catch {
                copy.textContent = 'Select code to copy';
            }
            return;
        }
        const button = event.target.closest('[data-suggestion]');
        if (!button || busy) return;
        ask(button.dataset.suggestion || button.textContent);
    });

    clear?.addEventListener('click', () => {
        if (busy) return;
        history = [];
        persist();
        thread.replaceChildren();
        thread.append(intro());
        setStat(mode === 'general' ? 'New conversation' : 'New conversation · workspace analyst');
        input?.focus({preventScroll: true});
    });

    function switchMode(next) {
        if (busy || next === mode) return;
        mode = next;
        const general = mode === 'general';
        for (const option of modes) option.setAttribute('aria-pressed', String(option.dataset.chatMode === mode));
        chips.hidden = general;
        generalChips.hidden = !general;
        input.maxLength = general ? 12000 : 2000;
        input.value = '';
        inputLabel.textContent = general ? 'Ask general chat' : 'Ask the workspace analyst';
        input.placeholder = general ? 'Ask a question or paste code…' : 'Ask about sessions, incidents, or policy…';
        modelLabel.textContent = general ? (root.dataset.model || 'Model not configured') : root.dataset.provider;
        history = [];
        thread.replaceChildren(intro());
        setStat(general ? 'General chat · no workspace records attached' : 'Reading workspace records');
        resize();
        restore();
    }
    for (const button of modes) button.addEventListener('click', () => {
        switchMode(button.dataset.chatMode);
        input.focus({preventScroll: true});
    });
    switchMode(root.dataset.initialMode);
})();
