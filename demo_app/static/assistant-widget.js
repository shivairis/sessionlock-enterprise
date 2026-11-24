/* ── Ask SessionLock: floating analyst ────────────────────────────────
   A read-only chat launcher present on every console page. It streams
   from POST /api/assistant/chat, renders a deliberately small markdown
   subset (escaped first), and keeps the thread for the tab session.
   No external libraries, no eval, no raw model output in innerHTML. */

(() => {
    const root = document.querySelector('[data-ask-bot]');
    if (!root) return;

    const launcher = root.querySelector('[data-ask-bot-open]');
    const panel = root.querySelector('[data-ask-bot-panel]');
    const close = root.querySelector('[data-ask-bot-close]');
    const clear = root.querySelector('[data-ask-bot-clear]');
    const thread = root.querySelector('[data-ask-bot-thread]');
    const chips = root.querySelector('[data-ask-bot-chips]');
    const form = root.querySelector('[data-ask-bot-form]');
    const input = root.querySelector('[data-ask-bot-input]');
    const send = root.querySelector('[data-ask-bot-send]');
    const provider = root.querySelector('[data-ask-bot-provider]');
    const stat = root.querySelector('[data-ask-bot-stat]');

    const STORE = 'sl-ask-bot-v2:' + root.dataset.session;
    const MAX_TURNS = 12;
    let history = [];
    let meta = null;
    let busy = false;
    let introAdded = false;
    let restored = false;
    let controller = null;

    const escape = value =>
        String(value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');

    function inline(text) {
        return text
            .replace(/`([^`]+)`/g, '<code>$1</code>')
            .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
            .replace(/(^|[\s(])\*([^*\n]+)\*(?=[\s).,!?]|$)/g, '$1<em>$2</em>')
            .replace(/(^|[\s(])_([^_\n]+)_(?=[\s).,!?]|$)/g, '$1<em>$2</em>');
    }

    function render(text) {
        const blocks = escape(text).split(/\n{2,}/);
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
            out.push('<p>' + block.split('\n').map(inline).join('<br>') + '</p>');
        }
        return out.join('');
    }

    function scrollEnd(force = false) {
        if (!thread) return;
        const nearBottom = thread.scrollHeight - thread.scrollTop - thread.clientHeight < 120;
        if (force || nearBottom) thread.scrollTop = thread.scrollHeight;
    }

    function turn(role, text, opts = {}) {
        const article = document.createElement('article');
        article.className = 'ask-bot-turn ask-bot-turn-' + role + (opts.error ? ' ask-bot-turn-error' : '');
        const bubble = document.createElement('div');
        bubble.className = 'ask-bot-bubble';
        const body = document.createElement('div');
        body.className = 'ask-bot-body';
        if (role === 'user') body.textContent = text;
        else body.innerHTML = render(text);
        bubble.append(body);
        article.append(bubble);
        thread.append(article);
        scrollEnd(true);
        return {article, body};
    }

    function typing() {
        const article = document.createElement('article');
        article.className = 'ask-bot-turn ask-bot-turn-bot';
        article.innerHTML = '<div class="ask-bot-typing"><i></i><i></i><i></i></div>';
        thread.append(article);
        scrollEnd(true);
        return article;
    }

    function persist() {
        try {
            sessionStorage.setItem(STORE, JSON.stringify(history.slice(-MAX_TURNS)));
        } catch {
            /* Storage can be unavailable in private mode; chat still works. */
        }
    }

    function restore() {
        try {
            const saved = JSON.parse(sessionStorage.getItem(STORE) || '[]');
            if (!Array.isArray(saved)) return;
            history = saved
                .filter(turn => turn && (turn.role === 'user' || turn.role === 'assistant') && typeof turn.content === 'string')
                .slice(-MAX_TURNS);
            for (const item of history) turn(item.role === 'assistant' ? 'bot' : 'user', item.content);
            introAdded = history.length > 0;
        } catch {
            history = [];
        }
    }

    function setBusy(value) {
        busy = value;
        if (send) send.disabled = value;
        if (stat) stat.textContent = value ? 'Reading the workspace…' : 'Read-only · grounded here';
    }

    function addIntro() {
        if (introAdded) return;
        introAdded = true;
        const greeting = meta?.greeting
            ? `${meta.greeting}\n\nI can answer general security questions too — passkeys, zero trust, phishing, incident response. I’m read-only: I advise, I don’t act.`
            : 'I read this workspace’s sessions, incidents, websites, policy and audit trail. I also answer general security questions. Ask plainly; I’ll say what is observed here and what is established practice.';
        turn('bot', greeting);
    }

    function setChips(suggestions) {
        if (!chips) return;
        chips.replaceChildren();
        for (const suggestion of suggestions || []) {
            const button = document.createElement('button');
            button.type = 'button';
            button.className = 'ask-bot-chip';
            button.textContent = suggestion;
            button.addEventListener('click', () => {
                if (input) input.value = suggestion;
                form?.requestSubmit();
            });
            chips.append(button);
        }
    }

    async function loadMeta() {
        try {
            const response = await fetch('/api/assistant/meta', {headers: {Accept: 'application/json'}});
            if (!response.ok) {
                const detail = await response.json().catch(() => ({}));
                throw new Error(detail.detail || (response.status === 401 ? 'Sign in again to chat.' : 'The analyst is unavailable for this role.'));
            }
            meta = await response.json();
            if (provider) provider.textContent = meta.provider || 'workspace analyst';
            setChips(meta.suggestions);
            addIntro();
        } catch (error) {
            if (provider) provider.textContent = 'workspace analyst · offline';
            if (!introAdded) {
                introAdded = true;
                turn('bot', `I can’t reach the workspace analyst right now. ${error.message} The console may still be starting; try again in a moment.`, {error: true});
            }
        }
    }

    function openPanel() {
        panel.hidden = false;
        root.classList.add('is-open');
        launcher.setAttribute('aria-expanded', 'true');
        if (!restored) {
            restored = true;
            restore();
        }
        if (!meta) loadMeta();
        else addIntro();
        setTimeout(() => input?.focus(), 30);
    }

    function closePanel() {
        panel.hidden = true;
        root.classList.remove('is-open');
        launcher.setAttribute('aria-expanded', 'false');
        launcher.focus();
    }

    launcher?.addEventListener('click', () => {
        if (panel.hidden) openPanel();
        else closePanel();
    });
    close?.addEventListener('click', closePanel);
    document.addEventListener('keydown', event => {
        if (event.key === 'Escape' && !panel.hidden) {
            event.preventDefault();
            closePanel();
        }
    });

    clear?.addEventListener('click', () => {
        controller?.abort();
        controller = null;
        history = [];
        introAdded = false;
        thread.replaceChildren();
        setBusy(false);
        try {
            sessionStorage.removeItem(STORE);
        } catch {
            /* ignore */
        }
        if (meta) addIntro();
        else loadMeta();
        input?.focus();
    });

    async function sendMessage(text) {
        if (busy) return;
        const question = text.trim();
        if (!question) return;
        const prior = history.slice(-MAX_TURNS);
        history.push({role: 'user', content: question});
        turn('user', question);
        if (input) {
            input.value = '';
            input.style.height = 'auto';
        }
        const dots = typing();
        setBusy(true);
        let answer = '';
        let botBody = null;
        controller = new AbortController();

        const ensureBubble = () => {
            if (botBody) return;
            dots.remove();
            botBody = turn('bot', '').body;
        };

        try {
            const response = await fetch('/api/assistant/chat', {
                method: 'POST',
                headers: {'Content-Type': 'application/json', Accept: 'text/event-stream'},
                body: JSON.stringify({message: question, history: prior}),
                signal: controller.signal,
            });
            if (!response.ok) {
                const detail = await response.json().catch(() => ({}));
                throw new Error(detail.detail || (response.status === 429 ? 'Slow down. Even the logs need a breather.' : 'The analyst could not answer that request.'));
            }
            if (!response.body) throw new Error('Streaming is unavailable in this browser.');

            const reader = response.body.getReader();
            const decoder = new TextDecoder();
            let buffer = '';
            while (true) {
                const {value, done} = await reader.read();
                if (done) break;
                buffer += decoder.decode(value, {stream: true});
                const parts = buffer.split('\n\n');
                buffer = parts.pop() || '';
                for (const part of parts) {
                    for (const line of part.split('\n')) {
                        if (!line.startsWith('data:')) continue;
                        const raw = line.slice(5).trim();
                        if (!raw || raw === '[DONE]') continue;
                        try {
                            const payload = JSON.parse(raw);
                            if (payload.delta) {
                                answer += payload.delta;
                                ensureBubble();
                                botBody.innerHTML = render(answer);
                                scrollEnd();
                            }
                        } catch {
                            /* Ignore a malformed frame rather than breaking the chat. */
                        }
                    }
                }
            }
            if (!answer) {
                ensureBubble();
                botBody.textContent = 'The analyst returned an empty answer. Ask again, or open the full Ask Session Enterprise page.';
            }
            history.push({role: 'assistant', content: answer});
            history = history.slice(-MAX_TURNS);
            persist();
        } catch (error) {
            if (error.name === 'AbortError') return;
            dots.remove();
            turn('bot', error.message || 'The analyst is unreachable. Try again.', {error: true});
        } finally {
            controller = null;
            setBusy(false);
            scrollEnd(true);
            input?.focus();
        }
    }

    form?.addEventListener('submit', event => {
        event.preventDefault();
        sendMessage(input?.value || '');
    });

    input?.addEventListener('keydown', event => {
        if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
            event.preventDefault();
            form?.requestSubmit();
        }
    });

    input?.addEventListener('input', () => {
        input.style.height = 'auto';
        input.style.height = Math.min(input.scrollHeight, 96) + 'px';
    });
})();
