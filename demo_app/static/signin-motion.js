/* ── Sign-in ambient layer ────────────────────────────────────────────
   A drifting field of quiet security glyphs, a rotating posture note, a
   password hint and caps-lock feedback. Decorative only: it never reads
   or stores credential values and never hides the native cursor. */
(() => {
    const page = document.querySelector('.signin-page');
    if (!page) return;
    const motion = matchMedia('(prefers-reduced-motion: reduce)');

    /* Glyph field */
    const field = page.querySelector('[data-glyphs]');
    if (field && !motion.matches) {
        const GLYPHS = ['⚿', '◇', '⌁', '✧', '⌖', '⌘', '⟡', '⟁', '⌬', '⚙', '⌑', '⍟', '⌗', '⎔'];
        for (let i = 0; i < 22; i += 1) {
            const glyph = document.createElement('span');
            glyph.textContent = GLYPHS[i % GLYPHS.length];
            glyph.style.left = `${(i * 41 + 9) % 100}%`;
            glyph.style.top = `${(i * 57 + 5) % 100}%`;
            glyph.style.fontSize = `${9 + (i % 5) * 3}px`;
            glyph.style.setProperty('--depth', (0.18 + (i % 4) * 0.22).toFixed(2));
            glyph.style.setProperty('--delay', `${-(i % 9)}s`);
            glyph.style.setProperty('--glow', (0.10 + (i % 3) * 0.05).toFixed(2));
            field.append(glyph);
        }
    }

    /* Rotating posture note under the form. */
    const note = page.querySelector('[data-signin-fortune]');
    const NOTES = [
        'Ambient signals stay on this device until sign-in completes.',
        'Your session is scored on device, network and cadence — never on content.',
        'Every decision is written to the audit trail with its evidence.',
        'A passkey keeps the private key on your device.',
        'Verification continues after sign-in, without interrupting work.',
    ];
    let noteIndex = 0;
    if (note) {
        note.textContent = NOTES[noteIndex];
        if (!motion.matches) {
            setInterval(() => {
                noteIndex = (noteIndex + 1) % NOTES.length;
                note.classList.add('is-swapping');
                setTimeout(() => {
                    note.textContent = NOTES[noteIndex];
                    note.classList.remove('is-swapping');
                }, 220);
            }, 9000);
        }
    }

    /* Password hint: useful, not a joke. */
    const hintButton = page.querySelector('[data-signin-hint]');
    const hintLine = page.querySelector('[data-hint-line]');
    const HINTS = [
        'Use the password saved in your password manager. If you have not enrolled one, ask your workspace administrator to reset it.',
        'Passwords are never shown in logs. Ask your administrator for a reset link if the stored credential is unavailable.',
        'This demo workspace uses a local account. Contact the workspace owner if you need the credential rotated.',
    ];
    let hintIndex = -1;
    hintButton?.addEventListener('click', () => {
        hintIndex = (hintIndex + 1) % HINTS.length;
        if (hintLine) {
            hintLine.textContent = HINTS[hintIndex];
            hintLine.hidden = false;
        }
        hintButton.textContent = 'more';
        hintButton.setAttribute('aria-expanded', 'true');
    });

    /* Caps Lock */
    const password = page.querySelector('#signin-password');
    const caps = page.querySelector('[data-caps]');
    const reflectCaps = event => {
        if (!caps || typeof event.getModifierState !== 'function') return;
        caps.hidden = !event.getModifierState('CapsLock');
    };
    password?.addEventListener('keydown', reflectCaps);
    password?.addEventListener('keyup', reflectCaps);
    password?.addEventListener('blur', () => {
        if (caps) caps.hidden = true;
    });

    /* Reassure while the field is focused, without interrupting. */
    const live = page.querySelector('[data-signin-live]');
    const liveLabel = page.querySelector('[data-live-label]');
    let patience;
    password?.addEventListener('focus', () => {
        clearTimeout(patience);
        patience = setTimeout(() => {
            if (!password.value && live && liveLabel) {
                live.dataset.state = 'listening';
                liveLabel.textContent = 'Ambient check running';
            }
        }, 6000);
    });
    password?.addEventListener('blur', () => clearTimeout(patience));
})();
