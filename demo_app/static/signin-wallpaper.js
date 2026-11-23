(() => {
    const page = document.querySelector('.signin-page');
    const motion = matchMedia('(prefers-reduced-motion: reduce)');
    let frame;
    let horizontal = 0;
    let vertical = 0;

    function moveSymbols() {
        page.style.setProperty('--cursor-x', horizontal + 'px');
        page.style.setProperty('--cursor-y', vertical + 'px');
        frame = undefined;
    }

    function reset() {
        cancelAnimationFrame(frame);
        horizontal = vertical = 0;
        moveSymbols();
    }

    page.addEventListener('pointermove', event => {
        if (motion.matches || event.pointerType !== 'mouse') return;
        horizontal = (event.clientX / window.innerWidth - .5) * 48;
        vertical = (event.clientY / window.innerHeight - .5) * 40;
        if (frame === undefined) frame = requestAnimationFrame(moveSymbols);
    }, {passive: true});
    page.addEventListener('pointerleave', reset);
    window.addEventListener('blur', reset);
    motion.addEventListener('change', reset);
})();
