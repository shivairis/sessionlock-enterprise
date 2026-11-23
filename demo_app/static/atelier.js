/* Console polish: mark the current page for assistive technology.
   No injected bars, notes or pointer effects — the templates already
   carry the content. */
(() => {
    const selected = document.querySelector('.console-link.selected');
    if (selected && !selected.hasAttribute('aria-current')) {
        selected.setAttribute('aria-current', 'page');
    }
    const toggle = document.querySelector('.mobile-nav-toggle');
    const navigation = document.querySelector('.console-nav');
    function close() {
        document.body.classList.remove('navigation-open');
        toggle?.setAttribute('aria-expanded', 'false');
    }
    toggle?.addEventListener('click', () => {
        const opened = document.body.classList.toggle('navigation-open');
        toggle.setAttribute('aria-expanded', String(opened));
    });
    document.addEventListener('click', event => {
        if (toggle && !toggle.contains(event.target) && !navigation?.contains(event.target)) close();
    });
    document.addEventListener('keydown', event => {if (event.key === 'Escape' && document.body.classList.contains('navigation-open')) {close(); toggle?.focus();}});
    matchMedia('(max-width: 760px)').addEventListener('change', close);
})();
