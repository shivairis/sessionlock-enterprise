(() => {
    const form = document.querySelector('#protected-transfer-form');
    const output = document.querySelector('[data-transfer-example-result]');
    if (!form || !output) return;
    document.querySelectorAll('[data-transfer-example]').forEach(button => {
        button.addEventListener('click', () => {
            for (const name of ['recipient', 'amount', 'description']) form.elements[name].value = button.dataset[name];
            output.textContent = button.dataset.explanation;
            form.elements.recipient.focus({preventScroll: true});
            form.scrollIntoView({behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'instant' : 'smooth', block: 'center'});
        });
    });
})();
