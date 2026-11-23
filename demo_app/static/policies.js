const editor = document.getElementById('policy-editor');
const bandNames = ['Allow', 'Step-up', 'Restrict', 'Pause', 'Revoke'];
const scores = ['challenge', 'restrict', 'pause', 'revoke'].map(name => editor.elements[name]);
const sliders = Array.from(editor.querySelectorAll('[data-score-for]'));
const bands = editor.querySelectorAll('[data-band]');
const output = document.querySelector('#policy-order');

function renderScores() {
    const values = scores.map(input => input.valueAsNumber);
    sliders.forEach((slider, index) => {slider.value = scores[index].value;});
    const valid = values.every((value, index) => Number.isInteger(value) && value >= 5
        && value <= 100 && (index === 0 || value > values[index - 1]));
    editor.classList.toggle('policy-invalid', !valid);
    const message = valid ? '' : 'Use separate scores in this order: Step-up, Restrict, Pause, Revoke.';
    if (output.textContent !== message) output.textContent = message;
    if (!valid) return;
    const limits = [0, ...values, 101];
    for (const [index, band] of Array.from(bands).entries()) {
        band.textContent = bandNames[index] + ' · ' + limits[index] + '–' + (limits[index + 1] - 1);
    }
}
for (const slider of sliders) {
    slider.addEventListener('input', () => {
        editor.elements[slider.dataset.scoreFor].value = slider.value;
        renderScores();
    });
}
for (const score of scores) score.addEventListener('input', renderScores);
document.getElementById('policy-preset').addEventListener('click', () => {
    for (const field of editor.querySelectorAll('[data-preset]')) field.value = field.dataset.preset;
    editor.elements.scoring_mode.value = 'classic';
    editor.elements.ml_mode.value = 'observe';
    renderScores();
});
document.getElementById('research-preset')?.addEventListener('click', event => {
    editor.elements.scoring_mode.value = 'research';
    editor.elements.ml_mode.value = 'observe';
    editor.elements.challenge.value = event.currentTarget.dataset.threshold;
    editor.elements.restrict.value = 90;
    editor.elements.pause.value = 95;
    editor.elements.revoke.value = 99;
    for (const name of ['relocation', 'multi_signal', 'ip_change', 'device_change', 'user_agent_change']) {
        editor.elements[name].value = 'score';
    }
    renderScores();
});
renderScores();
