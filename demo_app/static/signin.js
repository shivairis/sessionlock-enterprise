const password = document.querySelector('[name=password]');
document.querySelector('#show-password').addEventListener('click', event => {
    const show = password.type === 'password';
    password.type = show ? 'text' : 'password';
    event.currentTarget.textContent = show ? 'Hide' : 'Show';
    event.currentTarget.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
});
const otp = document.querySelector('[name=totp_code]');
otp.addEventListener('input', () => {
    otp.value = otp.value.replace(/\D/g, '').slice(0, 6);
    document.querySelector('#code-progress').style.width = (otp.value.length / 6 * 100) + '%';
});
const signinForm = document.querySelector('#signin-form');
const submit = signinForm.querySelector('[type=submit]');
const idleLabel = submit.innerHTML;
signinForm.addEventListener('submit', () => {
    submit.textContent = 'Verifying your identity…';
    submit.disabled = true;
});
window.addEventListener('pageshow', () => {
    if (submit.disabled && !submit.closest('[data-password-fields]').hidden) {
        submit.disabled = false;
        submit.innerHTML = idleLabel;
    }
});


const methods = document.querySelector('.signin-method');
const passwordFields = document.querySelector('[data-password-fields]');
const passkey = document.querySelector('.signin-passkey');
const methodButtons = methods.querySelectorAll('[data-signin-mode]');
function selectMethod(mode) {
    const wantsPasskey = mode === 'passkey';
    passwordFields.hidden = wantsPasskey;
    passkey.hidden = !wantsPasskey;
    for (const field of passwordFields.querySelectorAll('input, button')) field.disabled = wantsPasskey;
    for (const button of methodButtons) button.setAttribute('aria-pressed', String(button.dataset.signinMode === mode));
}
methods.hidden = false;
selectMethod('password');
for (const button of methodButtons) button.addEventListener('click', () => selectMethod(button.dataset.signinMode));
document.querySelector('[data-passkey-setup]').addEventListener('click', () => selectMethod('password'));
signinForm.addEventListener('keydown', event => {
    if (event.key !== 'Enter' || !passwordFields.hidden) return;
    event.preventDefault();
    passkey.querySelector('[data-passkey-signin]').click();
});
