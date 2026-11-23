const approval = document.querySelector('[data-transfer-passkey]');
approval.addEventListener('click', async () => {
    const output = document.querySelector('#transfer-passkey-result');
    approval.disabled = true;
    try {
        if (location.origin !== approval.dataset.origin) {
            throw new Error('Start a new transfer on ' + approval.dataset.origin + ' to approve by passkey, or enter your authenticator code here.');
        }
        if (!window.PublicKeyCredential || !navigator.credentials) throw new Error('Passkeys are unavailable in this browser.');
        const path = '/api/passkeys/transfer/' + encodeURIComponent(approval.dataset.transferPasskey);
        async function post(operation, payload) {
            const response = await fetch(path + '/' + operation, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
            const data = await response.json();
            if (!response.ok) throw new Error(data.detail || 'Passkey approval failed');
            return data;
        }
        function decode(value) {
            const base = value.replace(/-/g, '+').replace(/_/g, '/');
            return Uint8Array.from(atob(base.padEnd(Math.ceil(base.length / 4) * 4, '=')), char => char.charCodeAt(0));
        }
        function encode(value) {
            return btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
        }
        const options = await post('options', {});
        options.challenge = decode(options.challenge);
        options.allowCredentials = options.allowCredentials.map(key => ({...key, id:decode(key.id)}));
        const key = await navigator.credentials.get({publicKey:options});
        if (!key) throw new Error('Passkey prompt cancelled.');
        const result = await post('verify', {id:key.id, rawId:encode(key.rawId), type:key.type, response:{
            clientDataJSON:encode(key.response.clientDataJSON), authenticatorData:encode(key.response.authenticatorData),
            signature:encode(key.response.signature), userHandle:key.response.userHandle ? encode(key.response.userHandle) : null
        }});
        output.textContent = result.message;
        document.querySelectorAll('form[action="/step-up"], form[action$="/cancel"]').forEach(form => {form.hidden = true;});
        approval.hidden = true;
    } catch (error) {
        output.textContent = error.name === 'NotAllowedError' ? 'Passkey prompt cancelled or timed out. Try again or use your authenticator code.' : error.message;
    } finally {
        approval.disabled = false;
    }
});
