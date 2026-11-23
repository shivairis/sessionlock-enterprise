(()=>{'use strict';
const root=document.querySelector('[data-passkey-ui]');if(!root)return;
const expectedOrigin=root.dataset.passkeyOrigin,status=document.querySelector('[data-passkey-status]');
function message(text,error=false){if(status){status.textContent=text;status.setAttribute('role',error?'alert':'status');}}
const supported=window.isSecureContext&&'PublicKeyCredential' in window&&navigator.credentials;
function decode(value){const normalized=value.replace(/-/g,'+').replace(/_/g,'/');return Uint8Array.from(atob(normalized.padEnd(Math.ceil(normalized.length/4)*4,'=')),char=>char.charCodeAt(0));}
function encode(value){return btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
async function post(path,body={}){const response=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});const data=await response.json();if(!response.ok){const error=new Error(data.detail||'Passkey request failed');error.code=data.code;throw error;}return data;}
function serialize(credential){const response=credential.response;const payload={id:credential.id,rawId:encode(credential.rawId),type:credential.type,clientExtensionResults:credential.getClientExtensionResults(),response:{clientDataJSON:encode(response.clientDataJSON)}};if(response.attestationObject){payload.response.attestationObject=encode(response.attestationObject);payload.response.transports=response.getTransports?response.getTransports():[];}else{payload.response.authenticatorData=encode(response.authenticatorData);payload.response.signature=encode(response.signature);payload.response.userHandle=response.userHandle?encode(response.userHandle):null;}return payload;}
function failure(error){if(error.name==='NotAllowedError')return 'The request was cancelled, timed out, or no matching passkey was available. You can still sign in with password and authenticator.';if(error.name==='InvalidStateError')return 'This authenticator already has a passkey for this account. Try another authenticator.';if(error.name==='SecurityError')return 'Use the configured passkey domain with HTTPS, or localhost for local development.';return error.message||'Unable to complete the passkey request.';}
const recover = root.querySelector('[data-passkey-recover]');
if (recover) recover.addEventListener('click', async () => {
    if (location.origin !== expectedOrigin) {
        message('Your passkey is bound to ' + expectedOrigin + '. Sign in at that address to use it, or enter your authenticator code here.', true);
        return;
    }
    if (!supported) {
        message('Passkeys are unavailable in this browser. Verify with your authenticator code.', true);
        return;
    }
    recover.disabled = true;
    try {
        const options = await post('/api/passkeys/recovery/options');
        options.challenge = decode(options.challenge);
        options.allowCredentials = options.allowCredentials.map(key => ({...key, id: decode(key.id)}));
        const credential = await navigator.credentials.get({publicKey: options});
        if (!credential) throw new Error('No passkey selected');
        const result = await post('/api/passkeys/recovery/verify', serialize(credential));
        location.assign(result.redirect);
    } catch (error) {
        message(error.name === 'NotAllowedError'
            ? 'Passkey verification did not finish. Retry or choose Cancel verification below.'
            : failure(error), true);
    } finally {
        recover.disabled = false;
    }
});

const signIn=document.querySelector('[data-passkey-signin]');if(signIn){signIn.onclick=async()=>{if(location.origin!==expectedOrigin){const email=document.querySelector('input[name=email]')?.value.trim()||'';location.assign(expectedOrigin+'/login?email='+encodeURIComponent(email));return;}if(!supported){message('Passkeys are unavailable in this browser. Use password and authenticator instead.',true);return;}const email=document.querySelector('input[name=email]').value.trim();if(!email){message('Enter your work email first, then choose passkey sign-in.',true);document.querySelector('input[name=email]').focus();return;}signIn.disabled=true;message('Looking up registered SessionLock passkeys…');try{const options=await post('/api/passkeys/authenticate/options',{email});options.challenge=decode(options.challenge);if(options.allowCredentials)options.allowCredentials=options.allowCredentials.map(item=>({...item,id:decode(item.id)}));const credential=await navigator.credentials.get({publicKey:options});if(!credential)throw new Error('No passkey selected');const result=await post('/api/passkeys/authenticate/verify',serialize(credential));location.assign(result.redirect);}catch(error){message(failure(error),true);if(error.code==='passkey_setup_required'){const setup=document.querySelector('[data-passkey-setup]');if(setup)setup.hidden=false;}}finally{signIn.disabled=false;}};}
const setup=document.querySelector('[data-passkey-setup]');if(setup)setup.onclick=()=>{document.querySelector('input[name=next_path]').value='/passkeys';document.querySelector('input[name=password]').focus();message('Sign in with your password and current authenticator code. We will take you directly to passkey enrollment.');const submit=document.querySelector('form [type=submit]');submit.textContent='Sign in & set up passkey →';};const register=document.querySelector('[data-passkey-register]');if(register){if(!supported||location.origin!==expectedOrigin){register.disabled=true;message(location.origin!==expectedOrigin?'Open '+expectedOrigin+' and sign in there to manage passkeys.':'This browser does not support passkeys.',true);}register.onclick=async()=>{const code=document.querySelector('[name=passkey_code]').value.trim(),name=document.querySelector('[name=passkey_name]').value.trim();if(!/^\d{6}$/.test(code)||!name){message('Enter a passkey name and a current six-digit authenticator code.',true);return;}register.disabled=true;message('Preparing registration…');try{const options=await post('/api/passkeys/register/options',{code,name});options.challenge=decode(options.challenge);options.user.id=decode(options.user.id);options.excludeCredentials=(options.excludeCredentials||[]).map(item=>({...item,id:decode(item.id)}));message('Approve passkey creation in your device or security-key prompt.');const credential=await navigator.credentials.create({publicKey:options});if(!credential)throw new Error('No passkey created');await post('/api/passkeys/register/verify',serialize(credential));message('Passkey registered. Opening your dashboard…');location.assign('/dashboard');}catch(error){message(failure(error),true);}finally{register.disabled=false;}};}
document.querySelectorAll('[data-passkey-remove]').forEach(button=>button.onclick=async()=>{const code=document.querySelector('[name=passkey_code]').value.trim();if(!/^\d{6}$/.test(code)){message('Enter your current authenticator code before removing a passkey.',true);return;}button.disabled=true;try{await post('/api/passkeys/'+encodeURIComponent(button.dataset.passkeyRemove)+'/remove',{code});location.reload();}catch(error){message(failure(error),true);button.disabled=false;}});
})();
