from uuid import uuid4

import pytest
from tests.test_connected_websites import API, BASELINE, headers, register
from tests.test_demo import demo_client, login
from tests.test_passkeys import Authenticator, setup
from tests.test_policy_studio import draft
from app.secret_storage import session_digest
from app.models import AuditLog, Session, Tenant


@pytest.mark.asyncio
async def test_live_review_cancels_three_times_and_ends_session(demo_client):
    client, factory = demo_client
    await login(client, factory)
    original = client.cookies["session_token"]
    assert "VPN exit relocation" in (await client.get("/inspection")).text
    result = await client.post("/inspection/demo", data={"scenario": "user_agent"})
    assert result.headers["location"] == "/session/verify"
    html = await client.get("/session/verify")
    assert "User agent" in html.text and "0 of 3 cancellations" in html.text
    for count in range(3):
        result = await client.post("/session/verify/cancel", data={"expected_count": count})
        assert result.status_code == 303
        if count < 2:
            assert result.headers["location"] == "/session/verify"
            assert f"{count + 1} of 3 cancellations" in (await client.get("/session/verify")).text
            duplicate = await client.post("/session/verify/cancel", data={"expected_count": count})
            assert duplicate.status_code == 303
    assert result.headers["location"] == "/login?notice=verification-ended"
    assert "Session revoked after three cancellations" in (await client.get(result.headers["location"])).text
    assert "session_token" not in client.cookies
    assert (await client.get("/api/security/live", headers={"Authorization": "Bearer " + original})).status_code == 401
    with factory() as db:
        session = db.query(Session).filter_by(session_token=session_digest(original)).one()
        assert session.status == "revoked"
        assert session.revoked_reason == "verification_cancelled_3_times"
        events = db.query(AuditLog).filter_by(action="session_verification_cancelled", session_id=session.id).all()
        assert [event.details["cancellations"] for event in events] == [1, 2, 3]
        assert events[-1].decision == "revoke"


@pytest.mark.asyncio
async def test_configurable_user_agent_restriction_and_authenticator_recovery(demo_client):
    client, factory = demo_client
    code = await login(client, factory)
    config = await draft(client, "workspace", restrict=55, user_agent_change="restrict")
    rejected = await client.post("/policies", data={**config, "restrict": 75, "operation": "publish"})
    assert rejected.status_code == 422 and 'value="75"' in rejected.text
    result = await client.post("/policies", data={**config, "operation": "publish"})
    assert result.status_code == 303
    token = client.cookies["session_token"]

    client.headers["User-Agent"] = "SessionLock live browser review"
    response = await client.get("/dashboard")
    assert response.status_code == 200 and "Protected actions are restricted" in response.text
    assert (await client.get("/api/security/live?overview=true")).json()["session_state"] == "restricted"
    blocked = await client.post("/transfer", data={"recipient": "a@demo.com", "amount": "10"})
    assert blocked.headers["location"] == "/session/verify"
    recovered = await client.post("/session/verify", data={"code": code})
    assert recovered.status_code == 303, recovered.text
    assert client.cookies["session_token"] != token
    assert (await client.get("/dashboard")).status_code == 200
    with factory() as db:
        event = db.query(AuditLog).filter_by(action="session_risk_decision", decision="restrict").one()
        assert event.details["changes"] == ["User agent"]
        assert event.details["rule"] == "USER_AGENT_CHANGE"


@pytest.mark.asyncio
async def test_vpn_review_recovers_only_with_verified_passkey(demo_client):
    client, factory = demo_client
    _, user_id, registration = await setup(client, factory)
    authenticator = Authenticator()
    assert (await client.post("/api/passkeys/register/verify", json=authenticator.register(registration))).status_code == 200
    original = client.cookies["session_token"]
    result = await client.post("/inspection/demo", data={"scenario": "relocation"})
    assert result.headers["location"] == "/session/verify"
    assert (await client.get("/api/security/live")).status_code == 423
    assert "Verify with a passkey" in (await client.get("/session/verify")).text
    inline = await client.get("/api/security/recovery")
    assert inline.status_code == 200 and inline.json()["has_passkey"] is True
    assert inline.json()["state"] == "paused"
    options = await client.post("/api/passkeys/recovery/options")
    assert options.status_code == 200
    wrong = authenticator.authenticate(options.json(), user_id, uv=False)
    assert (await client.post("/api/passkeys/recovery/verify", json=wrong)).status_code == 401
    options = await client.post("/api/passkeys/recovery/options")
    signed = authenticator.authenticate(options.json(), user_id)
    verified = await client.post("/api/passkeys/recovery/verify", json=signed)
    assert verified.status_code == 200, verified.text
    assert verified.json()["redirect"] == "/dashboard"
    assert client.cookies["session_token"] != original
    assert (await client.post("/api/passkeys/recovery/verify", json=signed)).status_code == 409
    with factory() as db:
        assert db.query(AuditLog).filter_by(action="session_recovered").one().details["method"] == "passkey"


@pytest.mark.asyncio
async def test_inline_authenticator_recovery_keeps_json_contract_and_rotates_token(demo_client):
    client, factory = demo_client
    code = await login(client, factory)
    old = client.cookies["session_token"]
    assert (await client.get("/api/security/recovery")).status_code == 401
    await client.post("/inspection/demo", data={"scenario": "user_agent"})
    metadata = (await client.get("/api/security/recovery")).json()
    assert metadata["state"] == "challenged" and metadata["has_passkey"] is False
    assert metadata["cancellations"] == 0
    headers = {"Accept": "application/json"}
    invalid = await client.post("/session/verify", headers=headers, data={"code": "wrong"})
    assert invalid.status_code == 403 and invalid.json()["detail"] == "Verification failed."
    valid = await client.post("/session/verify", headers=headers, data={"code": code})
    assert valid.status_code == 200 and valid.json()["status"] == "recovered"
    assert client.cookies["session_token"] != old
    assert (await client.get("/api/security/status")).json()["state"] == "active"
    assert (await client.get("/api/security/status", headers={"Authorization": "Bearer " + old})).status_code == 401


@pytest.mark.asyncio
async def test_inline_cancellations_preserve_three_attempt_revocation(demo_client):
    client, factory = demo_client
    await login(client, factory)
    await client.post("/inspection/demo", data={"scenario": "user_agent"})
    for count in range(3):
        response = await client.post("/session/verify/cancel", headers={"Accept": "application/json"},
                                     data={"expected_count": count})
        assert response.status_code == 200
        assert response.json()["cancellations"] == count + 1
        assert response.json()["ended"] is (count == 2)
    assert "session_token" not in client.cookies
    assert (await client.get("/api/security/recovery")).status_code == 401


@pytest.mark.asyncio
async def test_status_poll_detects_drift_without_counting_its_own_requests(demo_client):
    from app.models import RequestObservation

    client, factory = demo_client
    await login(client, factory)
    with factory() as db:
        initial = db.query(RequestObservation).count()
    for _ in range(5):
        assert (await client.get("/api/security/status")).json() == {"state": "active"}
    with factory() as db:
        assert db.query(RequestObservation).count() == initial
    client.headers["User-Agent"] = "A changed review browser"
    assert (await client.get("/api/security/status")).status_code == 403
    page = await client.get("/session/verify")
    assert page.status_code == 200 and "enrollment required" in page.text
    assert (await client.get("/api/security/live")).status_code == 403


def test_recovery_passkey_handler_attaches_without_signin_form():
    import shutil
    import subprocess
    from pathlib import Path

    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required for the recovery client regression")
    script = Path(__file__).resolve().parents[1] / "demo_app/static/passkeys.js"
    source = r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
let clicked;
const status = {textContent: '', setAttribute() {}};
const recover = {addEventListener(name, callback) {if (name === 'click') clicked = callback;}};
const root = {dataset: {passkeyOrigin: 'http://localhost:8001'},
              querySelector(selector) {return selector === '[data-passkey-recover]' ? recover : null;}};
const document = {querySelector(selector) {
    if (selector === '[data-passkey-ui]') return root;
    if (selector === '[data-passkey-status]') return status;
    return null;
}, querySelectorAll() {return [];}};
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), {
    document, window: {isSecureContext: false}, navigator: {}, location: {origin: 'http://localhost:8001'}
});
assert.equal(typeof clicked, 'function');
clicked().then(() => assert(status.textContent.includes('authenticator code')));
"""
    subprocess.run([node, "-e", source, str(script)], check=True, capture_output=True, text=True)


@pytest.mark.asyncio
async def test_connected_website_tracks_browser_and_device_as_separate_signals(demo_client):
    client, factory = demo_client
    await login(client, factory)
    site, key = await register(client, "Review app", "https://review.example.test")
    auth = headers(key, uuid4().hex)
    assert (await client.post(API + "baseline", headers=auth, json={**BASELINE, "user_agent": "Original browser"})).status_code == 201
    changed = await client.post(API + "check", headers=auth, json={**BASELINE, "user_agent": "Different browser"})
    assert changed.status_code == 403
    assert changed.json()["decision"]["changes"] == ["User agent"]
    assert changed.json()["decision"]["rule"] == "USER_AGENT_CHANGE"
    with factory() as db:
        tenant = db.query(Tenant).one()
        tenant.slug = "production-like"
        db.commit()
    assert (await client.post("/inspection/demo", data={"scenario": "user_agent"})).status_code == 404


def test_inline_passkey_dialog_recovers_and_allows_retry():
    """Exercise the real inline script through WebAuthn cancellation and success."""
    import shutil
    import subprocess
    from pathlib import Path

    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required for the inline client regression")
    script = Path(__file__).resolve().parents[1] / "demo_app/static/session-status.js"
    source = r"""
const fs=require('fs'), vm=require('vm'), assert=require('assert');
function element() {return {hidden:false,disabled:false,textContent:'',events:{},
    focus(){document.activeElement=this;},addEventListener(n,fn){this.events[n]=fn;}};}
const nodes={};
for(const n of ['notice-title','notice-text','notice-result','notice-form','password','passkey','cancel','cancellations'])nodes[n]=element();
const form=nodes['notice-form'];form.elements={password:{required:false}};
const banner=element();banner.hidden=true;
banner.querySelector=s=>nodes[s.slice(14,-1)];
banner.querySelectorAll=()=>[nodes.passkey,nodes.cancel];
const background=[{inert:false},{inert:false}];const classes=new Set();
const document={hidden:false,activeElement:null,querySelector:()=>banner,
    querySelectorAll:()=>background,body:{classList:{toggle(n,on){on?classes.add(n):classes.delete(n);}}},addEventListener(){}};
let attempts=0,reloads=0;const requests=[];
const bytes=new Uint8Array([1,2,3]).buffer;
const context={document,console,URLSearchParams,FormData,AbortController,Uint8Array,
    setTimeout,clearTimeout,setInterval:()=>1,clearInterval(){},atob,btoa,
    location:{origin:'http://localhost:8001',reload(){reloads++;},assign(){throw Error('Unexpected redirect');}},
    window:{isSecureContext:true,PublicKeyCredential:class{},addEventListener(){}},
    navigator:{credentials:{async get({publicKey}){
        assert(publicKey.challenge instanceof Uint8Array);
        assert(publicKey.allowCredentials[0].id instanceof Uint8Array);
        if(++attempts===1){const error=new Error('cancelled');error.name='NotAllowedError';throw error;}
        return {id:'AQID',rawId:bytes,type:'public-key',getClientExtensionResults:()=>({}),
            response:{clientDataJSON:bytes,authenticatorData:bytes,signature:bytes,userHandle:null}};
    }}},
    fetch:async(path,options)=>{requests.push([path,options]);return {status:path.endsWith('/status')?403:200,
        ok:!path.endsWith('/status'),json:async()=>{
            if(path.endsWith('/status'))return {detail:'challenged'};
            if(path==='/api/security/recovery')return {state:'challenged',has_passkey:true,cancellations:0,passkey_origin:'http://localhost:8001'};
            if(path.endsWith('/options'))return {challenge:'AQID',allowCredentials:[{id:'AQID',type:'public-key'}]};
            return {status:'recovered'};
        }};}};
vm.runInNewContext(fs.readFileSync(process.argv[1],'utf8'),context);
const tick=()=>new Promise(setImmediate);
(async()=>{
    await tick();assert.equal(banner.hidden,false);assert(background.every(x=>x.inert));
    assert(classes.has('session-verification-visible'));assert.equal(nodes.passkey.disabled,false);
    await nodes.passkey.events.click();await tick();
    assert.equal(reloads,0);assert(nodes['notice-result'].textContent.includes('cancelled'));
    assert.equal(nodes.passkey.disabled,false);
    await nodes.passkey.events.click();await tick();
    assert.equal(reloads,1);assert.equal(attempts,2);
    const verification=requests.find(([p])=>p==='/api/passkeys/recovery/verify');
    assert(verification);const body=JSON.parse(verification[1].body);
    assert.equal(body.response.signature,'AQID');assert.deepEqual(body.clientExtensionResults,{});
})().catch(error=>{console.error(error);process.exitCode=1;});
"""
    subprocess.run([node, "-e", source, str(script)], check=True, capture_output=True, text=True)
